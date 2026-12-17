//go:build linux

package tunnel

// Режим AUTO: переход с обхода на сервер (WireGuard).
//
// Незаметно для приложения путь можно сменить, только пока ему не ушёл ни
// один байт ответа сервера: ClientHello приложения лежит у нас целиком
// (first.Raw), и его можно отправить через сервер в новом соединении. Так
// обрабатываются прямое подключение, которое не устанавливается (гонка: через
// hedge параллельно стартует сервер), и неудача обхода на рукопожатии
// (запасной путь через сервер открыт заранее). После старта TLS-сеанс привязан
// к прямому соединению: смерть после рукопожатия — обрыв сторожем, и узел
// сразу уходит на сервер, чтобы переподключение приложения шло через сервер.
//
// Журнал (ТЗ: «автоматический переход через сервер виден в диагностике»):
// каждая строка перехода начинается с «AUTO→сервер», возврата — с
// «AUTO←обход», без ограничения частоты; в них — сколько миллисекунд заняла
// каждая часть, и время восстановления загрузки от первой неудачи.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"dev.zvpn/core/internal/bypass"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/policy"
	"dev.zvpn/core/internal/stats"
)

const (
	// fbConnectTimeout — предел прямого подключения группы с обходом в AUTO
	// (вместо 10 с; сервер к этому времени давно стартовал по hedge).
	fbConnectTimeout = 2500 * time.Millisecond
	// fbDialTimeout — подключение через сервер при переходе.
	fbDialTimeout = 3 * time.Second
	// Порог hedge: прямой путь не подключился за столько — параллельно сервер.
	// hedgeFactor × обычное время подключения в этой сети, в пределах.
	hedgeMin, hedgeMax, hedgeDefault = 300 * time.Millisecond, 1200 * time.Millisecond, 500 * time.Millisecond
	hedgeFactor                      = 4
	// autoBypassBudget — бюджет попыток обхода в AUTO: дольше — через сервер
	// (запасной путь уже открыт). ТЗ: запуск видео ≤ 3 с.
	autoBypassBudget = 1500 * time.Millisecond
	// spareDelay — группе с подтверждённой стратегией запасной путь — только
	// если обход не ответил за это время (обычно ответит раньше).
	spareDelay = 500 * time.Millisecond
	// recoverBytes — «загрузка восстановилась»: столько получено приложением
	// через сервер (рукопожатие TLS — 5–7 КБ, ответ с данными — больше).
	recoverBytes = 16 << 10
	fbTag        = "AUTO→сервер"
	fbBackTag    = "AUTO←обход"
)

// autoFB — режим AUTO и сервер жив: переходить на сервер можно. В DIRECT
// никогда (ТЗ: «Обход» не переключается на сервер скрытно). Сервер не
// отвечает (нет свежего рукопожатия) — YouTube и Instagram остаются на обходе:
// уводить их на мёртвый сервер — значит оставить без связи (ТЗ: «Недоступный
// сервер» — обход работает и без него).
func (t *Tunnel) autoFB(pol *policy.Engine) bool {
	if pol == nil || pol.Config().Mode != policy.ModeAuto {
		return false
	}
	wg := t.wgOut()
	if wg == nil {
		return false
	}
	h, ok := wg.(healthyOutbound)
	return !ok || h.Healthy()
}

// probeHost — годится ли соединение в пробу обхода группы после срока. Для
// видео — только узел раздачи (rr…---sn-…): он доберёт порог подтверждения
// (confirmVideo). Redirector и прочие *.googlevideo.com — нет: их ответ мал (≈9 КБ,
// замер 2026-12-17) — проба висела бы без итога, а напрямую redirector отдаёт
// плееру кэш-узлы провайдера, которые через сервер (пока проба идёт) не
// отдают ничего.
func probeHost(g *policy.Group, host string) bool {
	return !g.ManyNodes() || g.IsNode(host)
}

// placeOf — «место» узла для памяти неудач: подсеть /24 (IPv6 — /48).
func placeOf(dst netip.AddrPort) string {
	bits := 24
	if dst.Addr().Is6() {
		bits = 48
	}
	p, _ := dst.Addr().Prefix(bits)
	return p.String()
}

// fbKeyOf — ключ памяти переходов: группа сервиса или «*»+сайт (самообучение).
func fbKeyOf(net string, l policy.Label) fbKey {
	svc, grp := l.BypassKey()
	return fbKey{Net: net, Service: svc, Group: grp}
}

// hasBypassKey: у соединения есть ключ памяти обхода (группа или сайт).
func hasBypassKey(l policy.Label) bool {
	svc, _ := l.BypassKey()
	return svc != ""
}

// fbActive: память переходов AUTO действует для метки — группа сервиса или
// сайт самообучения при включённом LearnAuto (иначе прочие сайты в AUTO
// просто идут через сервер, как раньше).
func fbActive(pol *policy.Engine, l policy.Label) bool {
	svc, _ := l.BypassKey()
	return svc != "" && (svc != policy.LearnService || pol.Config().LearnAuto)
}

func nodeKeyOf(net string, dst netip.AddrPort) fbNodeKey {
	return fbNodeKey{Net: net, IP: dst.Addr().String()}
}

// fbConn — состояние перехода одного TCP-соединения.
type fbConn struct {
	probe    bool      // это соединение — проба обхода после срока
	probeKey fbKey     // для какой группы
	probeAt  time.Time // метка пробы (FallbackMemory.ProbeEnd)
	// late — итоги обхода, подводимые в фоне после перехода этого соединения
	// на сервер (runBypass, rerouteToBypass): проба отпускается после них.
	late     sync.WaitGroup
	reason   string   // соединение уже переведено на сервер (почему); "" — нет
	rerouted net.Conn // прямое соединение, открытое rerouteToBypass
	via      string   // почему через сервер по памяти (группа или узел)
}

// markViaServer проставляет in.ViaServer по памяти неудач перед Decide.
// Сначала узел (через сервер с первой неудачи), затем группа. Решение
// принимается дважды: по DNS (sni == false) — без выдачи пробы (метка ещё
// может смениться по SNI); по SNI — окончательно, здесь же проба обхода.
func (t *Tunnel) markViaServer(pol *policy.Engine, in *policy.Input, label policy.Label, fc *fbConn, sni bool, dst netip.AddrPort) {
	in.ViaServer = ""
	fc.via = ""
	if !t.autoFB(pol) || !fbActive(pol, label) {
		return
	}
	nk := t.netKey()
	if v := t.fb.NodeVia(nodeKeyOf(nk, dst)); v != "" {
		in.ViaServer, fc.via = v, v
		return
	}
	k := fbKeyOf(nk, label)
	if !sni {
		in.ViaServer = t.fb.Peek(k)
		fc.via = in.ViaServer
		return
	}
	if fc.probe && fc.probeKey == k {
		return // проба — обходом
	}
	via, at := t.fb.RouteFor(k, probeHost(pol.Group(label.Service, label.Group), in.SNI))
	in.ViaServer, fc.via = via, via
	if via != "" {
		// Группа идёт через сервер — и связанные с ней (Together); связь,
		// запомненная, пока сервер не отвечал, применяется здесь (Link — один раз).
		t.linkService(pol, k)
	}
	if !at.IsZero() {
		fc.probe, fc.probeKey, fc.probeAt = true, k, at
		logx.Infof("%s [%s]: срок перехода истёк → соединение к %s пробует обход (запасной путь — сервер)", fbBackTag, k, dst)
	}
}

// markViaServerUDP — то же для QUIC, без пробы: проба — только по TCP.
func (t *Tunnel) markViaServerUDP(pol *policy.Engine, in *policy.Input, label policy.Label, dst netip.AddrPort) {
	in.ViaServer = ""
	if !t.autoFB(pol) || !fbActive(pol, label) {
		return
	}
	nk := t.netKey()
	if v := t.fb.NodeVia(nodeKeyOf(nk, dst)); v != "" {
		in.ViaServer = v
		return
	}
	in.ViaServer = t.fb.Peek(fbKeyOf(nk, label))
}

// fbFail — неудача обхода в AUTO: узел — сразу через сервер, группа — после
// неудач на разных узлах (FallbackMemory.Fail). Эпизод для замера восстановления
// открывает вызывающий — он знает, когда началось ожидание пользователя
// (поздний итог прямого пути, проигравшего гонку, эпизода не открывает:
// соединение уже ушло через сервер). Только AUTO; в DIRECT ничего не меняется.
func (t *Tunnel) fbFail(pol *policy.Engine, key bypass.Key, dst netip.AddrPort, kind string) {
	if pol == nil || pol.Config().Mode != policy.ModeAuto {
		return
	}
	k := fbKey{Net: key.Net, Service: key.Service, Group: key.Group}
	// Узлы видео — много и взаимозаменяемы: больной узел карантин узлов
	// (RST на SYN) отдаёт приложению, и оно идёт на другой узел напрямую —
	// приоритет за обходом. Через сервер такой узел не ведём: кэш-узлы
	// провайдера через зарубежный сервер не отдают ничего (замер 2026-12-16).
	// Узел — через сервер с первой неудачи — для групп с немногими узлами
	// (API, картинки), где уйти больше некуда.
	// Узлы CDN Instagram (policy.Group.NodeFail=server) — тоже много, но через
	// сервер отдают: отказавший узел — через сервер, группа остаётся на обходе.
	g := pol.Group(key.Service, key.Group)
	multi := g.Quarantine()
	// Сайт без профиля: адрес часто общий (CDN, Cloudflare) — узел через
	// сервер только по признакам уровня адреса (подключение), не по SNI.
	learnSNI := key.Service == policy.LearnService && !strings.HasPrefix(kind, "подключение")
	if !multi && !learnSNI {
		if ev := t.fb.FailNode(nodeKeyOf(key.Net, dst), kind); ev.Activated {
			t.cfg.Stats.AutoNodeOn.Add(1)
			logx.Infof("%s узел %s [%s]: %s → соединения к узлу через сервер на %s", fbTag, dst.Addr(), k, kind, ev.TTL)
		}
		if g.ManyNodes() {
			return // неудача узла — не неудача группы
		}
	}
	ev := t.fb.Fail(k, placeOf(dst), kind, multi)
	if !ev.Activated {
		return
	}
	if !t.autoFB(pol) {
		// Запомнено: заработает сервер — группа пойдёт через него без новой
		// серии неудач, а связанные группы и сброс их прямых соединений
		// догонит markViaServer (linkService при первом соединении через
		// сервер). Сейчас переводить и рвать нечего.
		logx.Infof("%s группа [%s]: обход не работает (%s) — запомнено на %s, но сервер не отвечает: остаёмся на обходе", fbTag, k, ev.Reason, ev.TTL)
		return
	}
	t.cfg.Stats.AutoFallbackOn.Add(1)
	logx.Infof("%s группа [%s]: обход не работает (%s) → все соединения группы через сервер на %s, затем проба обхода", fbTag, k, ev.Reason, ev.TTL)
	t.linkService(pol, k)
	t.ClearUDPVerdicts() // QUIC группы — тоже через сервер, без 30 с старых отказов
}

// linkService — сервис целиком через сервер вслед за группой k: адреса видео
// YouTube выдаёт API под адрес клиента; пока API идёт напрямую, плеер получает
// кэш-узлы провайдера, которые через сервер не отдают ничего (замер
// 2026-12-16: 19 соединений через сервер к ним — 0,1 МБ, к узлам Google —
// 128 МБ). Открытые прямые соединения остальных групп рвутся, чтобы
// приложение переподключилось (и переспросило адреса) уже через сервер.
func (t *Tunnel) linkService(pol *policy.Engine, k fbKey) {
	others, keys := togetherOf(pol, k)
	if len(keys) == 0 || !t.fb.Link(k, keys) {
		return // связей нет или уже были (повторный переход после пробы) — рвать нечего
	}
	n := t.ResetDirectGroups(k.Service, others, "AUTO: группы через сервер вместе")
	logx.Infof("%s сервис [%s @%s]: вместе с группой %s через сервер и группы %v (адреса видео — под сервер); оборвано их прямых соединений %d",
		fbTag, k.Service, k.Net, k.Group, others, n)
}

// togetherOf — группы, идущие через сервер вместе с k (policy.Group.Together).
func togetherOf(pol *policy.Engine, k fbKey) (others []string, keys []fbKey) {
	for _, s := range pol.Config().Services {
		if s.ID != k.Service || s.Route != policy.RouteBypass {
			continue
		}
		for _, g := range s.Groups {
			if g.ID == k.Group {
				for _, o := range g.Together { // только настоящая зависимость (policy.Group.Together)
					if o != k.Group {
						others = append(others, o)
						keys = append(keys, fbKey{Net: k.Net, Service: k.Service, Group: o})
					}
				}
			}
		}
	}
	return others, keys
}

// fbWeak — исход обхода без признаков DPI: проваливает идущую пробу.
func (t *Tunnel) fbWeak(pol *policy.Engine, key bypass.Key, kind string) {
	if pol == nil || pol.Config().Mode != policy.ModeAuto {
		return
	}
	k := fbKey{Net: key.Net, Service: key.Service, Group: key.Group}
	if ev := t.fb.Weak(k, kind); ev.Activated {
		if !t.autoFB(pol) {
			logx.Infof("%s группа [%s]: %s — запомнено на %s, но сервер не отвечает: остаёмся на обходе", fbTag, k, ev.Reason, ev.TTL)
			return
		}
		t.cfg.Stats.AutoFallbackOn.Add(1)
		logx.Infof("%s группа [%s]: %s → через сервер ещё %s", fbTag, k, ev.Reason, ev.TTL)
		t.ClearUDPVerdicts()
	}
}

// fbSuccess — обход подтверждён реальными данными.
func (t *Tunnel) fbSuccess(key bypass.Key) {
	k := fbKey{Net: key.Net, Service: key.Service, Group: key.Group}
	if ev := t.fb.Success(k); ev.Restored {
		t.cfg.Stats.AutoFallbackOff.Add(1)
		logx.Infof("%s группа [%s]: обход снова работает (подтверждён данными) → группа снова напрямую", fbBackTag, k)
		t.ClearUDPVerdicts()
	}
}

// fbRecovered — первые данные приложению через сервер после неудачи группы:
// время восстановления загрузки (ТЗ), один раз на эпизод.
//
// Два случая. Соединение переведено на сервер внутри себя (switched): ожидание
// пользователя — от его SYN до первого байта ответа, меряем по самому
// соединению. Иначе (соединение сразу через сервер по памяти) — это
// переподключение после зависания: от момента зависания (эпизод группы) до
// первых данных любого соединения группы через сервер.
func (t *Tunnel) fbRecovered(key fbKey, dst netip.AddrPort, how string, switched bool, syn time.Time) {
	var d time.Duration
	from := "от SYN этого соединения"
	if switched {
		d = time.Since(syn)
	} else {
		var kind string
		var ok bool
		if d, kind, ok = t.fb.Recovered(key); !ok {
			return
		}
		from = "от зависания (" + kind + ")"
	}
	t.noteRecovery(key, dst, d, from, how)
}

func (t *Tunnel) noteRecovery(key fbKey, dst netip.AddrPort, d time.Duration, from, how string) {
	st := t.cfg.Stats
	ms := d.Milliseconds()
	st.AutoRecoverN.Add(1)
	st.AutoRecoverMsSum.Add(ms)
	for {
		cur := st.AutoRecoverMsMax.Load()
		if ms <= cur || st.AutoRecoverMsMax.CompareAndSwap(cur, ms) {
			break
		}
	}
	logx.Infof("%s восстановление [%s]: первые данные через сервер (%s) через %d мс %s; %s", fbTag, key, dst, ms, from, how)
}

// healthyOutbound — у устройства WireGuard свежее рукопожатие (сервер жив).
type healthyOutbound interface{ Healthy() bool }

// heardOutbound — от сервера недавно приходили данные (wg.Device).
type heardOutbound interface {
	ServerHeard(within time.Duration) bool
}

// serverHeardWindow — окно «путь через сервер работает»: таймаут дозвона через
// сервер (fbDialTimeout) и запас — данные должны были прийти во время
// неудачного дозвона или перед самым его началом.
const serverHeardWindow = fbDialTimeout + 3*time.Second

// v6Outbound — есть ли у туннеля IPv6.
type v6Outbound interface{ HasIPv6() bool }

// serverCanReach — путь через сервер вообще может довести до адреса этого
// семейства (IPv6 — только если у туннеля есть адрес IPv6).
func (t *Tunnel) serverCanReach(a netip.Addr) bool {
	if !a.Is6() || a.Is4In6() {
		return true
	}
	h, ok := t.wgOut().(v6Outbound)
	return !ok || h.HasIPv6()
}

// netChangeQuiet — после смены сети столько не виним места: путь через
// сервер переезжает (Rebind, новое рукопожатие).
const netChangeQuiet = 10 * time.Second

// serverPathAlive — неудача через сервер может быть виной адреса: сервер
// отвечает (wg.Device следит за живостью пути пробами), сеть та же и не
// менялась только что, ошибка — не «сервер не поднят» и не остановка.
func (t *Tunnel) serverPathAlive(serverErr error, nk string) bool {
	if t.ctx.Err() != nil || t.netKey() != nk || errors.Is(serverErr, errWGNotReady) || errors.Is(serverErr, context.Canceled) {
		return false
	}
	if at := t.netChangedAt.Load(); at != 0 && time.Since(time.Unix(0, at)) < netChangeQuiet {
		return false
	}
	wg := t.wgOut()
	if wg == nil {
		return false
	}
	h, ok := wg.(healthyOutbound)
	return !ok || h.Healthy()
}

// serverAddrFailed — неудача через сервер — вина адреса: путь жив
// (serverPathAlive) и от сервера только что приходили данные — значит, не
// дошло только до этого адреса.
func (t *Tunnel) serverAddrFailed(serverErr error, nk string) bool {
	if !t.serverPathAlive(serverErr, nk) {
		return false
	}
	h, ok := t.wgOut().(heardOutbound)
	return !ok || h.ServerHeard(serverHeardWindow)
}

// retryViaServerDNS — дозвон через сервер к адресу не удался: если путь жив,
// то же имя по адресу из DNS сервера (адрес от DNS провайдера — часто его
// встроенный кэш-узел, недоступный из-за рубежа). Запрос к DNS сервера
// заодно проверяет путь: место (подсеть) винится уже после него — только
// если от сервера только что пришли данные; на тихом туннеле одна неудачная
// попытка иначе не дала бы ни переадресации, ни отметки.
func (t *Tunnel) retryViaServerDNS(label policy.Label, app string, dst netip.AddrPort, serverErr error, nk string) (net.Conn, error) {
	if !t.serverPathAlive(serverErr, nk) {
		return nil, serverErr
	}
	c, _, err := t.redirectViaServer(label, app, dst)
	if t.serverAddrFailed(nil, nk) {
		t.markServerDead(dst, "через сервер не подключается")
	}
	return c, err
}

// markServerDead — место (подсеть) через сервер не обслуживается
// (FallbackMemory.ServerDead: со второй неудачи подряд).
func (t *Tunnel) markServerDead(dst netip.AddrPort, why string) {
	if !t.serverCanReach(dst.Addr()) {
		return // IPv6 без IPv6 в туннеле — адрес не виноват
	}
	p := fbNodeKey{Net: t.netKey(), IP: placeOf(dst)}
	switch {
	case t.fb.ServerDead(p):
		t.cfg.Stats.AutoServerDeadPlaces.Add(1)
		logx.Infof("%s узел %s: %s → подсеть %s через сервер не обслуживается %s (адрес от DNS провайдера — его встроенный кэш-узел): дальше переадресация по DNS сервера или отказ",
			fbTag, dst, why, p.IP, fbServerDeadTTL)
	case !t.fb.IsServerDead(p):
		logx.Every("srv-first "+p.IP, 30*time.Second, logx.Info, "%s узел %s: %s — первая неудача места %s через сервер (отметка — со второй за %s)",
			fbTag, dst, why, p.IP, fbServerDeadWindow)
	}
}

// dialMemoryServer — соединение через сервер по памяти переходов (узел или
// группа): короткий срок, при неудаче — то же имя по адресу из DNS сервера.
func (t *Tunnel) dialMemoryServer(label policy.Label, app string, dst netip.AddrPort, fc *fbConn) (net.Conn, error) {
	wg := t.wgOut()
	if wg == nil {
		return nil, errWGNotReady
	}
	nk := t.netKey()
	ctx, cancel := context.WithTimeout(t.ctx, fbDialTimeout)
	c, err := wg.DialTCP(ctx, dst)
	cancel()
	if err == nil {
		if !t.groupOf(label.Service, label.Group).IsMedia() { // у видео неудачу видит сторож данных, не подключение
			t.fb.ServerReached(fbNodeKey{Net: nk, IP: placeOf(dst)})
		}
		return c, nil
	}
	c, rerr := t.retryViaServerDNS(label, app, dst, err, nk)
	if rerr != nil {
		return nil, err
	}
	fc.reason = "адрес DNS провайдера недоступен через сервер — другой адрес имени по DNS сервера"
	return c, nil
}

// serverDeadFor — соединение пошло бы через сервер к месту, которое через
// сервер не отдаёт данные (группа видео в AUTO).
func (t *Tunnel) serverDeadFor(dec policy.Decision, label policy.Label, dst netip.AddrPort) bool {
	pol := t.cfg.Policy.Load()
	return dec.Out == policy.OutWG && fbActive(pol, label) && t.autoFB(pol) &&
		t.fb.IsServerDead(fbNodeKey{Net: t.netKey(), IP: placeOf(dst)})
}

// watchServerPath — сторож соединения через сервер к узлу видео (serverWatch).
func (t *Tunnel) watchServerPath(sw *serverWatch, done <-chan struct{}, sess *session, label policy.Label, app string, dst netip.AddrPort) {
	nk := t.netKey()
	defer logx.Recover("AUTO: сторож пути через сервер " + dst.String())
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case now := <-tick.C:
			if !sw.dead(now, serverDeadAfter) {
				continue
			}
			// Винить место можно, только если сам путь через сервер жив: сеть
			// не менялась, туннель недавно рукопожимался.
			if t.serverAddrFailed(nil, nk) {
				t.markServerDead(dst, fmt.Sprintf("запрос без ответа %s", serverDeadAfter))
			}
			reason := "AUTO: узел через сервер не отвечает"
			sess.reset.Store(&reason)
			sess.abort()
			return
		}
	}
}

// ServerRoutedName — режим AUTO: соединения к имени пойдут через сервер (по
// политике и памяти переходов), значит, и разрешать его надо через сервер —
// иначе DNS провайдера даст адреса его встроенных кэш-узлов, недоступных
// через сервер (замер 2026-12-16: b.i.instagram.com → 157.240.245.174, через
// сервер не подключается).
func (t *Tunnel) ServerRoutedName(name string) bool {
	pol := t.cfg.Policy.Load()
	if !t.autoFB(pol) {
		return false
	}
	in := policy.Input{SNI: name}
	label := pol.Classify(in)
	if fbActive(pol, label) {
		in.ViaServer = t.fb.Peek(fbKeyOf(t.netKey(), label))
	}
	return pol.Decide(in, label, policy.TCP, 443).Out == policy.OutWG
}

// SyncFallbackStats — текущие показатели (для zvStats).
func (t *Tunnel) SyncFallbackStats() {
	t.cfg.Stats.AutoFallbackNow.Store(int64(t.fb.Active()))
	t.cfg.Stats.AutoNodesNow.Store(int64(t.fb.NodesActive()))
}

// RecheckFallback — сеть сменилась: группы новой сети, шедшие через сервер,
// сразу перепроверяют обход пробой (с запасным путём через сервер).
func (t *Tunnel) RecheckFallback(net string) {
	if n := t.fb.Recheck(net); n > 0 {
		logx.Infof("%s: сеть %s — групп, помнящих переход на сервер, %d: перепроверяем обход пробой (запасной путь — сервер)", fbBackTag, net, n)
		t.ClearUDPVerdicts()
	}
}

// ForgetFallback — смена режима, маршрутов, сброс стратегий: всё с обхода.
// ForgetServices — память переходов только этих сервисов (включатель на экране
// «Сервисы»): память других сервисов, узлов и пути через сервер не трогаем.
func (t *Tunnel) ForgetServices(ids []string, why string) {
	if n := t.fb.ForgetServices(ids); n > 0 {
		logx.Infof("%s: %s %v → шедших через сервер групп %d — снова пробуем обход", fbBackTag, why, ids, n)
		t.ClearUDPVerdicts()
	}
}

func (t *Tunnel) ForgetFallback(why string) {
	if g, n := t.fb.Forget(); g+n > 0 {
		logx.Infof("%s: %s → шедших через сервер групп %d, узлов %d — снова пробуем обход", fbBackTag, why, g, n)
		t.ClearUDPVerdicts()
	}
}

// ── гонка подключения ───────────────────────────────────────────────────

// hedgeFor — порог гонки для сети: hedgeFactor × типичное время прямого
// подключения (скользящее среднее), в пределах [hedgeMin, hedgeMax].
func (t *Tunnel) hedgeFor(net string) time.Duration {
	t.rttMu.Lock()
	avg, ok := t.connAvg[net]
	t.rttMu.Unlock()
	if !ok {
		return hedgeDefault
	}
	return min(max(avg*hedgeFactor, hedgeMin), hedgeMax)
}

// noteConnect — успешное прямое подключение: в среднее сети (1/8 нового).
func (t *Tunnel) noteConnect(net string, d time.Duration) {
	t.rttMu.Lock()
	defer t.rttMu.Unlock()
	if t.connAvg == nil {
		t.connAvg = map[string]time.Duration{}
	}
	if avg, ok := t.connAvg[net]; ok {
		t.connAvg[net] = avg + (d-avg)/8
	} else {
		if len(t.connAvg) > 64 {
			clear(t.connAvg)
		}
		t.connAvg[net] = d
	}
}

// isBlock — признак блокировки при прямом подключении: SYN без ответа
// (timeout) или подложный RST (refused). «Нет маршрута» (IPv6 в сети без
// IPv6) — не блокировка: приложение само быстро уйдёт на IPv4.
func isBlock(err error) bool {
	r := stats.Classify(err)
	return r == "timeout" || r == "refused"
}

// raceConnect — гонка прямого пути и сервера для группы с обходом в AUTO.
// Возвращает соединение и через сервер ли оно; переход и итог прямого пути
// пишет в журнал и память неудач.
func (t *Tunnel) raceConnect(pol *policy.Engine, dst netip.AddrPort, label policy.Label, app string, fc *fbConn, syn time.Time) (net.Conn, bool, error) {
	nk := t.netKey()
	hedge := t.hedgeFor(nk)
	direct := func(ctx context.Context) (net.Conn, error) {
		if pol.DebugFail(label) == policy.DebugFailConnect {
			<-ctx.Done() // отладка: SYN без ответа, как при блокировке по IP
			return nil, ctx.Err()
		}
		return t.cfg.Dialer.DialTCP(ctx, dst)
	}
	server := func(ctx context.Context) (net.Conn, error) {
		wg := t.wgOut()
		if wg == nil {
			return nil, errWGNotReady
		}
		ctx, cancel := context.WithTimeout(ctx, fbDialTimeout)
		defer cancel()
		return wg.DialTCP(ctx, dst)
	}
	res, err := raceDial(t.ctx, hedge, fbConnectTimeout, direct, server, isBlock)
	key := bypassKeyOf(nk, label)
	if err != nil {
		// Оба пути не подключились. Прямой заблокирован — это неудача обхода
		// независимо от сервера: группа уйдёт на сервер, и её имена начнут
		// разрешаться через сервер — адрес от DNS провайдера (его встроенный
		// кэш-узел) через сервер и не отвечал.
		if res.DirectErr != nil && isBlock(res.DirectErr) && t.netKey() == nk {
			t.fbFail(pol, key, dst, "подключение: "+stats.Classify(res.DirectErr))
			if c, rerr := t.retryViaServerDNS(label, app, dst, res.ServerErr, nk); rerr == nil {
				fc.reason = fmt.Sprintf("напрямую %s, адрес DNS провайдера недоступен и через сервер — другой адрес имени по DNS сервера", stats.Classify(res.DirectErr))
				t.cfg.Stats.AutoFallbackConns.Add(1)
				return c, true, nil
			}
		}
		return nil, false, err
	}
	if !res.Server {
		t.noteConnect(nk, res.Direct)
		if res.ServerAt > 0 {
			t.cfg.Stats.AutoHedgeWasted.Add(1) // сервер стартовал, но прямой успел — медленная сеть
		}
		return res.Conn, false, nil
	}
	if !pol.Group(label.Service, label.Group).IsMedia() { // у видео неудачу видит сторож данных, не подключение
		t.fb.ServerReached(fbNodeKey{Net: nk, IP: placeOf(dst)})
	}
	st := t.cfg.Stats
	fromSyn := time.Since(syn)
	st.AutoFallbackConns.Add(1)
	st.AutoSwitchN.Add(1)
	st.AutoSwitchMsSum.Add(fromSyn.Milliseconds())
	directDesc := fmt.Sprintf("напрямую нет ответа за %d мс", res.Direct.Milliseconds())
	if res.DirectErr != nil {
		directDesc = fmt.Sprintf("напрямую %s за %d мс", stats.Classify(res.DirectErr), res.Direct.Milliseconds())
		st.DialError(res.DirectErr)
		if t.netKey() == nk {
			t.fbFail(pol, key, dst, "подключение: "+stats.Classify(res.DirectErr))
		}
	}
	fc.reason = directDesc
	logx.Infof("%s tcp [%s] %s: %s → сервер (старт через %d мс гонки, подключился за %d мс) — соединение готово через %d мс от SYN, приложение ждёт ответа на SYN и разницы не видит",
		fbTag, who(label, app), dst, directDesc, res.ServerAt.Milliseconds(), res.ServerDur.Milliseconds(), fromSyn.Milliseconds())
	if res.Late != nil {
		// Прямой путь проиграл, но ещё идёт: блокировка или медленная сеть?
		go func() {
			defer logx.Recover("AUTO: переход на сервер")
			l := <-res.Late
			switch {
			case l.Err == nil:
				t.noteConnect(nk, l.After)
				t.cfg.Stats.AutoHedgeFalse.Add(1)
				logx.Infof("%s tcp [%s] %s: напрямую всё же подключилось через %d мс — медленная сеть, не блокировка (в память неудач не пишем)",
					fbTag, who(label, app), dst, l.After.Milliseconds())
			case isBlock(l.Err) && t.netKey() == nk:
				t.cfg.Stats.DialError(l.Err)
				t.fbFail(pol, key, dst, "подключение: "+stats.Classify(l.Err))
			}
		}()
	}
	return res.Conn, true, nil
}

// redirectViaServer — адрес от DNS провайдера недоступен ни напрямую, ни через
// сервер (встроенный у провайдера кэш-узел: Facebook, YouTube). TLS-соединение
// всё равно открываем мы, поэтому подключаемся к тому же имени по адресу из
// DNS сервера: SNI и сертификат те же, приложение разницы не видит. Место
// (подсеть) запоминается как недоступное через сервер.
func (t *Tunnel) redirectViaServer(label policy.Label, app string, dst netip.AddrPort) (net.Conn, netip.AddrPort, error) {
	p := fbNodeKey{Net: t.netKey(), IP: placeOf(dst)}
	host, wg := label.Host, t.wgOut()
	if host == "" || wg == nil || t.cfg.DNS == nil {
		return nil, dst, errWGNotReady
	}
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(t.ctx, fbDialTimeout)
	defer cancel()
	ips, err := t.cfg.DNS.LookupIPServer(ctx, host)
	if err != nil {
		return nil, dst, err
	}
	for _, ip := range ips {
		if ip == dst.Addr() || !t.serverCanReach(ip) {
			continue // этот адрес через сервер не отвечал / IPv6 туннелю недоступен
		}
		to := netip.AddrPortFrom(ip, dst.Port())
		if t.fb.IsServerDead(fbNodeKey{Net: p.Net, IP: placeOf(to)}) {
			continue
		}
		c, err := wg.DialTCP(ctx, to)
		if err != nil {
			continue
		}
		t.cfg.Stats.AutoRedirects.Add(1)
		logx.Infof("%s tcp [%s] %s: адрес от DNS провайдера недоступен и через сервер → %s (%s по DNS сервера), подключено за %d мс — приложение разницы не видит",
			fbTag, who(label, app), dst, to, host, time.Since(t0).Milliseconds())
		return c, to, nil
	}
	return nil, dst, fmt.Errorf("у %s по DNS сервера нет доступного адреса", host)
}

// rerouteToBypass — уточнение маршрута по SNI с сервера на обход (AUTO,
// группа с обходом; соединение через сервер уже открыто): прямое подключение
// получает тот же порог hedge. Не подключилось за порог — остаёмся на сервере
// (true), а итог прямого пути дожидаемся в фоне для памяти неудач. false —
// обычная перемаршрутизация (прямое соединение — в fc.rerouted, если открыто).
func (t *Tunnel) rerouteToBypass(pol *policy.Engine, dec policy.Decision, out, want policy.Outbound,
	dst netip.AddrPort, label policy.Label, app string, fc *fbConn, syn time.Time) bool {
	if want != policy.OutDirect || out != policy.OutWG || !dec.Bypass || !t.autoFB(pol) {
		return false
	}
	nk := t.netKey()
	hedge := t.hedgeFor(nk)
	dctx, dcancel := context.WithTimeout(t.ctx, fbConnectTimeout)
	start := time.Now()
	ch := make(chan dialOut, 1)
	go func() {
		defer logx.Recover("AUTO: переход на сервер")
		if pol.DebugFail(label) == policy.DebugFailConnect {
			<-dctx.Done() // отладка: SYN без ответа
			ch <- dialOut{nil, dctx.Err(), time.Since(start)}
			return
		}
		c, err := t.cfg.Dialer.DialTCP(dctx, dst)
		ch <- dialOut{c, err, time.Since(start)}
	}()
	timer := time.NewTimer(hedge)
	defer timer.Stop()
	select {
	case o := <-ch:
		dcancel()
		if o.err == nil {
			t.noteConnect(nk, o.at)
			fc.rerouted = o.c
			return false
		}
		if !isBlock(o.err) {
			return false // не признак блокировки — пусть решит обычный путь
		}
		t.cfg.Stats.DialError(o.err)
		if t.netKey() == nk {
			t.fbFail(pol, bypassKeyOf(nk, label), dst, "подключение: "+stats.Classify(o.err))
		}
		fc.reason = fmt.Sprintf("по SNI — обход, но напрямую %s за %d мс", stats.Classify(o.err), o.at.Milliseconds())
	case <-timer.C:
		fc.reason = fmt.Sprintf("по SNI — обход, но напрямую нет ответа за %d мс", hedge.Milliseconds())
		fc.late.Add(1) // итог придёт после перехода (проба соединения ждёт его)
		go func() {    // итог прямого пути — для памяти неудач
			defer fc.late.Done()
			defer logx.Recover("AUTO: переход на сервер")
			defer dcancel()
			o := <-ch
			if o.c != nil {
				o.c.Close()
				t.noteConnect(nk, o.at)
				return
			}
			if isBlock(o.err) && t.netKey() == nk {
				t.cfg.Stats.DialError(o.err)
				t.fbFail(pol, bypassKeyOf(nk, label), dst, "подключение: "+stats.Classify(o.err))
			}
		}()
	}
	t.cfg.Stats.AutoFallbackConns.Add(1)
	logx.Infof("%s tcp [%s] %s: %s → остаёмся на уже открытом соединении через сервер (%d мс от SYN)",
		fbTag, who(label, app), dst, fc.reason, time.Since(syn).Milliseconds())
	return true
}

// ── запасной путь через сервер ──────────────────────────────────────────

// wgSpare — запасное соединение через сервер на время обхода: при неудаче
// переход без ожидания подключения. Может стартовать с задержкой; не
// понадобилось — закрывается.
type wgSpare struct {
	mu      sync.Mutex
	t       *Tunnel
	dst     netip.AddrPort
	ch      chan net.Conn // результат подключения (nil — не удалось)
	conn    net.Conn      // уже готовое соединение
	timer   *time.Timer
	started bool
	taken   bool
	at      time.Time // когда стартовало подключение
}

// preDialWG открывает запасной путь через сервер: сразу (after == 0) или
// если до тех пор не понадобился и не закрыт.
func (t *Tunnel) preDialWG(dst netip.AddrPort, after time.Duration) *wgSpare {
	s := &wgSpare{t: t, dst: dst, ch: make(chan net.Conn, 1)}
	if after <= 0 {
		s.mu.Lock()
		s.startLocked()
		s.mu.Unlock()
	} else {
		s.timer = time.AfterFunc(after, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if !s.taken {
				s.startLocked()
			}
		})
	}
	return s
}

func (s *wgSpare) startLocked() {
	if s.started {
		return
	}
	s.started, s.at = true, time.Now()
	s.t.cfg.Stats.AutoSpareDials.Add(1)
	go func() {
		defer logx.Recover("AUTO: переход на сервер")
		var c net.Conn
		if wg := s.t.wgOut(); wg != nil {
			ctx, cancel := context.WithTimeout(s.t.ctx, fbDialTimeout)
			var err error
			if c, err = wg.DialTCP(ctx, s.dst); err != nil {
				c = nil
			}
			cancel()
		}
		s.ch <- c
	}()
}

// spareOf — уже открытое соединение через сервер.
func spareOf(c net.Conn) *wgSpare { return &wgSpare{conn: c, started: true} }

// take отдаёт запасное соединение (ожидая не дольше wait) и описание для
// журнала; nil — нет (не стартовало или не подключилось).
func (s *wgSpare) take(wait time.Duration) (net.Conn, string) {
	if s == nil {
		return nil, "запасного нет"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken {
		return nil, "запасной уже взят"
	}
	s.taken = true
	if s.timer != nil {
		s.timer.Stop()
	}
	if s.conn != nil {
		return s.conn, "запасной: открыт заранее"
	}
	if !s.started {
		return nil, "запасной не успел стартовать"
	}
	t0 := time.Now()
	select {
	case c := <-s.ch:
		if c == nil {
			return nil, "запасной не подключился"
		}
		w := time.Since(t0)
		if w < time.Millisecond {
			return c, fmt.Sprintf("запасной: готов (стартовал за %d мс до неудачи)", t0.Sub(s.at).Milliseconds())
		}
		return c, fmt.Sprintf("запасной: дождались %d мс", w.Milliseconds())
	case <-time.After(wait):
		go closeLate(s.ch)
		return nil, "запасной не успел"
	}
}

// close — запасное не понадобилось.
func (s *wgSpare) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken {
		return
	}
	s.taken = true
	if s.timer != nil {
		s.timer.Stop()
	}
	if s.conn != nil {
		s.conn.Close()
		return
	}
	if s.started {
		go closeLate(s.ch)
	}
}

func closeLate(ch chan net.Conn) {
	if c := <-ch; c != nil {
		c.Close()
	}
}

// dialServerFallback — соединение через сервер для перехода: запасное или
// новое с коротким сроком; how — откуда (для журнала).
func (t *Tunnel) dialServerFallback(dst netip.AddrPort, spare *wgSpare) (c net.Conn, how string, err error) {
	t0 := time.Now()
	c, how = spare.take(fbDialTimeout)
	waited := time.Since(t0)
	if c != nil {
		t.cfg.Stats.AutoSpareUsed.Add(1)
		return c, how, nil
	}
	wg := t.wgOut()
	if wg == nil {
		return nil, how, errWGNotReady
	}
	ctx, cancel := context.WithTimeout(t.ctx, fbDialTimeout)
	defer cancel()
	t1 := time.Now()
	c, err = wg.DialTCP(ctx, dst)
	if waited >= time.Millisecond {
		how = fmt.Sprintf("%s (ждали %d мс)", how, waited.Milliseconds())
	}
	return c, fmt.Sprintf("%s → новое подключение за %d мс", how, time.Since(t1).Milliseconds()), err
}

func bypassKeyOf(net string, l policy.Label) bypass.Key {
	svc, grp := l.BypassKey()
	return bypass.Key{Net: net, Service: svc, Group: grp}
}
