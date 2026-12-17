//go:build linux

package tunnel

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"dev.zvpn/core/internal/bypass"
	"dev.zvpn/core/internal/dns"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/policy"
	"dev.zvpn/core/internal/relay"
	"dev.zvpn/core/internal/sniff"
)

const (
	// Сколько ждать ответа системы о приложении-владельце соединения.
	ownerWaitBeforeDial = 300 * time.Millisecond // только если есть блокировки
	ownerWaitAfterDial  = 100 * time.Millisecond
	// Сколько помнить UDP-поток, которому решено отвечать ICMP (QUIC reject).
	rejectTTL = 30 * time.Second
	// Сколько байт ответа сервера читаем, если сервер заговорил первым.
	serverFirstMax = 64
	// Одновременных запросов «чьё соединение» к системе.
	ownerSlots = 16
)

// errWGNotReady — маршрут «через сервер», а устройства WireGuard нет (сервер
// не выбран, не поднялся или режим DIRECT).
var errWGNotReady = errors.New("WireGuard не поднят")

// wgDialTimeout — как connectTimeout прямого dialer: туннель без таймаута
// ждал бы TCP SYN до бесконечности, если сервер не отвечает.
const wgDialTimeout = 10 * time.Second

// srcOf — адрес приложения (для стека он «удалённый»).
func srcOf(id stack.TransportEndpointID) netip.AddrPort {
	return netip.AddrPortFrom(id.Remote.Addr().Unmap(), id.Remote.Port())
}

// appConn — соединение приложения внутри стека; Abort отправляет ему RST.
type appConn struct {
	*gonet.TCPConn
	ep tcpip.Endpoint
}

func (c appConn) Abort() { c.ep.Abort() }

// lookupOwner спрашивает систему о приложении-владельце в фоне.
// Канал получает ровно одно значение (возможно, "").
func (t *Tunnel) lookupOwner(proto policy.Proto, src, dst netip.AddrPort) <-chan string {
	ch := make(chan string, 1)
	if t.cfg.Owner == nil {
		ch <- ""
		return ch
	}
	// Не больше ownerSlots вызовов одновременно: если система отвечает медленно,
	// не копим потоки, а обходимся без имени приложения.
	select {
	case t.ownerSem <- struct{}{}:
	default:
		t.cfg.Stats.OwnerSkipped.Add(1)
		ch <- ""
		return ch
	}
	go func() {
		defer func() { <-t.ownerSem }()
		defer logx.Recover("owner")
		if t.ctx.Err() != nil {
			ch <- ""
			return
		}
		ch <- t.cfg.Owner(proto, src, dst)
	}()
	return ch
}

func waitOwner(ch <-chan string, d time.Duration) (string, bool) {
	if d <= 0 {
		select {
		case app := <-ch:
			return app, true
		default:
			return "", false
		}
	}
	select {
	case app := <-ch:
		return app, true
	case <-time.After(d):
		return "", false
	}
}

// dnsInput — что известно о сервере по DNS.
func (t *Tunnel) dnsInput(dst netip.AddrPort, buf []string) policy.Input {
	names, partial := t.cfg.DNS.Names().Get(buf, dst.Addr())
	return policy.Input{DNSNames: names, DNSPartial: partial, Dst: dst.Addr()}
}

// dial открывает исходящее соединение по выбранному маршруту.
func (t *Tunnel) dial(out policy.Outbound, dst netip.AddrPort) (net.Conn, error) {
	if out == policy.OutWG {
		wg := t.wgOut()
		if wg == nil {
			return nil, errWGNotReady
		}
		ctx, cancel := context.WithTimeout(t.ctx, wgDialTimeout)
		defer cancel()
		return wg.DialTCP(ctx, dst)
	}
	return t.cfg.Dialer.DialTCP(t.ctx, dst)
}

// dialUDP — «подключённый» UDP-сокет по выбранному маршруту.
func (t *Tunnel) dialUDP(out policy.Outbound, dst netip.AddrPort) (net.Conn, error) {
	if out == policy.OutWG {
		wg := t.wgOut()
		if wg == nil {
			return nil, errWGNotReady
		}
		return wg.DialUDP(t.ctx, dst)
	}
	return t.cfg.Dialer.DialUDP(t.ctx, dst)
}

// counters — общие счётчики байт для маршрута.
func (t *Tunnel) counters(out policy.Outbound) (up, down []*atomic.Int64) {
	st := t.cfg.Stats
	if out == policy.OutWG {
		return []*atomic.Int64{&st.BytesUp, &st.ServerUp}, []*atomic.Int64{&st.BytesDown, &st.ServerDown}
	}
	return []*atomic.Int64{&st.BytesUp, &st.DirectUp}, []*atomic.Int64{&st.BytesDown, &st.DirectDown}
}

// handleTCP вызывается gVisor в отдельной горутине на каждый новый SYN.
//
//  1. Метка по DNS и сетям (и по приложению, если в настройках есть блокировки:
//     тогда ответ системы ждём до подключения). Блок на SYN — только при уверенной метке.
//  2. Подключение к серверу, затем приём соединения приложения: если сервер
//     недоступен, приложение сразу получает RST.
//  3. На портах из sniffPorts — «кто заговорит первым». Если приложение прислало
//     ClientHello / HTTP-запрос, дочитываем его и уточняем метку по SNI / Host.
//  4. Решение по полной метке; первый пакет и ответ сервера уходят в relay первыми.
func (t *Tunnel) handleTCP(r *tcp.ForwarderRequest) {
	if !t.enter() {
		r.Complete(true)
		return
	}
	defer t.wg.Done()
	id := r.ID()
	dst, src := dstOf(id), srcOf(id)
	defer logx.Recover("tcp " + dst.String())

	pol := t.cfg.Policy.Load()
	st := t.cfg.Stats
	start := time.Now()

	if dst.Addr() == t.cfg.DNSAddr {
		t.handleDNSOverTCP(r, dst, start)
		return
	}

	var nameBuf [dns.MaxNamesPerIP]string
	in := t.dnsInput(dst, nameBuf[:0])
	ownerCh := t.lookupOwner(policy.TCP, src, dst)
	ownerDone := false
	if pol.HasBlock() {
		in.App, ownerDone = waitOwner(ownerCh, ownerWaitBeforeDial)
	}
	sniffable := pol.SniffPort(dst.Port()) && !t.SniffOff.Load()

	label := pol.Classify(in)
	var fc fbConn // AUTO: переход этого соединения на сервер
	t.markViaServer(pol, &in, label, &fc, false, dst)
	dec := pol.Decide(in, label, policy.TCP, dst.Port())
	var redirected net.Conn // AUTO: соединение к тому же имени по адресу из DNS сервера
	if t.serverDeadFor(dec, label, dst) {
		// Через сервер это место не отдаёт данные, а напрямую путь плохой.
		// Имя известно — тот же сайт по адресу из DNS сервера; иначе RST
		// сразу: приложение уйдёт на запасной узел, а не будет ждать.
		if c, _, err := t.redirectViaServer(label, in.App, dst); err == nil {
			redirected = c
			fc.reason = "адрес DNS провайдера недоступен через сервер — другой адрес имени по DNS сервера"
		} else {
			st.AutoServerDeadRefused.Add(1)
			logx.Every("srv-dead "+placeOf(dst), 10*time.Second, logx.Info,
				"%s tcp [%s] %s: место и через сервер не отдаёт данные → RST на SYN, приложение уйдёт на другой узел", fbTag, who(label, in.App), dst)
			r.Complete(true)
			return
		}
	}
	if d, ok := t.takeQUICReject(dst.Addr(), start); ok {
		st.QUICFallbacks.Add(1)
		st.QUICFallbackMsSum.Add(d.Milliseconds())
		if ms := d.Milliseconds(); ms > st.QUICFallbackMsMax.Load() {
			st.QUICFallbackMsMax.Store(ms)
		}
		logx.Infof("QUIC → TCP [%s] %s: TCP к этому адресу через %d мс после отказа QUIC (приложение может открывать TCP и параллельно с QUIC)", label, dst, d.Milliseconds())
	}
	if dec.Out == policy.OutBlock && pol.Certain(in, label, sniffable) {
		st.Blocked.Add(1)
		logx.Infof("tcp [%s] %s: блок по настройкам → RST приложению", who(label, in.App), dst)
		r.Complete(true)
		return
	}

	out := dec.Out
	if out == policy.OutBlock {
		out = policy.OutDirect // метка не уверенная: решим после первого пакета
	}
	// Здоровье узлов: видеоузел в карантине — RST без подключения, чтобы
	// приложение быстрее ушло на запасной узел (этап 2; по умолчанию — тень).
	var nc nodeCtx
	// Через сервер здоровье узлов не касается: оно про путь через провайдера.
	if out != policy.OutWG && t.admitNode(&nc, pol, in, label, dec, dst) {
		r.Complete(true)
		return
	}
	defer t.nodeEnd(&nc)
	var remote net.Conn
	var err error
	if redirected != nil {
		remote, out = redirected, policy.OutWG
		t.nodeEnd(&nc)
		nc = nodeCtx{}
	} else if dec.Bypass && out == policy.OutDirect && t.autoFB(pol) {
		// AUTO, группа с обходом: гонка прямого пути и сервера (сервер — если
		// прямой не подключился за порог). Приложение ещё ждёт ответа на свой
		// SYN и разницы не увидит, кроме задержки.
		var viaSrv bool
		remote, viaSrv, err = t.raceConnect(pol, dst, label, in.App, &fc, start)
		if err == nil && viaSrv {
			out = policy.OutWG
			t.nodeEnd(&nc) // здоровье узлов — только для пути через провайдера
			nc = nodeCtx{}
		}
	} else if out == policy.OutWG && fc.via != "" && t.autoFB(pol) {
		// Через сервер по памяти переходов: короткий срок и переадресация по
		// DNS сервера, если адрес от DNS провайдера через сервер недоступен.
		remote, err = t.dialMemoryServer(label, in.App, dst, &fc)
	} else {
		remote, err = t.dial(out, dst)
	}
	if err != nil {
		reason := st.DialError(err)
		if reason != "canceled" {
			if !ownerDone {
				in.App, _ = waitOwner(ownerCh, ownerWaitAfterDial)
				label = pol.Classify(in)
			}
			logx.Every("tcp-fail "+reason+" "+t.groupKey(dst), dialLogEvery, logx.Info,
				"tcp [%s] %s: не подключается (%s) за %d мс → RST приложению",
				who(label, in.App), dst, reason, time.Since(start).Milliseconds())
			if dec.Bypass && out == policy.OutDirect && isBlock(err) {
				t.bypassFailed(pol, label, dst, "подключение: "+reason)
			}
		}
		r.Complete(true)
		return
	}
	connectMs := time.Since(start).Milliseconds()

	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		// Приложение уже бросило это соединение (например, подключилось по
		// другому адресу раньше) — штатная ситуация.
		st.AppAbandoned.Add(1)
		logx.Debugf("tcp %s: приложение не дождалось подключения (%v)", dst, terr)
		remote.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	client := appConn{gonet.NewTCPConn(&wq, ep), ep}

	// Исходящее соединение может смениться при повторе обхода: сброс сессии
	// должен оборвать текущее, а ctx — прервать ещё идущие попытки.
	box := &connBox{}
	box.Store(remote)
	bctx, bcancel := context.WithCancel(t.ctx)
	defer bcancel()
	sess := &session{proto: "tcp", dst: dst, start: start}
	sess.viaServer.Store(out == policy.OutWG)
	sess.abort = func() {
		bcancel()
		relay.Abort(client)
		if c := box.Load(); c != nil {
			relay.Abort(c)
		}
	}
	if !t.track(sess) {
		sess.abort()
		return
	}
	defer t.untrack(sess)

	if !ownerDone {
		in.App, _ = waitOwner(ownerCh, ownerWaitAfterDial)
	}
	if in.App == "" {
		st.OwnerUnknown.Add(1)
	}

	var first sniff.First
	var serverFirst []byte
	if sniffable {
		var appErr, srvErr error
		first, serverFirst, appErr, srvErr = t.whoSpeaksFirst(client, remote, pol)
		if r := sess.reset.Load(); r != nil {
			logx.Infof("tcp [%s] %s: оборвано до первого пакета: %s", who(label, in.App), dst, *r)
			return
		}
		// Сброс (RST) одной стороны передаём другой сбросом, а не тихим закрытием:
		// повторное чтение после RST вернуло бы EOF, и relay закрыл бы соединение штатно.
		if srvErr != nil {
			relay.Abort(client)
			remote.Close()
			logx.Infof("tcp [%s] %s %s: ошибка со стороны сервера до первого пакета: %v → RST приложению",
				who(label, in.App), dst, out, srvErr)
			return
		}
		if appErr != nil {
			relay.Abort(remote)
			client.Close()
			logx.Debugf("tcp [%s] %s: приложение оборвало соединение до первого пакета: %v", who(label, in.App), dst, appErr)
			return
		}
		if first.Host != "" {
			in.SNI = first.Host
			in.ECH = first.Hello.HasECH
		}
		switch {
		case len(serverFirst) > 0:
			st.ServerFirst.Add(1)
		case first.Incomplete:
			st.SniffIncomplete.Add(1)
		}
		if first.Hello.HasECH {
			st.ECHSeen.Add(1)
		}
	}
	pol = t.cfg.Policy.Load() // настройки могли смениться, пока ждали первый пакет
	label = pol.Classify(in)
	t.markViaServer(pol, &in, label, &fc, true, dst)
	if fc.probe {
		// Проба без итога отпускается сразу, а не держит группу на сервере до
		// fbProbeTimeout — но только после всех итогов этого соединения:
		// afterBypass (синхронно) и попыток обхода, доигрываемых в фоне после
		// перехода на сервер (fc.late). Итог сам снимает пробу (Fail, Weak,
		// Success), тогда ProbeEnd ничего не делает.
		defer func() {
			k, at := fc.probeKey, fc.probeAt
			go func() {
				defer logx.Recover("AUTO: конец пробы " + dst.String())
				fc.late.Wait()
				if t.fb.ProbeEnd(k, at) {
					logx.Infof("%s [%s]: проба обхода (%s) закрылась без итога → пробует следующее соединение к узлу", fbBackTag, k, dst)
				}
			}()
		}()
	}
	dec = pol.Decide(in, label, policy.TCP, dst.Port())
	sess.setService(label)
	// Метка из DNS при ECH-фолбэке (Chrome шлёт GREASE ECH всегда) может быть
	// чужой — по ней не блокируем.
	if dec.Out == policy.OutBlock && label.Source == policy.SourceDNS && in.SNI != "" {
		dec.Out = policy.OutDirect
	}
	if dec.Out == policy.OutBlock {
		st.Blocked.Add(1)
		logx.Infof("tcp [%s] %s: блок по настройкам после первого пакета → RST", who(label, in.App), dst)
		sess.abort()
		return
	}
	// Маршрут выбран до SNI — по DNS. Если полная метка требует другого пути
	// (режим AUTO: сервис с обходом за адресом без имени в нашем DNS или наоборот),
	// переподключаемся, пока сервер ничего не прислал: первый пакет приложения
	// ещё у нас и уйдёт уже по правильному пути.
	var spare *wgSpare // AUTO: запасной путь через сервер на случай неудачи обхода
	defer func() { spare.close() }()
	if (dec.Out == policy.OutWG) != (out == policy.OutWG) && fc.reason == "" {
		want := dec.Out
		if len(serverFirst) > 0 {
			logx.Infof("tcp [%s] %s: по SNI маршрут %s, но сервер уже ответил по пути %s — оставляем", who(label, in.App), dst, want, out)
		} else if keep := t.rerouteToBypass(pol, dec, out, want, dst, label, in.App, &fc, start); keep {
			// Прямой путь не подключился — остаёмся на уже открытом через сервер.
		} else {
			nr, err := fc.rerouted, error(nil)
			if nr == nil {
				nr, err = t.dial(want, dst)
			}
			if err != nil {
				reason := st.DialError(err)
				logx.Every("tcp-reroute-fail "+reason+" "+t.groupKey(dst), dialLogEvery, logx.Info,
					"tcp [%s] %s: по SNI маршрут %s, но не подключается (%s) → RST приложению", who(label, in.App), dst, want, reason)
				sess.abort()
				return
			}
			old := remote
			remote = nr
			box.Store(remote)
			if out == policy.OutWG && dec.Bypass && t.autoFB(pol) {
				spare = spareOf(old) // чистое соединение через сервер — запасным на время обхода
			} else {
				old.Close()
			}
			logx.Debugf("tcp [%s] %s: маршрут уточнён по SNI: %s → %s", who(label, in.App), dst, out, want)
			if want == policy.OutWG {
				t.nodeEnd(&nc) // здоровье узлов — только для пути через провайдера
				nc = nodeCtx{}
			}
			out = want
			sess.viaServer.Store(out == policy.OutWG)
		}
	}
	var bypassInfo string
	var bypassKey bypass.Key
	var winner string
	// Обход — только для целого ClientHello: недочитанный сервер всё равно не примет.
	if dec.Bypass && out != policy.OutWG && first.Kind == sniff.KindTLS && first.Host != "" && first.Hello.Complete && !first.Incomplete &&
		len(serverFirst) == 0 && t.cfg.Selector != nil {
		bypassKey = bypassKeyOf(t.netKey(), label)
		autoFB := t.autoFB(pol)
		if autoFB && spare == nil {
			// Запасной путь через сервер на время обхода: при неудаче переход без
			// ожидания подключения. Стратегия группы не подтверждена, это проба
			// или недавние неудачи — сразу; подтверждена — если обход не ответил
			// за spareDelay (обычно ответит раньше, и запасной не откроется).
			_, confirmed := t.cfg.Selector.Known(bypassKey)
			after := spareDelay
			if !confirmed || fc.probe || t.fb.Risky(fbKeyOf(bypassKey.Net, label)) {
				after = 0
			}
			spare = t.preDialWG(dst, after)
		}
		nr, pending, info, win, ok := t.runBypass(bctx, pol, bypassKey, first, label, in.App, dst, remote, box, &fc.late)
		switch {
		case ok:
			// ClientHello уже ушёл в Establish — учитываем его в счётчиках.
			sent := int64(len(first.Raw))
			sess.flow.Up.Add(sent)
			for _, c := range []*atomic.Int64{&st.BytesUp, &st.DirectUp} {
				c.Add(sent)
			}
			remote, serverFirst, bypassInfo, winner = nr, pending, info, win
			first.Raw = nil
			box.Store(remote)
			spare.close() // TLS-сеанс теперь на прямом пути — запасной не понадобится
			spare = nil
		case autoFB && bctx.Err() == nil && sess.reset.Load() == nil && t.netKey() == bypassKey.Net:
			// AUTO: ответа сервера приложению ещё не было — то же соединение
			// через сервер, с тем же ClientHello (first.Raw обход не трогает).
			t0 := time.Now()
			wc, how, err := t.dialServerFallback(dst, spare)
			spare = nil
			if err != nil {
				if rc, rerr := t.retryViaServerDNS(label, in.App, dst, err, bypassKey.Net); rerr == nil {
					wc, err, how = rc, nil, how+" → адрес имени по DNS сервера"
				}
			}
			if err != nil {
				logx.Infof("%s обход [%s] %s: %s, и сервер недоступен (%s: %v) → RST приложению", fbTag, who(label, in.App), dst, info, how, err)
				relay.Abort(client)
				return
			}
			remote, out, serverFirst = wc, policy.OutWG, nil
			box.Store(remote)
			sess.viaServer.Store(true)
			t.nodeEnd(&nc) // здоровье узлов — только для пути через провайдера
			nc = nodeCtx{}
			fc.reason = "обход " + info
			total := time.Since(start)
			st.AutoFallbackConns.Add(1)
			st.AutoSwitchN.Add(1)
			st.AutoSwitchMsSum.Add(total.Milliseconds())
			logx.Infof("%s обход [%s] %s: %s → сервер за %d мс (%s) — переход за %d мс от SYN, приложению ещё ничего не отдано, TLS продолжится через сервер",
				fbTag, who(label, in.App), dst, info, time.Since(t0).Milliseconds(), how, total.Milliseconds())
		case dec.Learn && pol.Config().Mode == policy.ModeDirect && bctx.Err() == nil && sess.reset.Load() == nil:
			// Самообучение в DIRECT: ни одна ступень не прошла (медленный сервер,
			// законный alert) — соединение как есть, без приёмов, как шло до
			// самообучения (первый пакет обход не трогает); сервер не используется.
			c, err := t.dial(policy.OutDirect, dst)
			if err != nil {
				logx.Infof("обход [%s] %s: %s, и прямое подключение как есть не удалось (%v) → RST приложению", who(label, in.App), dst, info, err)
				relay.Abort(client)
				return
			}
			remote, serverFirst = c, nil
			box.Store(remote)
			logx.Every("learn-plain "+bypassKey.Group, 30*time.Second, logx.Info,
				"обход [%s] %s: %s → самообучение: соединение как есть, без приёмов", who(label, in.App), dst, info)
		default:
			why := "режим DIRECT: на сервер не переключаемся"
			switch {
			case pol.Config().Mode != policy.ModeAuto:
			case t.wgOut() == nil:
				why = "AUTO, но сервер не поднят"
			case !t.autoFB(pol):
				why = "AUTO, но сервер не отвечает — остаёмся на обходе"
			default:
				why = "AUTO, но соединение сброшено или сеть сменилась"
			}
			logx.Every("bypass-fail "+bypassKey.Service+"·"+bypassKey.Group+" "+dst.Addr().String(), 30*time.Second, logx.Info,
				"обход [%s] %s: %s → RST приложению (%s)", who(label, in.App), dst, info, why)
			if bctx.Err() == nil && t.netKey() == bypassKey.Net {
				t.bypassFailed(pol, label, dst, info)
			}
			relay.Abort(client)
			return
		}
	}
	spare.close() // обход не применялся или удался — запасной путь не нужен
	spare = nil
	// В журнале — почему соединение через сервер (переход или память AUTO).
	switch {
	case winner == "" && fc.reason != "":
		bypassInfo = "переход на сервер: " + fc.reason
	case winner == "" && out == policy.OutWG && fc.via != "":
		bypassInfo = fc.via
	}

	up, down := t.counters(out)
	st.TCPTotal.Add(1)
	st.TCPActive.Add(1)
	relayDone := make(chan struct{})
	watchDone := make(chan struct{}) // сторож вышел: его последние события учтены
	var watch *bypassWatch
	if winner != "" {
		t.nodeSeen(&nc, pol, label, dst, first.Host)
		watch = t.newBypassWatch(bypassKey, winner, dst, remote, &sess.flow, first.Host, pol.Watch(), &nc)
		go func() {
			defer close(watchDone)
			t.watchBypass(watch, relayDone, sess)
		}()
	}
	// Хронология потока — для сервисов с обходом (диагностика старта видео).
	var tl *flowTimeline
	if dec.Bypass || fc.reason != "" || fc.via != "" {
		tl = newFlowTimeline(start)
	}
	skipUp := len(first.Raw) // ClientHello без обхода — не запрос приложения
	var sw *serverWatch      // AUTO: соединение через сервер к узлу видео
	if out == policy.OutWG && pol.Group(label.Service, label.Group).IsMedia() && t.autoFB(pol) {
		sw = &serverWatch{}
		if len(first.Raw) > 0 && len(serverFirst) == 0 {
			// ClientHello уйдёт через сервер первым (skipUp: в observeUp его
			// не видно) — сервер должен ответить на него.
			sw.armHello(time.Now())
		}
		if tl == nil {
			tl = newFlowTimeline(start)
		}
	}
	observeUp := func(b []byte) {
		if skipUp > 0 { // вызовы вверх идут по порядку из одной горутины
			n := min(skipUp, len(b))
			skipUp -= n
			b = b[n:]
		}
		if len(b) == 0 {
			return
		}
		now := time.Now()
		if sw != nil {
			sw.observeUp(len(b), now)
		}
		if watch != nil {
			watch.observeUp(b, now)
		}
		if tl != nil {
			tl.up(len(b), now)
		}
	}
	// AUTO: первые данные через сервер после неудачи — время восстановления (ТЗ).
	recoverOnce := out == policy.OutWG && (fc.reason != "" || fc.via != "")
	recoverKey, recoverHow, switched := fbKeyOf(t.netKey(), label), fc.reason, fc.reason != ""
	if !switched {
		recoverHow = fc.via
	}
	var recoverDown int
	observeDown := func(b []byte) {
		now := time.Now()
		if sw != nil {
			sw.observeDown(len(b))
		}
		// Восстановление — по настоящим данным, а не по байтам TLS-рукопожатия.
		if recoverOnce {
			// Переведённое соединение: путь восстановлен, как только сервер
			// ответил (рукопожатие TLS продолжилось). Переподключение после
			// зависания — по настоящим данным, не по байтам рукопожатия; иначе
			// в замер попал бы и простой соединений, открытых заранее.
			need := recoverBytes
			if switched {
				need = 1
			}
			if recoverDown += len(b); recoverDown >= need {
				recoverOnce = false
				t.fbRecovered(recoverKey, dst, recoverHow, switched, start)
			}
		}
		t.nodeActive(&nc, len(b), now)
		if watch != nil {
			watch.observeDown(b, now)
		}
		if tl != nil {
			tl.down(b, now)
		}
	}
	// Конец передачи стороны — время FIN для профиля Onesie (итог соединения
	// после FIN сервера ждёт приложение до halfCloseIdle).
	var observeEOF func(string)
	if watch != nil {
		observeEOF = func(side string) { watch.tr.EOF(side == relay.SideServer, time.Now()) }
	}
	if watch == nil && tl == nil && sw == nil {
		observeUp, observeDown = nil, nil
	}
	// Перед закрытием сокета — последний снимок пробы пути (pathprobe.go).
	var beforeClose func()
	if watch != nil {
		beforeClose = watch.pathProbeEnd
	}
	if sw != nil {
		go t.watchServerPath(sw, relayDone, sess, label, in.App, dst)
	}
	relayRemote := remote
	if winner != "" && pol.DebugFail(label) == policy.DebugFailStall {
		// Отладка: после рукопожатия узел отдаёт немного, затем DPI «съедает»
		// всё входящее — фильтр сокета, как настоящая блокировка: сторож видит
		// тишину и в сокете, и в потоке к приложению.
		c := remote
		relayRemote = newAfterBytes(remote, debugStallBytes, func() {
			if err := blackhole(c); err != nil {
				logx.Warnf("ОТЛАДКА [%s] %s: фильтр сокета не поставлен: %v", who(label, in.App), dst, err)
			}
		})
		logx.Infof("ОТЛАДКА [%s] %s: обход сломан (stall) — после %d КБ ответы узла отбрасываются", who(label, in.App), dst, debugStallBytes>>10)
	}
	res := relay.TCP(client, relayRemote, relay.Opts{
		Flow:          &sess.flow,
		Up:            up,
		Down:          down,
		HalfCloseIdle: halfCloseIdle,
		PrefixUp:      first.Raw,
		PrefixDown:    serverFirst,
		ObserveDown:   observeDown,
		ObserveUp:     observeUp,
		ObserveEOF:    observeEOF,
		BeforeClose:   beforeClose,
	})
	end := time.Now()
	st.TCPActive.Add(-1)
	close(relayDone)
	if watch != nil {
		// Итог соединения и освобождение пробы — после последних событий сторожа.
		select {
		case <-watchDone:
		case <-time.After(time.Second):
		}
	}
	if watch != nil {
		if ms := watch.ttfbMs.Load(); ms >= 0 {
			bypassInfo += fmt.Sprintf(", ttfb %d мс", ms)
		}
	}
	if watch != nil {
		t.afterBypass(watch, res, sess, time.Since(start))
	}

	if res.Err == relay.ErrHalfCloseIdle {
		st.HalfCloseIdles.Add(1)
	}
	flowInfo := ""
	if tl != nil {
		flowInfo = " | " + tl.Summary(end)
		if watch != nil {
			if s := watch.tr.Summary(); s != "" {
				flowInfo += "; " + s
			}
			// До onesie: разбор журнала (ytcause.py) берёт всё после «; onesie: ».
			if s := watch.tr.LiveSummary(); s != "" {
				flowInfo += "; " + s
			}
			if s := watch.tr.OnesieSummary(); s != "" {
				flowInfo += "; " + s
			}
			if p := watch.probe.Load(); p != nil {
				flowInfo += "; " + p.summary(pathProbeSummaryWait)
			}
		}
	}
	logx.Infof("tcp [%s] %s %s%s: подкл. %d мс%s, ↑%s ↓%s, %s, %s%s",
		who(label, in.App), dst, out, bypassMark(dec, bypassInfo), connectMs, firstInfo(first, serverFirst, bypassInfo != ""),
		size(res.Up), size(res.Down), end.Sub(start).Round(100*time.Millisecond), endReason(res, sess), flowInfo)
}

// who — метка для журнала с приложением: «YouTube·video host (приложение+SNI)»
// или «host · com.android.chrome», если сервис определён не по приложению.
func who(l policy.Label, app string) string {
	s := l.String()
	if app != "" && l.Source != policy.SourceApp {
		s += " · " + app
	}
	return s
}

func bypassMark(d policy.Decision, info string) string {
	switch {
	case info != "":
		return " (" + info + ")"
	case d.Bypass:
		return " (обход не применялся)"
	case d.Note != "":
		return " (" + d.Note + ")"
	}
	return ""
}

// firstInfo — что было в первом пакете, для журнала (без байтов нагрузки).
func firstInfo(f sniff.First, serverFirst []byte, bypassed bool) string {
	switch {
	case len(serverFirst) > 0 && !bypassed:
		return ", первым ответил сервер"
	case f.Kind == sniff.KindTLS:
		h := f.Hello
		s := fmt.Sprintf(", ClientHello %d Б", h.MsgLen)
		if h.HasPQ {
			s += " PQ"
		}
		if h.HasECH {
			s += " ECH"
		}
		if h.HasPSK {
			s += " PSK" // возобновление сессии
		}
		if h.EarlyData {
			s += " 0-RTT"
		}
		if len(f.Raw) > h.FlightLen && h.FlightLen > 0 {
			s += fmt.Sprintf(" +%d Б после", len(f.Raw)-h.FlightLen)
		}
		if h.Records > 1 {
			s += fmt.Sprintf(" %d записи", h.Records)
		}
		if f.Incomplete {
			s += " неполный"
		}
		return s + fmt.Sprintf(" (%d чт./%d мс)", f.Reads, f.Elapsed.Milliseconds())
	case f.Kind == sniff.KindHTTP:
		return ", HTTP"
	}
	return ""
}

// whoSpeaksFirst ждёт, кто начнёт: приложение или сервер. Отдельного срока нет:
// предподключения приложений могут молчать долго, это нормально.
//   - Первым прислало байт приложение → дочитываем его первый пакет (sniff.ReadFirst).
//   - Первым ответил сервер → его байты уйдут приложению первыми, дальше обычный relay.
//
// appErr/srvErr — настоящие ошибки сторон (сброс и т. п.; не таймаут отмены и не EOF):
// их нужно передать другой стороне сбросом.
func (t *Tunnel) whoSpeaksFirst(client appConn, remote net.Conn, pol *policy.Engine) (f sniff.First, serverFirst []byte, appErr, srvErr error) {
	type res struct {
		n   int
		err error
	}
	var appBuf [1]byte
	srvBuf := make([]byte, serverFirstMax)
	appCh, srvCh := make(chan res, 1), make(chan res, 1)
	go func() { n, err := client.Read(appBuf[:]); appCh <- res{n, err} }()
	go func() { n, err := remote.Read(srvBuf); srvCh <- res{n, err} }()

	cancel := func(c interface{ SetReadDeadline(time.Time) error }, ch chan res) res {
		c.SetReadDeadline(time.Now())
		r := <-ch
		c.SetReadDeadline(time.Time{})
		return r
	}
	realErr := func(err error) error {
		if err == nil || errors.Is(err, io.EOF) || isTimeout(err) {
			return nil
		}
		return err
	}

	select {
	case a := <-appCh:
		s := cancel(remote, srvCh)
		if e := realErr(s.err); e != nil && s.n == 0 {
			return sniff.First{Raw: appBuf[:a.n], Kind: sniff.KindOther}, nil, nil, e
		}
		if s.n > 0 { // сервер успел ответить почти одновременно — считаем, что первым
			return sniff.First{Raw: appBuf[:a.n], Kind: sniff.KindOther}, srvBuf[:s.n], nil, nil
		}
		if a.n == 0 {
			return sniff.First{}, nil, realErr(a.err), nil
		}
		cfg := pol.Config().Bypass
		f, err := sniff.ReadFirst(client, appBuf[:1], time.Duration(cfg.FirstReadMs)*time.Millisecond, cfg.MaxFirstBytes)
		return f, nil, realErr(err), nil
	case s := <-srvCh:
		a := cancel(client, appCh)
		first := sniff.First{Raw: append([]byte(nil), appBuf[:a.n]...), Kind: sniff.KindOther}
		if e := realErr(s.err); e != nil && s.n == 0 {
			return first, nil, nil, e
		}
		if e := realErr(a.err); e != nil && a.n == 0 {
			return first, srvBuf[:s.n], e, nil
		}
		return first, srvBuf[:s.n], nil, nil
	case <-t.ctx.Done():
		client.SetReadDeadline(time.Now())
		remote.SetReadDeadline(time.Now())
		<-appCh
		<-srvCh
		return sniff.First{}, nil, nil, nil
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// handleDNSOverTCP — DNS через TCP к виртуальному DNS: в DNS сети, ответы учат кэш.
func (t *Tunnel) handleDNSOverTCP(r *tcp.ForwarderRequest, dst netip.AddrPort, start time.Time) {
	if dst.Port() != 53 {
		// DNS-over-TLS (853) к виртуальному DNS: отказываем сразу, Android
		// перейдёт на обычный DNS вместо ожидания таймаута.
		r.Complete(true)
		return
	}
	remote, up, err := t.cfg.DNS.DialTCP(t.ctx)
	if err != nil {
		t.cfg.Stats.DialError(err)
		logx.Every("dns-tcp-fail", dialLogEvery, logx.Info, "DNS через TCP: сервер сети недоступен (%v) → RST", err)
		r.Complete(true)
		return
	}
	remote = t.cfg.DNS.WrapTCP(remote)
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		remote.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	client := appConn{gonet.NewTCPConn(&wq, ep), ep}
	sess := &session{proto: "tcp", dst: dst, start: start}
	sess.abort = func() { relay.Abort(client); relay.Abort(remote) }
	if !t.track(sess) {
		sess.abort()
		return
	}
	defer t.untrack(sess)
	upC, downC := t.counters(policy.OutDirect)
	res := relay.TCP(client, remote, relay.Opts{Flow: &sess.flow, Up: upC, Down: downC, HalfCloseIdle: halfCloseIdle})
	logx.Debugf("DNS через TCP → %s: ↑%s ↓%s, %s", up, size(res.Up), size(res.Down), endReason(res, sess))
}

// endReason — чем закончилось соединение, для журнала.
func endReason(res relay.Result, s *session) string {
	if r := s.reset.Load(); r != nil {
		return "оборвано: " + *r
	}
	switch {
	case res.Err == relay.ErrHalfCloseIdle:
		return "закрыто: простой после полузакрытия"
	case res.Err != nil && res.ErrSide == relay.SideApp && strings.Contains(res.Err.Error(), "closed for send"):
		// Сервер ещё слал данные, а приложение уже закрыло соединение — обычное дело.
		return "закрыло приложение, не дочитав"
	case res.Err != nil && res.ErrSide == relay.SideServer:
		return fmt.Sprintf("ошибка со стороны сервера: %v", res.Err)
	case res.Err != nil:
		return fmt.Sprintf("ошибка со стороны приложения: %v", res.Err)
	case res.FirstEOF == relay.SideServer:
		return "закрыл сервер"
	default:
		return "закрыло приложение"
	}
}

// groupKey — по чему сворачивать одинаковые ошибки: по имени сайта (у сайта
// может быть много адресов), а если имя неизвестно — по IP.
func (t *Tunnel) groupKey(dst netip.AddrPort) string {
	if name := t.cfg.DNS.Names().Lookup(dst.Addr()); name != "" {
		return name
	}
	return dst.Addr().String()
}

type flowKey struct{ src, dst netip.AddrPort }

// udpAction — что делать с последующими пакетами потока, по которому уже решено.
type udpAction uint8

const (
	udpReject udpAction = iota + 1 // ICMP «порт недоступен»: приложение быстро уйдёт на TCP
	udpDrop                        // молча отбрасывать
)

type flowVerdict struct {
	exp    time.Time
	action udpAction
}

func (t *Tunnel) flowVerdict(k flowKey) udpAction {
	t.rejectMu.Lock()
	defer t.rejectMu.Unlock()
	v, ok := t.rejected[k]
	if !ok {
		return 0
	}
	if time.Now().After(v.exp) {
		delete(t.rejected, k)
		return 0
	}
	return v.action
}

func (t *Tunnel) remember(k flowKey, a udpAction) {
	t.rejectMu.Lock()
	defer t.rejectMu.Unlock()
	now := time.Now()
	if len(t.rejected) > 1024 {
		for key, v := range t.rejected {
			if now.After(v.exp) {
				delete(t.rejected, key)
			}
		}
	}
	t.rejected[k] = flowVerdict{now.Add(rejectTTL), a}
}

// udpRefuse учитывает и пишет в журнал отказ потоку (один раз на поток).
func (t *Tunnel) udpRefuse(label policy.Label, app string, dst netip.AddrPort, a udpAction, block bool) {
	st := t.cfg.Stats
	what := "QUIC"
	if dst.Port() != 443 {
		what = "UDP"
	}
	switch {
	case block:
		st.Blocked.Add(1)
		logx.Every("udp-block "+label.Service, 10*time.Second, logx.Info,
			"udp [%s] %s: %s заблокирован по настройкам", who(label, app), dst, what)
	case a == udpDrop:
		st.QUICDropped.Add(1)
		logx.Every("quic-drop "+label.Service, 10*time.Second, logx.Info,
			"udp [%s] %s: %s отбрасывается по настройкам", who(label, app), dst, what)
	default:
		st.QUICRejected.Add(1)
		if dst.Port() == 443 {
			t.noteQUICReject(dst.Addr())
		}
		logx.Every("quic-reject "+label.Service, 10*time.Second, logx.Info,
			"udp [%s] %s: %s отклонён (ICMP) → приложение перейдёт на TCP", who(label, app), dst, what)
	}
}

// udpVerdict — нужно ли отказать потоку по решению: (действие, это блокировка).
// wgUp — устройство WireGuard поднято (иначе поток «через сервер» отклоняется).
func udpVerdict(pol *policy.Engine, in policy.Input, label policy.Label, dec policy.Decision, wgUp bool) (udpAction, bool) {
	switch {
	case dec.Out == policy.OutBlock && pol.Certain(in, label, false):
		return udpReject, true
	case dec.Out == policy.OutBlock:
		return 0, false // метка не уверенная (общий IP) — не блокируем
	case dec.QUIC == policy.QUICReject:
		return udpReject, false
	case dec.QUIC == policy.QUICDrop:
		return udpDrop, false
	case dec.Out == policy.OutWG && !wgUp:
		// Сервера нет: отказ ICMP, чтобы приложение не ждало.
		return udpReject, false
	}
	return 0, false
}

// quicNodeID — ключ «QUIC не работает» в учёте неудач по узлу.
const quicNodeID = "quic"

// udpVerdictFor — udpVerdict плюс QUIC с подделкой к узлу, где он недавно
// замерзал или молчал: отказ ICMP, чтобы приложение сразу шло на TCP.
func (t *Tunnel) udpVerdictFor(pol *policy.Engine, in policy.Input, label policy.Label, dec policy.Decision, dst netip.AddrPort) (udpAction, bool) {
	if a, block := udpVerdict(pol, in, label, dec, t.wgOut() != nil); a != 0 {
		return a, block
	}
	if t.serverDeadFor(dec, label, dst) {
		return udpReject, false // через сервер узел не отдаёт — QUIC тоже не туда
	}
	if dec.QUIC == policy.QUICFake && dst.Port() == 443 && t.nodeIsBad(t.netKey(), dst, quicNodeID) {
		return udpReject, false
	}
	return 0, false
}

// needOwnerForUDP: может ли решение по UDP-потоку зависеть от приложения-владельца.
// Если нет — пакеты идут сразу, а имя приложения нужно только для журнала.
func needOwnerForUDP(pol *policy.Engine, port uint16) bool {
	return pol.HasBlock() || port == 443
}

// handleUDP вызывается синхронно из обработки пакета: здесь нельзя ждать
// ответа системы о приложении. Поэтому:
//   - поток с уже принятым решением — сразу: reject → ICMP, drop → тихо;
//   - решение по DNS и сетям — сразу;
//   - по приложению — в горутине после приёма: если поток надо отклонить,
//     он закрывается и запоминается, и следующий пакет того же потока
//     (приложение повторит QUIC Initial) получит ICMP или будет отброшен.
func (t *Tunnel) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst, src := dstOf(id), srcOf(id)
	key := flowKey{src, dst}
	if dst.Addr() == t.cfg.DNSAddr && dst.Port() != 53 {
		return false
	}
	switch t.flowVerdict(key) {
	case udpReject:
		return false // ICMP
	case udpDrop:
		return true // пакет принят и отброшен
	}
	pol := t.cfg.Policy.Load()
	var nameBuf [dns.MaxNamesPerIP]string
	in := t.dnsInput(dst, nameBuf[:0])
	label := pol.Classify(in)
	t.markViaServerUDP(pol, &in, label, dst)
	dec := pol.Decide(in, label, policy.UDP, dst.Port())
	if dst.Addr() != t.cfg.DNSAddr {
		if a, block := t.udpVerdictFor(pol, in, label, dec, dst); a != 0 {
			t.remember(key, a)
			t.udpRefuse(label, "", dst, a, block)
			return a == udpDrop
		}
	}
	if !t.enter() {
		return false
	}

	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		logx.Warnf("udp %s: CreateEndpoint: %v", dst, terr)
		t.wg.Done()
		return true
	}
	client := gonet.NewUDPConn(&wq, ep)

	if dst.Addr() == t.cfg.DNSAddr {
		go func() {
			defer t.wg.Done()
			defer logx.Recover("dns")
			t.cfg.DNS.ServeUDP(t.ctx, client, dnsIdle)
		}()
		return true
	}

	go func() {
		defer t.wg.Done()
		defer logx.Recover("udp " + dst.String())
		st := t.cfg.Stats
		start := time.Now()
		gen := t.policyGen.Load()
		ownerCh := t.lookupOwner(policy.UDP, src, dst)

		if needOwnerForUDP(pol, dst.Port()) {
			// Решение может зависеть от приложения: ждём ответа системы.
			in.App, _ = waitOwner(ownerCh, ownerWaitBeforeDial)
			ownerCh = nil
			if in.App != "" {
				label = pol.Classify(in)
				t.markViaServerUDP(pol, &in, label, dst)
				dec = pol.Decide(in, label, policy.UDP, dst.Port())
				if a, block := t.udpVerdictFor(pol, in, label, dec, dst); a != 0 {
					if t.policyGen.Load() == gen { // решение по актуальным настройкам
						t.remember(key, a)
					}
					t.udpRefuse(label, in.App, dst, a, block)
					client.Close()
					return
				}
			}
		}

		remote, err := t.dialUDP(dec.Out, dst)
		if err != nil {
			reason := st.DialError(err)
			if reason != "canceled" {
				logx.Every("udp-fail "+reason+" "+t.groupKey(dst), dialLogEvery, logx.Info,
					"udp [%s] %s: не открывается (%s)", who(label, in.App), dst, reason)
			}
			client.Close()
			return
		}
		if dec.QUIC == policy.QUICFake && dst.Port() == 443 && dec.Out != policy.OutWG {
			// Подделки — прямо в исходящий сокет, до первого пакета приложения
			// (он ещё лежит в очереди и уйдёт из relay).
			for range udpFakes {
				remote.Write(udpFake)
			}
			st.QUICFaked.Add(1)
		}
		sess := &session{proto: "udp", dst: dst, start: start}
		sess.setService(label)
		sess.viaServer.Store(dec.Out == policy.OutWG)
		sess.abort = func() { client.Close(); remote.Close() }
		if !t.track(sess) {
			sess.abort()
			return
		}
		defer t.untrack(sess)

		up, down := t.counters(dec.Out)
		st.UDPTotal.Add(1)
		st.UDPActive.Add(1)
		watchDone := make(chan struct{})
		if dst.Port() == 443 {
			var onBad func(string)
			if dec.QUIC == policy.QUICFake && dec.Out != policy.OutWG { // через сервер подделок нет
				nk := t.netKey()
				onBad = func(why string) {
					// QUIC к этому узлу не работает: 10 минут отказываем (ICMP) —
					// приложение сразу уйдёт на TCP с обходом; текущий поток рвём.
					t.markNodeBad(nk, dst, quicNodeID)
					st.QUICFallback.Add(1)
					logx.Every("quic-fallback "+nodeKey(nk, dst), time.Minute, logx.Info,
						"udp [%s] %s: QUIC с подделкой не работает (%s) → узлу %s минут отказываем в QUIC, приложение перейдёт на TCP",
						who(label, in.App), dst, why, nodeBadTTL)
					sess.abort()
				}
			}
			go t.watchQUIC(&sess.flow, start, watchDone, func() string { return who(label, in.App) }, dst, onBad)
		}
		res := relay.UDP(client, remote, udpIdle, relay.Opts{Flow: &sess.flow, Up: up, Down: down})
		close(watchDone)
		st.UDPActive.Add(-1)

		if ownerCh != nil { // имя приложения — только для журнала
			if app, ok := waitOwner(ownerCh, 0); ok && app != "" {
				in.App = app
				label = pol.Classify(in)
			}
		}
		end := "закрыто по простою"
		if r := sess.reset.Load(); r != nil {
			end = "оборвано: " + *r
		} else if res.Err != nil && !errors.Is(res.Err, os.ErrDeadlineExceeded) {
			end = fmt.Sprintf("ошибка: %v", res.Err)
		}
		// Короткие UDP-обмены (NTP, STUN) не засоряют журнал.
		lvl := logx.Info
		if res.Up+res.Down < 4<<10 {
			lvl = logx.Debug
		}
		if logx.Enabled(lvl) {
			route := policy.OutDirect
			if dec.Out == policy.OutWG {
				route = policy.OutWG
			}
			logx.Emit(lvl, "core", fmt.Sprintf("udp [%s] %s %s: ↑%s ↓%s, %s, %s",
				who(label, in.App), dst, route, size(res.Up), size(res.Down), time.Since(start).Round(100*time.Millisecond), end))
		}
	}()
	return true
}

// watchQUIC следит за разрешённым QUIC-потоком и один раз пишет в журнал,
// если он похож на блокировку (детектор quicSilent).
func (t *Tunnel) watchQUIC(f *relay.Flow, start time.Time, done <-chan struct{}, label func() string, dst netip.AddrPort, onBad func(string)) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.ctx.Done():
			return
		case now := <-tick.C:
			s := quicState{
				UpPkts: f.UpPkts.Load(), DownPkts: f.DownPkts.Load(), DownBytes: f.Down.Load(),
				LastUp: time.Unix(0, f.LastUp.Load()), LastDown: time.Unix(0, f.LastDown.Load()),
			}
			if at := f.FirstUpAt.Load(); at != 0 {
				s.Start = time.Unix(0, at)
				s.QUICInitial = f.FirstUpByte.Load()-1 >= 0xC0
			}
			if f.DownPkts.Load() == 0 {
				s.LastDown = time.Time{}
			}
			if bad, why := quicSilent(s, now); bad {
				t.cfg.Stats.QUICSilent.Add(1)
				if onBad != nil {
					onBad(why)
					return
				}
				logx.Every("quic-silent "+dst.Addr().String(), time.Minute, logx.Info,
					"udp [%s] %s: QUIC без ответа (%s) — похоже на блокировку QUIC", label(), dst, why)
				return
			}
			if onBad != nil {
				if bad, why := quicFrozen(s, now); bad {
					onBad(why)
					return
				}
			}
			if now.Sub(start) > 15*time.Second {
				return // поток живой — дальше не следим
			}
		}
	}
}

// UDP-подделка перед QUIC (правило fake): готовый QUIC Initial для
// www.google.com (zapret2, MIT, см. fake/README.md), несколько раз — DPI
// разбирает первый Initial потока и видит разрешённое имя. Пустые датаграммы
// (как byedpi -a1) дома не помогли (2026-12-13).
const udpFakes = 3

//go:embed fake/quic_initial_www_google_com.bin
var udpFake []byte

// noteQUICReject запоминает время отказа QUIC к адресу, чтобы измерить,
// через сколько приложение придёт к нему же по TCP.
func (t *Tunnel) noteQUICReject(ip netip.Addr) {
	t.rejectMu.Lock()
	defer t.rejectMu.Unlock()
	if at, ok := t.quicRejectAt[ip]; ok && time.Since(at) < 10*time.Second {
		return // меряем от первого отказа в серии
	}
	if len(t.quicRejectAt) > 256 {
		clear(t.quicRejectAt)
	}
	t.quicRejectAt[ip] = time.Now()
}

// takeQUICReject: был ли недавно (≤ 10 с) отказ QUIC к этому адресу; забирает запись.
func (t *Tunnel) takeQUICReject(ip netip.Addr, now time.Time) (time.Duration, bool) {
	t.rejectMu.Lock()
	defer t.rejectMu.Unlock()
	at, ok := t.quicRejectAt[ip]
	if !ok {
		return 0, false
	}
	d := now.Sub(at)
	if d < 0 {
		return 0, false // это соединение началось раньше отказа — запись оставляем
	}
	delete(t.quicRejectAt, ip)
	if d > 10*time.Second {
		return 0, false
	}
	return d, true
}

// ClearUDPVerdicts забывает принятые решения по UDP-потокам (после смены настроек).
func (t *Tunnel) ClearUDPVerdicts() {
	t.rejectMu.Lock()
	clear(t.rejected)
	t.rejectMu.Unlock()
}

// PolicyChanged — настройки сменились: забыть решения по UDP-потокам и
// отметить новую версию настроек.
func (t *Tunnel) PolicyChanged() {
	t.policyGen.Add(1)
	t.ClearUDPVerdicts()
}

// ResetServices обрывает соединения перечисленных сервисов (после смены их настроек).
func (t *Tunnel) ResetServices(ids []string, reason string) int {
	t.mu.Lock()
	var list []*session
	for s := range t.sessions {
		if p := s.service.Load(); p != nil && slices.Contains(ids, *p) {
			list = append(list, s)
		}
	}
	t.mu.Unlock()
	for _, s := range list {
		s.reset.Store(&reason)
		s.abort()
	}
	return len(list)
}

// ResetServer обрывает соединения, идущие через сервер WireGuard (сервер сменился
// или отключён): приложения переподключатся через новый. Обход не трогаем.
func (t *Tunnel) ResetServer(reason string) int {
	t.mu.Lock()
	var list []*session
	for s := range t.sessions {
		if s.viaServer.Load() {
			list = append(list, s)
		}
	}
	t.mu.Unlock()
	for _, s := range list {
		s.reset.Store(&reason)
		s.abort()
	}
	return len(list)
}

func (s *session) setService(l policy.Label) {
	id, g := l.Service, l.Group
	s.service.Store(&id)
	s.group.Store(&g)
}

// ResetDirectGroups обрывает прямые соединения групп сервиса (AUTO: группы
// ушли на сервер вместе — приложение переподключится уже через сервер).
func (t *Tunnel) ResetDirectGroups(service string, groups []string, reason string) int {
	t.mu.Lock()
	var list []*session
	for s := range t.sessions {
		if s.viaServer.Load() {
			continue
		}
		sv, g := s.service.Load(), s.group.Load()
		if sv != nil && g != nil && *sv == service && slices.Contains(groups, *g) {
			list = append(list, s)
		}
	}
	t.mu.Unlock()
	for _, s := range list {
		s.reset.Store(&reason)
		s.abort()
	}
	return len(list)
}
