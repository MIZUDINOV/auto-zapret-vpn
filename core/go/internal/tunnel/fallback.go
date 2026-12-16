//go:build linux

package tunnel

// Режим AUTO: переход с обхода на сервер (WireGuard).
//
// Незаметно для приложения путь можно сменить, только пока ему не ушёл ни
// один байт ответа сервера: ClientHello приложения лежит у нас целиком
// (first.Raw), и его можно отправить через сервер в новом соединении. Так
// обрабатываются неудача обхода на рукопожатии и прямое подключение, которое
// не устанавливается. После старта TLS-сеанс привязан к прямому соединению:
// зависание тогда — обрыв (приложение сразу переподключается) и память
// autoFallback, чтобы переподключение пошло через сервер.

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"dev.zvpn/core/internal/bypass"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/policy"
	"dev.zvpn/core/internal/stats"
)

const (
	// fbConnectTimeout — прямое подключение группы с обходом в AUTO дольше —
	// через сервер (вместо 10 с обычного таймаута: ТЗ — неудачные попытки
	// ограничены по времени).
	fbConnectTimeout = 2500 * time.Millisecond
	// fbDialTimeout — подключение через сервер при переходе.
	fbDialTimeout = 3 * time.Second
)

// autoFB — режим AUTO и сервер поднят: переходить на сервер можно. В DIRECT
// никогда (ТЗ: «Обход» не переключается на сервер скрытно).
func (t *Tunnel) autoFB(pol *policy.Engine) bool {
	return pol != nil && pol.Config().Mode == policy.ModeAuto && t.wgOut() != nil
}

func fbKeyOf(net string, l policy.Label) fbKey {
	return fbKey{Net: net, Service: l.Service, Group: l.Group}
}

// fbConn — состояние перехода одного TCP-соединения.
type fbConn struct {
	probe    bool     // это соединение — проба обхода после срока
	probeKey fbKey    // для какой группы
	reason   string   // соединение уже переведено на сервер (почему); "" — нет
	rerouted net.Conn // прямое соединение, открытое rerouteToBypass
}

// markViaServer проставляет in.ViaServer по памяти неудач перед Decide.
// Решение принимается дважды: по DNS (sni == false) — без выдачи пробы (метка
// ещё может смениться по SNI, и проба повисла бы на чужой группе); по SNI —
// окончательно, здесь же выдаётся проба обхода после срока.
func (t *Tunnel) markViaServer(pol *policy.Engine, in *policy.Input, label policy.Label, fc *fbConn, sni bool) {
	in.ViaServer = ""
	if !t.autoFB(pol) || label.Service == "" {
		return
	}
	k := fbKeyOf(t.netKey(), label)
	if !sni {
		in.ViaServer = t.fb.Peek(k)
		return
	}
	if fc.probe && fc.probeKey == k {
		return // проба — обходом
	}
	via, probe := t.fb.Route(k)
	in.ViaServer = via
	if probe {
		fc.probe, fc.probeKey = true, k
		logx.Infof("AUTO [%s]: срок перехода на сервер истёк → это соединение пробует обход (запасной путь — сервер)", k)
	}
}

// markViaServerUDP — то же для QUIC, без пробы: проба — только по TCP, где
// есть запасной путь и подтверждение данными.
func (t *Tunnel) markViaServerUDP(pol *policy.Engine, in *policy.Input, label policy.Label) {
	in.ViaServer = ""
	if !t.autoFB(pol) || label.Service == "" {
		return
	}
	in.ViaServer = t.fb.Peek(fbKeyOf(t.netKey(), label))
}

// fbFail — неудача обхода в AUTO (рукопожатие, подключение, зависание).
func (t *Tunnel) fbFail(pol *policy.Engine, key bypass.Key, dst netip.AddrPort, kind string) {
	if pol == nil || pol.Config().Mode != policy.ModeAuto {
		return
	}
	k := fbKey{Net: key.Net, Service: key.Service, Group: key.Group}
	ev := t.fb.Fail(k, dst.Addr().String(), kind)
	if !ev.Activated {
		return
	}
	t.cfg.Stats.AutoFallbackOn.Add(1)
	logx.Infof("AUTO [%s]: обход не работает (%s) → новые соединения группы через сервер на %s, затем проба обхода", k, ev.Reason, ev.TTL)
	t.ClearUDPVerdicts() // QUIC группы — тоже через сервер, без 30 с старых отказов
}

// fbSuccess — обход подтверждён реальными данными.
func (t *Tunnel) fbSuccess(key bypass.Key) {
	k := fbKey{Net: key.Net, Service: key.Service, Group: key.Group}
	if ev := t.fb.Success(k); ev.Restored {
		t.cfg.Stats.AutoFallbackOff.Add(1)
		logx.Infof("AUTO [%s]: обход снова работает (подтверждён данными) → группа снова напрямую", k)
		t.ClearUDPVerdicts()
	}
}

// SyncFallbackStats — текущее число групп через сервер (для zvStats).
func (t *Tunnel) SyncFallbackStats() {
	t.cfg.Stats.AutoFallbackNow.Store(int64(t.fb.Active()))
}

// ForgetFallback — смена сети или режима: все группы снова начинают с обхода.
func (t *Tunnel) ForgetFallback(why string) {
	if n := t.fb.Forget(); n > 0 {
		logx.Infof("AUTO: %s → групп, шедших через сервер, %d — снова пробуем обход", why, n)
		t.ClearUDPVerdicts()
	}
}

// wgSpare — запасное соединение через сервер, открытое заранее, пока идёт
// обход: при неудаче переход без ожидания подключения. Не понадобилось —
// закрывается.
type wgSpare struct {
	mu    sync.Mutex
	ch    chan net.Conn // результат подключения (nil — не удалось)
	conn  net.Conn      // уже готовое соединение
	taken bool
}

// preDialWG открывает запасной путь через сервер в фоне.
func (t *Tunnel) preDialWG(dst netip.AddrPort) *wgSpare {
	s := &wgSpare{ch: make(chan net.Conn, 1)}
	go func() {
		var c net.Conn
		if wg := t.wgOut(); wg != nil {
			ctx, cancel := context.WithTimeout(t.ctx, fbDialTimeout)
			var err error
			if c, err = wg.DialTCP(ctx, dst); err != nil {
				c = nil
			}
			cancel()
		}
		s.ch <- c
	}()
	t.cfg.Stats.AutoSpareDials.Add(1)
	return s
}

// spareOf — уже открытое соединение через сервер (маршрут уточнён по SNI на
// прямой: прежнее соединение через сервер не закрываем, а держим запасным).
func spareOf(c net.Conn) *wgSpare { return &wgSpare{conn: c} }

// take отдаёт запасное соединение, ожидая его не дольше wait; nil — нет.
func (s *wgSpare) take(wait time.Duration) net.Conn {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken {
		return nil
	}
	s.taken = true
	if s.conn != nil {
		return s.conn
	}
	select {
	case c := <-s.ch:
		return c
	case <-time.After(wait):
		go closeLate(s.ch)
		return nil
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
	if s.conn != nil {
		s.conn.Close()
		return
	}
	go closeLate(s.ch)
}

func closeLate(ch chan net.Conn) {
	if c := <-ch; c != nil {
		c.Close()
	}
}

// dialServerFallback — соединение через сервер для перехода: запасное или
// новое с коротким сроком.
func (t *Tunnel) dialServerFallback(dst netip.AddrPort, spare *wgSpare) (net.Conn, error) {
	if c := spare.take(fbDialTimeout); c != nil {
		t.cfg.Stats.AutoSpareUsed.Add(1)
		return c, nil
	}
	wg := t.wgOut()
	if wg == nil {
		return nil, errWGNotReady
	}
	ctx, cancel := context.WithTimeout(t.ctx, fbDialTimeout)
	defer cancel()
	return wg.DialTCP(ctx, dst)
}

// rerouteToBypass — уточнение маршрута по SNI с сервера на обход (AUTO,
// группа с обходом): прямое подключение с коротким сроком. Не установилось
// (признаки блокировки) — запоминаем неудачу и остаёмся на уже открытом
// соединении через сервер (true): приложение не получит RST. false — обычная
// перемаршрутизация (вызывающий подключается сам).
func (t *Tunnel) rerouteToBypass(pol *policy.Engine, dec policy.Decision, out, want policy.Outbound,
	dst netip.AddrPort, label policy.Label, app string, fc *fbConn) bool {
	if want != policy.OutDirect || out != policy.OutWG || !dec.Bypass || !t.autoFB(pol) {
		return false
	}
	nk := t.netKey()
	ctx, cancel := context.WithTimeout(t.ctx, fbConnectTimeout)
	defer cancel()
	c, err := t.cfg.Dialer.DialTCP(ctx, dst)
	if err == nil {
		fc.rerouted = c // вызывающий возьмёт готовое прямое соединение
		return false
	}
	reason := stats.Classify(err)
	if reason != "timeout" && reason != "refused" {
		return false // не признак блокировки — пусть решит обычный путь
	}
	t.cfg.Stats.DialError(err)
	if t.netKey() == nk {
		t.fbFail(pol, bypass.Key{Net: nk, Service: label.Service, Group: label.Group}, dst, "подключение: "+reason)
	}
	fc.reason = "напрямую не подключилось (" + reason + ")"
	t.cfg.Stats.AutoFallbackConns.Add(1)
	logx.Infof("tcp [%s] %s: по SNI — обход, но напрямую не подключается (%s) → остаёмся через сервер (AUTO)", who(label, app), dst, reason)
	return true
}

// dialDirectBounded — прямое подключение с коротким сроком (AUTO, группа с
// обходом): не подключилось — переходим на сервер, а не ждём 10 с.
func (t *Tunnel) dialDirectBounded(dst netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(t.ctx, fbConnectTimeout)
	defer cancel()
	return t.cfg.Dialer.DialTCP(ctx, dst)
}
