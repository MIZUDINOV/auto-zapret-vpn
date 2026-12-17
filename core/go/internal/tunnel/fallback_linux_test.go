//go:build linux

package tunnel

import (
	"context"
	"dev.zvpn/core/internal/bypass"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"dev.zvpn/core/internal/policy"
	"dev.zvpn/core/internal/stats"
)

// loopOutbound — «сервер»: DialTCP подключается к локальному слушателю.
type loopOutbound struct{ addr string }

func (o loopOutbound) DialTCP(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", o.addr)
}
func (o loopOutbound) DialUDP(context.Context, netip.AddrPort) (net.Conn, error) {
	return nil, errWGNotReady
}

func listen(t *testing.T) (net.Listener, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ch <- c
		}
	}()
	return ln, ch
}

func fbTunnel(t *testing.T, mode policy.Mode, wg Outbound) *Tunnel {
	t.Helper()
	c := policy.Default()
	c.Mode = mode
	e, err := policy.New(c)
	if err != nil {
		t.Fatal(err)
	}
	var pol atomic.Pointer[policy.Engine]
	pol.Store(e)
	tn := &Tunnel{
		cfg: Config{Stats: &stats.Counters{}, Policy: &pol, NetKey: func() string { return "wifi:test" },
			WG: func() Outbound { return wg }},
		ctx: context.Background(), sessions: map[*session]struct{}{}, rejected: map[flowKey]flowVerdict{},
		fb: newFallbackMemory(nil),
	}
	if wg == nil {
		tn.cfg.WG = nil
	}
	return tn
}

// Смена сети: прямые соединения рвутся, через сервер — продолжаются.
func TestResetDirectKeepsServerSessions(t *testing.T) {
	tn := fbTunnel(t, policy.ModeAuto, nil)
	var directAborted, serverAborted atomic.Int32
	d := &session{proto: "tcp", abort: func() { directAborted.Add(1) }}
	s := &session{proto: "tcp", abort: func() { serverAborted.Add(1) }}
	s.viaServer.Store(true)
	tn.sessions[d], tn.sessions[s] = struct{}{}, struct{}{}
	reset, kept := tn.ResetDirect("смена сети")
	if reset != 1 || kept != 1 || directAborted.Load() != 1 || serverAborted.Load() != 0 {
		t.Fatalf("reset=%d kept=%d direct=%d server=%d", reset, kept, directAborted.Load(), serverAborted.Load())
	}
	if r := d.reset.Load(); r == nil || *r != "смена сети" {
		t.Fatal("direct session must carry the reset reason")
	}
	if tn.cfg.Stats.KeptOnNetChange.Load() != 1 {
		t.Fatal("kept counter")
	}
}

// Запасной путь через сервер: открыт заранее — отдаётся сразу; не нужен —
// закрывается (сервер видит EOF); сервера нет — nil, без паники.
func TestWGSpare(t *testing.T) {
	ln, accepted := listen(t)
	tn := fbTunnel(t, policy.ModeAuto, loopOutbound{ln.Addr().String()})
	dst := netip.MustParseAddrPort("142.250.1.1:443")

	sp := tn.preDialWG(dst, 0)
	c, _ := sp.take(time.Second)
	if c == nil {
		t.Fatal("pre-dialed spare not delivered")
	}
	c.Close()
	<-accepted
	if c2, _ := sp.take(time.Second); c2 != nil {
		t.Fatal("spare can be taken once")
	}

	sp = tn.preDialWG(dst, 0)
	srv := <-accepted
	sp.close()
	srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := srv.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("unused spare must be closed, got %v", err)
	}

	var nilSpare *wgSpare
	if c3, _ := nilSpare.take(time.Millisecond); c3 != nil {
		t.Fatal("nil spare")
	}
	nilSpare.close()

	// Через dialServerFallback: запасное засчитывается как использованное.
	sp = tn.preDialWG(dst, 0)
	if c, _, err := tn.dialServerFallback(dst, sp); err != nil || c == nil {
		t.Fatalf("fallback via spare: %v", err)
	} else {
		c.Close()
	}
	if tn.cfg.Stats.AutoSpareUsed.Load() != 1 {
		t.Fatal("spare used counter")
	}
	// Без сервера — ошибка, а не зависание.
	none := fbTunnel(t, policy.ModeAuto, nil)
	if _, _, err := none.dialServerFallback(dst, nil); err == nil {
		t.Fatal("no server → error")
	}
}

// Проба обхода остаётся за своим соединением (решение принимается дважды —
// по DNS и по SNI), остальные в это время — через сервер. В DIRECT память не
// действует (ТЗ).
func TestMarkViaServerProbe(t *testing.T) {
	ln, _ := listen(t)
	tn := fbTunnel(t, policy.ModeAuto, loopOutbound{ln.Addr().String()})
	pol := tn.cfg.Policy.Load()
	in := policy.Input{SNI: "rr1---sn-abc.googlevideo.com"}
	vdst := netip.MustParseAddrPort("142.250.1.1:443")
	label := pol.Classify(in)
	if label.Service == "" {
		t.Fatalf("label: %+v", label)
	}
	k := fbKeyOf("wifi:test", label)
	clock := &fbClock{t: time.Unix(1_800_000_000, 0)}
	tn.fb = newFallbackMemory(clock.now)
	tn.fb.Fail(k, "1.1.1.1", "рукопожатие", false)
	tn.fb.Fail(k, "2.2.2.2", "рукопожатие", false)

	var fc fbConn
	tn.markViaServer(pol, &in, label, &fc, false, vdst)
	if d := pol.Decide(in, label, policy.TCP, 443); d.Out != policy.OutWG || d.Bypass {
		t.Fatalf("active fallback → via server, got %+v", d)
	}
	in3 := policy.Input{SNI: in.SNI}
	tn.markViaServerUDP(pol, &in3, label, vdst)
	if d := pol.Decide(in3, label, policy.UDP, 443); d.Out != policy.OutWG || d.QUIC != policy.QUICAllow {
		t.Fatalf("QUIC within TTL → via server, got %+v", d)
	}
	clock.add(2*time.Minute + time.Second)
	tn.markViaServer(pol, &in, label, &fc, false, vdst) // по DNS: пробу не выдаём
	if fc.probe || in.ViaServer != "" {
		t.Fatalf("SYN decision after TTL: bypass, no probe yet: %+v %q", &fc, in.ViaServer)
	}
	tn.markViaServer(pol, &in, label, &fc, true, vdst) // по SNI: проба этому соединению
	if !fc.probe || in.ViaServer != "" {
		t.Fatalf("probe for this connection: %+v %q", &fc, in.ViaServer)
	}
	tn.markViaServer(pol, &in, label, &fc, true, vdst) // повторно — проба остаётся за ним
	if d := pol.Decide(in, label, policy.TCP, 443); d.Out != policy.OutDirect || !d.Bypass {
		t.Fatalf("probe connection must try bypass, got %+v", d)
	}
	var other fbConn
	in2 := policy.Input{SNI: in.SNI}
	tn.markViaServer(pol, &in2, label, &other, true, vdst)
	if in2.ViaServer == "" || other.probe {
		t.Fatal("while probing, other connections go via server")
	}
	// QUIC, пока идёт проба, — через сервер (решение по TCP-пробе).
	in3 = policy.Input{SNI: in.SNI}
	tn.markViaServerUDP(pol, &in3, label, vdst)
	if d := pol.Decide(in3, label, policy.UDP, 443); d.Out != policy.OutWG {
		t.Fatalf("QUIC during the probe → via server, got %+v", d)
	}

	direct := fbTunnel(t, policy.ModeDirect, loopOutbound{ln.Addr().String()})
	direct.fb = tn.fb
	in4 := policy.Input{SNI: in.SNI}
	direct.markViaServer(direct.cfg.Policy.Load(), &in4, label, &fbConn{}, true, vdst)
	if in4.ViaServer != "" {
		t.Fatal("DIRECT mode never goes via server")
	}
}

// Отложенный запасной путь: обход ответил раньше — подключение не стартует.
func TestWGSpareDelayed(t *testing.T) {
	ln, accepted := listen(t)
	tn := fbTunnel(t, policy.ModeAuto, loopOutbound{ln.Addr().String()})
	dst := netip.MustParseAddrPort("142.250.1.1:443")
	sp := tn.preDialWG(dst, 200*time.Millisecond)
	sp.close() // обход удался раньше
	select {
	case <-accepted:
		t.Fatal("delayed spare must not dial after close")
	case <-time.After(400 * time.Millisecond):
	}
	sp = tn.preDialWG(dst, 50*time.Millisecond)
	time.Sleep(100 * time.Millisecond) // обход не ответил — запасной стартовал
	c, how := sp.take(time.Second)
	if c == nil {
		t.Fatalf("delayed spare: %s", how)
	}
	c.Close()
	if tn.cfg.Stats.AutoSpareDials.Load() != 1 {
		t.Fatal("only the second spare dialed")
	}
}

// API (немного узлов): узел после первой неудачи — через сервер сразу (и TCP,
// и QUIC), соседний — обходом. Видео: узел через сервер не уводим (карантин
// узлов отдаст приложению другой узел напрямую).
func TestNodeViaServer(t *testing.T) {
	ln, _ := listen(t)
	tn := fbTunnel(t, policy.ModeAuto, loopOutbound{ln.Addr().String()})
	pol := tn.cfg.Policy.Load()
	in := policy.Input{SNI: "youtubei.googleapis.com"}
	label := pol.Classify(in)
	bad := netip.MustParseAddrPort("142.250.1.1:443")
	good := netip.MustParseAddrPort("142.250.9.2:443")
	tn.fbFail(pol, bypassKeyOf("wifi:test", label), bad, "рукопожатие")
	var fc fbConn
	tn.markViaServer(pol, &in, label, &fc, false, bad)
	if d := pol.Decide(in, label, policy.TCP, 443); d.Out != policy.OutWG || fc.via == "" {
		t.Fatalf("failed api node → via server at once: %+v %q", d, fc.via)
	}
	in2 := policy.Input{SNI: in.SNI}
	tn.markViaServer(pol, &in2, label, &fbConn{}, true, good)
	if d := pol.Decide(in2, label, policy.TCP, 443); d.Out != policy.OutDirect || !d.Bypass {
		t.Fatalf("other node stays bypass: %+v", d)
	}
	if tn.cfg.Stats.AutoNodeOn.Load() != 1 || tn.cfg.Stats.AutoFallbackOn.Load() != 0 {
		t.Fatal("node switched, group not yet")
	}

	vin := policy.Input{SNI: "rr1---sn-abc.googlevideo.com"}
	vlabel := pol.Classify(vin)
	vnode := netip.MustParseAddrPort("46.16.230.12:443")
	tn.fbFail(pol, bypassKeyOf("wifi:test", vlabel), vnode, "зависание D2")
	tn.markViaServer(pol, &vin, vlabel, &fbConn{}, true, vnode)
	if d := pol.Decide(vin, vlabel, policy.TCP, 443); d.Out != policy.OutDirect {
		t.Fatalf("video node is not moved to the server (quarantine handles it): %+v", d)
	}
}

type sickOutbound struct{ loopOutbound }

func (sickOutbound) Healthy() bool { return false }

// Место винится только при живом сервере и неизменной сети.
func TestServerAddrFailed(t *testing.T) {
	ln, _ := listen(t)
	tn := fbTunnel(t, policy.ModeAuto, loopOutbound{ln.Addr().String()})
	if !tn.serverAddrFailed(errors.New("timeout"), "wifi:test") {
		t.Fatal("healthy server, same network → the address is to blame")
	}
	if tn.serverAddrFailed(errWGNotReady, "wifi:test") || tn.serverAddrFailed(context.Canceled, "wifi:test") {
		t.Fatal("server not ready / canceled is not the address's fault")
	}
	if tn.serverAddrFailed(nil, "cell:other") {
		t.Fatal("network changed meanwhile")
	}
	tn.netChangedAt.Store(time.Now().UnixNano())
	if tn.serverAddrFailed(nil, "wifi:test") {
		t.Fatal("right after a network change the tunnel is moving")
	}
	sick := fbTunnel(t, policy.ModeAuto, sickOutbound{loopOutbound{ln.Addr().String()}})
	if sick.serverAddrFailed(nil, "wifi:test") {
		t.Fatal("stale WireGuard handshake — the server, not the address")
	}
}

// heardStub — сервер с фиксированным признаком «данные приходили недавно».
type heardStub struct {
	loopOutbound
	heard bool
}

func (h heardStub) ServerHeard(time.Duration) bool { return h.heard }
func (heardStub) Healthy() bool                    { return true }

// Свежее рукопожатие при мёртвой сети (белые списки, роутер без интернета)
// адрес не обвиняет: нужны недавние данные от сервера.
func TestServerAddrFailedNeedsRecentData(t *testing.T) {
	ln, _ := listen(t)
	silent := fbTunnel(t, policy.ModeAuto, heardStub{loopOutbound{ln.Addr().String()}, false})
	if silent.serverAddrFailed(errors.New("timeout"), "wifi:test") {
		t.Fatal("handshake fresh but no data from the server — the path, not the address")
	}
	live := fbTunnel(t, policy.ModeAuto, heardStub{loopOutbound{ln.Addr().String()}, true})
	if !live.serverAddrFailed(errors.New("timeout"), "wifi:test") {
		t.Fatal("server delivers data, this address fails → the address is to blame")
	}
}

// После срока redirector пробу не получает и идёт через сервер: напрямую он
// отдал бы плееру кэш-узлы провайдера (замер 2026-12-17). Пробу получает
// соединение к узлу раздачи.
func TestMarkViaServerProbeOnlyVideoNode(t *testing.T) {
	ln, _ := listen(t)
	tn := fbTunnel(t, policy.ModeAuto, loopOutbound{ln.Addr().String()})
	pol := tn.cfg.Policy.Load()
	vdst := netip.MustParseAddrPort("142.250.1.1:443")
	red := policy.Input{SNI: "redirector.googlevideo.com"}
	label := pol.Classify(red)
	if label.Group != "video" {
		t.Fatalf("label: %+v", label)
	}
	k := fbKeyOf("wifi:test", label)
	clock := &fbClock{t: time.Unix(1_800_000_000, 0)}
	tn.fb = newFallbackMemory(clock.now)
	tn.fb.Fail(k, "1.1.1.1", "рукопожатие", false)
	tn.fb.Fail(k, "2.2.2.2", "рукопожатие", false)
	clock.add(2*time.Minute + time.Second)

	var fr fbConn
	tn.markViaServer(pol, &red, label, &fr, true, vdst)
	if fr.probe || red.ViaServer == "" {
		t.Fatalf("redirector after TTL: via server, no probe: %+v %q", &fr, red.ViaServer)
	}
	node := policy.Input{SNI: "rr1---sn-abc.googlevideo.com"}
	var fn fbConn
	tn.markViaServer(pol, &node, label, &fn, true, vdst)
	if !fn.probe || fn.probeAt.IsZero() || node.ViaServer != "" {
		t.Fatalf("video node gets the probe: %+v %q", &fn, node.ViaServer)
	}
}

func TestProbeHost(t *testing.T) {
	for _, c := range []struct {
		group, host string
		want        bool
	}{
		{"video", "rr7---sn-uxaxufvg0-n8ve.googlevideo.com", true},
		{"video", "redirector.googlevideo.com", false},
		{"video", "", false},
		{"api", "youtubei.googleapis.com", true},
		{"img", "", true},
	} {
		pol, _ := policy.New(policy.Default())
		if got := probeHost(pol.Group("youtube", c.group), c.host); got != c.want {
			t.Errorf("probeHost(%q, %q) = %v", c.group, c.host, got)
		}
	}
}

// Узел CDN Instagram (NodeFail=server): отказавший узел — через сервер,
// группа media и сервис остаются на обходе.
func TestFbFailNodeServerKeepsGroup(t *testing.T) {
	tn := fbTunnel(t, policy.ModeAuto, loopOutbound{"127.0.0.1:1"})
	pol := tn.cfg.Policy.Load()
	key := bypass.Key{Net: tn.netKey(), Service: "instagram", Group: "media"}
	for i, ip := range []string{"31.13.66.63", "157.240.0.10", "57.144.1.2", "31.13.72.53"} {
		tn.fbFail(pol, key, netip.MustParseAddrPort(ip+":443"), "подключение: timeout")
		if n := tn.fb.NodesActive(); n != i+1 {
			t.Fatalf("после %d неудач узлов через сервер %d", i+1, n)
		}
	}
	if n := tn.fb.Active(); n != 0 {
		t.Fatalf("группа media ушла на сервер из-за узлов: активных групп %d", n)
	}
	// Для сравнения: группа main (мало узлов) после неудач в разных местах уходит.
	key.Group = "main"
	for _, ip := range []string{"57.144.244.192", "157.240.1.1", "31.13.80.1"} {
		tn.fbFail(pol, key, netip.MustParseAddrPort(ip+":443"), "рукопожатие")
	}
	if n := tn.fb.Active(); n != 1 {
		t.Fatalf("группа main: активных групп %d, ожидалась 1", n)
	}
}
