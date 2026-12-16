//go:build linux

package tunnel

import (
	"context"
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
		fb: newAutoFallback(nil),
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

	sp := tn.preDialWG(dst)
	c := sp.take(time.Second)
	if c == nil {
		t.Fatal("pre-dialed spare not delivered")
	}
	c.Close()
	<-accepted
	if sp.take(time.Second) != nil {
		t.Fatal("spare can be taken once")
	}

	sp = tn.preDialWG(dst)
	srv := <-accepted
	sp.close()
	srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := srv.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("unused spare must be closed, got %v", err)
	}

	var nilSpare *wgSpare
	if nilSpare.take(time.Millisecond) != nil {
		t.Fatal("nil spare")
	}
	nilSpare.close()

	// Через dialServerFallback: запасное засчитывается как использованное.
	sp = tn.preDialWG(dst)
	if c, err := tn.dialServerFallback(dst, sp); err != nil || c == nil {
		t.Fatalf("fallback via spare: %v", err)
	} else {
		c.Close()
	}
	if tn.cfg.Stats.AutoSpareUsed.Load() != 1 {
		t.Fatal("spare used counter")
	}
	// Без сервера — ошибка, а не зависание.
	none := fbTunnel(t, policy.ModeAuto, nil)
	if _, err := none.dialServerFallback(dst, nil); err == nil {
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
	label := pol.Classify(in)
	if label.Service == "" {
		t.Fatalf("label: %+v", label)
	}
	k := fbKeyOf("wifi:test", label)
	clock := &fbClock{t: time.Unix(1_800_000_000, 0)}
	tn.fb = newAutoFallback(clock.now)
	tn.fb.Fail(k, "1.1.1.1", "рукопожатие")
	tn.fb.Fail(k, "2.2.2.2", "рукопожатие")

	var fc fbConn
	tn.markViaServer(pol, &in, label, &fc, false)
	if d := pol.Decide(in, label, policy.TCP, 443); d.Out != policy.OutWG || d.Bypass {
		t.Fatalf("active fallback → via server, got %+v", d)
	}
	in3 := policy.Input{SNI: in.SNI}
	tn.markViaServerUDP(pol, &in3, label)
	if d := pol.Decide(in3, label, policy.UDP, 443); d.Out != policy.OutWG || d.QUIC != policy.QUICAllow {
		t.Fatalf("QUIC within TTL → via server, got %+v", d)
	}
	clock.add(2*time.Minute + time.Second)
	tn.markViaServer(pol, &in, label, &fc, false) // по DNS: пробу не выдаём
	if fc.probe || in.ViaServer != "" {
		t.Fatalf("SYN decision after TTL: bypass, no probe yet: %+v %q", fc, in.ViaServer)
	}
	tn.markViaServer(pol, &in, label, &fc, true) // по SNI: проба этому соединению
	if !fc.probe || in.ViaServer != "" {
		t.Fatalf("probe for this connection: %+v %q", fc, in.ViaServer)
	}
	tn.markViaServer(pol, &in, label, &fc, true) // повторно — проба остаётся за ним
	if d := pol.Decide(in, label, policy.TCP, 443); d.Out != policy.OutDirect || !d.Bypass {
		t.Fatalf("probe connection must try bypass, got %+v", d)
	}
	var other fbConn
	in2 := policy.Input{SNI: in.SNI}
	tn.markViaServer(pol, &in2, label, &other, true)
	if in2.ViaServer == "" || other.probe {
		t.Fatal("while probing, other connections go via server")
	}
	// QUIC после срока — обычное правило (отказ → TCP, где проба).
	in3 = policy.Input{SNI: in.SNI}
	tn.markViaServerUDP(pol, &in3, label)
	if d := pol.Decide(in3, label, policy.UDP, 443); d.Out != policy.OutDirect || d.QUIC != policy.QUICReject {
		t.Fatalf("QUIC after TTL → normal reject, got %+v", d)
	}

	direct := fbTunnel(t, policy.ModeDirect, loopOutbound{ln.Addr().String()})
	direct.fb = tn.fb
	in4 := policy.Input{SNI: in.SNI}
	direct.markViaServer(direct.cfg.Policy.Load(), &in4, label, &fbConn{}, true)
	if in4.ViaServer != "" {
		t.Fatal("DIRECT mode never goes via server")
	}
}
