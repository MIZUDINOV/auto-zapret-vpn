//go:build linux

// Package tunnel — userspace TCP/IP-стек (gVisor netstack) поверх TUN-fd от
// VpnService. Собирает IP-пакеты приложений в TCP/UDP-соединения и передаёт
// каждое в обработчик. На этапе 1 обработчик один: «напрямую через провайдера».
package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"dev.zvpn/core/internal/dialer"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/relay"
	"dev.zvpn/core/internal/stats"
)

const (
	nicID = 1

	// Сколько одновременных «SYN без ответа» держим, пока ядро подключается к серверу.
	tcpMaxInFlight = 2048

	udpIdle = 60 * time.Second
	dnsIdle = 10 * time.Second
)

type Config struct {
	FD     int    // TUN-fd; Tunnel владеет им и закрывает в Close
	MTU    uint32 //
	Dialer *dialer.Dialer
	Stats  *stats.Counters
}

type Tunnel struct {
	cfg    Config
	s      *stack.Stack
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // активные обработчики соединений

	mu    sync.Mutex
	conns map[net.Conn]struct{} // исходящие соединения, закрываем при остановке
}

func Start(cfg Config) (*Tunnel, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})

	if err := tuneTCP(s); err != nil {
		s.Destroy()
		return nil, err
	}

	ep, err := fdbased.New(&fdbased.Options{
		FDs: []int{cfg.FD},
		MTU: cfg.MTU,
		// Пакеты из TUN собраны ядром Linux, их контрольные суммы не перепроверяем.
		RXChecksumOffload: true,
	})
	if err != nil {
		s.Destroy()
		return nil, fmt.Errorf("fdbased: %w", err)
	}
	if terr := s.CreateNIC(nicID, ep); terr != nil {
		s.Destroy()
		return nil, fmt.Errorf("CreateNIC: %v", terr)
	}
	// Принимаем пакеты на любые адреса и отвечаем от их имени — так стек
	// «притворяется» всеми серверами интернета.
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	t := &Tunnel{cfg: cfg, s: s, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}}

	tcpFwd := tcp.NewForwarder(s, 0, tcpMaxInFlight, t.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, t.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	logx.Infof("tunnel: started fd=%d mtu=%d", cfg.FD, cfg.MTU)
	return t, nil
}

func tuneTCP(s *stack.Stack) error {
	sack := tcpip.TCPSACKEnabled(true)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 256 << 10, Max: 4 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 256 << 10, Max: 4 << 20}
	cc := tcpip.CongestionControlOption("cubic")
	for name, opt := range map[string]tcpip.SettableTransportProtocolOption{
		"sack": &sack, "moderate": &moderate, "rcvbuf": &rcv, "sndbuf": &snd, "cc": &cc,
	} {
		if terr := s.SetTransportProtocolOption(tcp.ProtocolNumber, opt); terr != nil {
			return fmt.Errorf("tcp option %s: %v", name, terr)
		}
	}
	return nil
}

// dstOf — адрес сервера, к которому обращается приложение (для стека он «локальный»).
func dstOf(id stack.TransportEndpointID) netip.AddrPort {
	return netip.AddrPortFrom(id.Local.Addr().Unmap(), id.Local.Port())
}

// enter регистрирует новый обработчик; false — туннель уже останавливается.
func (t *Tunnel) enter() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return false
	}
	t.wg.Add(1)
	return true
}

func (t *Tunnel) track(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return false
	}
	t.conns[c] = struct{}{}
	return true
}

func (t *Tunnel) untrack(c net.Conn) {
	t.mu.Lock()
	delete(t.conns, c)
	t.mu.Unlock()
}

// handleTCP вызывается gVisor в отдельной горутине на каждый новый SYN.
// Сначала подключаемся к серверу и только потом принимаем соединение
// приложения: если сервер недоступен, приложение сразу получает RST.
func (t *Tunnel) handleTCP(r *tcp.ForwarderRequest) {
	if !t.enter() {
		r.Complete(true)
		return
	}
	defer t.wg.Done()

	dst := dstOf(r.ID())
	st := t.cfg.Stats
	start := time.Now()

	remote, err := t.cfg.Dialer.DialTCP(t.ctx, dst)
	if err != nil {
		reason := st.DialError(err)
		logx.Infof("tcp %s: connect failed (%s) after %dms -> RST", dst, reason, time.Since(start).Milliseconds())
		r.Complete(true)
		return
	}
	if !t.track(remote) {
		remote.Close()
		r.Complete(true)
		return
	}
	defer t.untrack(remote)

	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		logx.Warnf("tcp %s: CreateEndpoint: %v", dst, terr)
		remote.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	client := gonet.NewTCPConn(&wq, ep)

	st.TCPTotal.Add(1)
	st.TCPActive.Add(1)
	connectMs := time.Since(start).Milliseconds()
	res := relay.TCP(client, remote, &st.BytesUp, &st.BytesDown)
	st.TCPActive.Add(-1)

	if res.Err != nil {
		logx.Infof("tcp %s: closed with error %v (connect %dms, up %d, down %d, %s)",
			dst, res.Err, connectMs, res.Up, res.Down, time.Since(start).Round(time.Millisecond))
	} else {
		logx.Debugf("tcp %s: done (connect %dms, up %d, down %d, %s)",
			dst, connectMs, res.Up, res.Down, time.Since(start).Round(time.Millisecond))
	}
}

// handleUDP вызывается синхронно из обработки пакета, поэтому подключение
// уходит в отдельную горутину.
func (t *Tunnel) handleUDP(r *udp.ForwarderRequest) bool {
	dst := dstOf(r.ID())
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

	go func() {
		defer t.wg.Done()
		st := t.cfg.Stats
		remote, err := t.cfg.Dialer.DialUDP(t.ctx, dst)
		if err != nil {
			reason := st.DialError(err)
			logx.Infof("udp %s: open failed (%s)", dst, reason)
			client.Close()
			return
		}
		if !t.track(remote) {
			remote.Close()
			client.Close()
			return
		}
		defer t.untrack(remote)

		idle := udpIdle
		if dst.Port() == 53 {
			idle = dnsIdle
		}
		st.UDPTotal.Add(1)
		st.UDPActive.Add(1)
		res := relay.UDP(client, remote, idle, &st.BytesUp, &st.BytesDown)
		st.UDPActive.Add(-1)
		if res.Err != nil {
			logx.Infof("udp %s: closed with error %v (up %d, down %d)", dst, res.Err, res.Up, res.Down)
		}
	}()
	return true
}

// Close останавливает стек, обрывает все соединения и закрывает TUN-fd.
func (t *Tunnel) Close() {
	t.mu.Lock()
	t.cancel()
	for c := range t.conns {
		c.Close()
	}
	t.mu.Unlock()

	t.s.Close() // обрывает соединения приложений внутри стека

	done := make(chan struct{})
	go func() { t.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		logx.Warnf("tunnel: handlers still running after 3s, continuing shutdown")
	}

	t.s.Wait() // останавливает чтение TUN
	unix.Close(t.cfg.FD)
	logx.Infof("tunnel: stopped")
}
