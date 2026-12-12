//go:build linux

// Package tunnel — userspace TCP/IP-стек (gVisor netstack) поверх TUN-fd от
// VpnService. Собирает IP-пакеты приложений в TCP/UDP-соединения и передаёт
// каждое в обработчик. На этапе 1 маршрут один: «напрямую через провайдера».
package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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
	"dev.zvpn/core/internal/dns"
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

	// Полузакрытое соединение, где вторая сторона молчит дольше, закрываем.
	halfCloseIdle = 2 * time.Minute

	// Одинаковые ошибки подключения к одному адресу пишем не чаще раза в интервал.
	dialLogEvery = 30 * time.Second
)

type Config struct {
	FD      int    // TUN-fd; Tunnel владеет им и закрывает в Close
	MTU     uint32 //
	Dialer  *dialer.Dialer
	Stats   *stats.Counters
	DNS     *dns.Forwarder
	DNSAddr netip.Addr // виртуальный адрес DNS внутри VPN (Builder.addDnsServer)
}

// session — одно соединение приложения; реестр нужен, чтобы оборвать все
// соединения при смене сети, а позже — для поиска зависших.
type session struct {
	proto string
	dst   netip.AddrPort
	start time.Time
	flow  relay.Flow
	reset atomic.Pointer[string] // причина принудительного обрыва
	abort func()
}

type Tunnel struct {
	cfg    Config
	s      *stack.Stack
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // активные обработчики соединений

	mu       sync.Mutex
	sessions map[*session]struct{}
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
	if terr := s.CreateNIC(nicID, newPingFilter(ep)); terr != nil {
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
	t := &Tunnel{cfg: cfg, s: s, ctx: ctx, cancel: cancel, sessions: map[*session]struct{}{}}

	tcpFwd := tcp.NewForwarder(s, 0, tcpMaxInFlight, t.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, t.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	logx.Infof("ядро: туннель запущен (MTU %d, DNS %s → %v)", cfg.MTU, cfg.DNSAddr, cfg.DNS.Upstreams())
	return t, nil
}

func tuneTCP(s *stack.Stack) error {
	sack := tcpip.TCPSACKEnabled(true)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	// Потолок 2 МБ: хватает на 100+ Мбит/с при RTT 100 мс и не раздувает
	// память при сотне одновременных соединений.
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 128 << 10, Max: 2 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 128 << 10, Max: 2 << 20}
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

// label — «www.youtube.com 142.251.152.4:443» для журнала.
func (t *Tunnel) label(dst netip.AddrPort) string {
	if name := t.cfg.DNS.Names().Lookup(dst.Addr()); name != "" {
		return name + " " + dst.String()
	}
	return dst.String()
}

// groupKey — по чему сворачивать одинаковые ошибки: по имени сайта (у сайта
// может быть много адресов), а если имя неизвестно — по IP.
func (t *Tunnel) groupKey(dst netip.AddrPort) string {
	if name := t.cfg.DNS.Names().Lookup(dst.Addr()); name != "" {
		return name
	}
	return dst.Addr().String()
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

func (t *Tunnel) track(s *session) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return false
	}
	t.sessions[s] = struct{}{}
	return true
}

func (t *Tunnel) untrack(s *session) {
	t.mu.Lock()
	delete(t.sessions, s)
	t.mu.Unlock()
}

// appConn — соединение приложения внутри стека; Abort отправляет ему RST.
type appConn struct {
	*gonet.TCPConn
	ep tcpip.Endpoint
}

func (c appConn) Abort() { c.ep.Abort() }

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
	defer logx.Recover("tcp " + dst.String())

	st := t.cfg.Stats
	start := time.Now()
	route := "напрямую"

	var (
		remote net.Conn
		err    error
	)
	if dst.Addr() == t.cfg.DNSAddr {
		if dst.Port() != 53 {
			// DNS-over-TLS (853) к виртуальному DNS: отказываем сразу, Android
			// перейдёт на обычный DNS вместо ожидания таймаута.
			r.Complete(true)
			return
		}
		var up netip.AddrPort
		remote, up, err = t.cfg.DNS.DialTCP(t.ctx)
		route = "DNS через TCP → " + up.String()
	} else {
		remote, err = t.cfg.Dialer.DialTCP(t.ctx, dst)
	}
	if err != nil {
		reason := st.DialError(err)
		if reason != "canceled" {
			logx.Every("tcp-fail "+reason+" "+t.groupKey(dst), dialLogEvery, logx.Info,
				"tcp %s: не подключается (%s) за %d мс → RST приложению",
				t.label(dst), reason, time.Since(start).Milliseconds())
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
		logx.Debugf("tcp %s: приложение не дождалось подключения (%v)", t.label(dst), terr)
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

	st.TCPTotal.Add(1)
	st.TCPActive.Add(1)
	res := relay.TCP(client, remote, relay.Opts{
		Flow:          &sess.flow,
		Up:            []*atomic.Int64{&st.BytesUp, &st.DirectUp},
		Down:          []*atomic.Int64{&st.BytesDown, &st.DirectDown},
		HalfCloseIdle: halfCloseIdle,
	})
	st.TCPActive.Add(-1)

	end := endReason(res, sess)
	if res.Err == relay.ErrHalfCloseIdle {
		st.HalfCloseIdles.Add(1)
	}
	logx.Infof("tcp %s %s: подкл. %d мс, ↑%s ↓%s, %s, %s",
		t.label(dst), route, connectMs, size(res.Up), size(res.Down),
		time.Since(start).Round(100*time.Millisecond), end)
}

// endReason — чем закончилось соединение, для журнала.
func endReason(res relay.Result, s *session) string {
	if r := s.reset.Load(); r != nil {
		return "оборвано: " + *r
	}
	switch {
	case res.Err == relay.ErrHalfCloseIdle:
		return "закрыто: простой после полузакрытия"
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

// handleUDP вызывается синхронно из обработки пакета, поэтому подключение
// уходит в отдельную горутину.
func (t *Tunnel) handleUDP(r *udp.ForwarderRequest) bool {
	dst := dstOf(r.ID())
	if dst.Addr() == t.cfg.DNSAddr && dst.Port() != 53 {
		return false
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
		remote, err := t.cfg.Dialer.DialUDP(t.ctx, dst)
		if err != nil {
			reason := st.DialError(err)
			if reason != "canceled" {
				logx.Every("udp-fail "+reason+" "+t.groupKey(dst), dialLogEvery, logx.Info,
					"udp %s: не открывается (%s)", t.label(dst), reason)
			}
			client.Close()
			return
		}
		sess := &session{proto: "udp", dst: dst, start: start}
		sess.abort = func() { client.Close(); remote.Close() }
		if !t.track(sess) {
			sess.abort()
			return
		}
		defer t.untrack(sess)

		st.UDPTotal.Add(1)
		st.UDPActive.Add(1)
		res := relay.UDP(client, remote, udpIdle, relay.Opts{
			Flow: &sess.flow,
			Up:   []*atomic.Int64{&st.BytesUp, &st.DirectUp},
			Down: []*atomic.Int64{&st.BytesDown, &st.DirectDown},
		})
		st.UDPActive.Add(-1)

		end := "закрыто по простою"
		if r := sess.reset.Load(); r != nil {
			end = "оборвано: " + *r
		} else if res.Err != nil {
			end = fmt.Sprintf("ошибка: %v", res.Err)
		}
		// Короткие UDP-обмены (NTP, STUN) не засоряют журнал.
		lvl := logx.Info
		if res.Up+res.Down < 4<<10 {
			lvl = logx.Debug
		}
		if logx.Enabled(lvl) {
			logx.Emit(lvl, "core", fmt.Sprintf("udp %s напрямую: ↑%s ↓%s, %s, %s",
				t.label(dst), size(res.Up), size(res.Down), time.Since(start).Round(100*time.Millisecond), end))
		}
	}()
	return true
}

// ResetConnections обрывает все соединения приложений (RST), чтобы они сразу
// переподключились — например, через новую сеть после смены Wi-Fi ↔ мобильная.
func (t *Tunnel) ResetConnections(reason string) int {
	t.mu.Lock()
	list := make([]*session, 0, len(t.sessions))
	for s := range t.sessions {
		list = append(list, s)
	}
	t.mu.Unlock()
	for _, s := range list {
		s.reset.Store(&reason)
		s.abort()
	}
	return len(list)
}

// Close останавливает стек, обрывает все соединения и закрывает TUN-fd.
func (t *Tunnel) Close() {
	t.mu.Lock()
	t.cancel()
	t.mu.Unlock()
	t.ResetConnections("VPN остановлен")

	t.s.Close() // обрывает соединения приложений внутри стека

	done := make(chan struct{})
	go func() { t.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		logx.Warnf("ядро: обработчики соединений не завершились за 3 с, останавливаемся без них")
	}

	t.s.Wait() // останавливает чтение TUN
	unix.Close(t.cfg.FD)
	logx.Infof("ядро: туннель остановлен")
}

func size(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f МБ", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f КБ", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d Б", b)
	}
}
