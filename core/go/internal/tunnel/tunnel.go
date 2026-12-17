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
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"dev.zvpn/core/internal/bypass"
	"dev.zvpn/core/internal/dialer"
	"dev.zvpn/core/internal/dns"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/nodehealth"
	"dev.zvpn/core/internal/policy"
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
	// Policy — текущие настройки сервисов и маршрутов; меняется целиком без перезапуска.
	Policy *atomic.Pointer[policy.Engine]
	// Owner сообщает имя пакета приложения, открывшего соединение (по UID из
	// системы), или "". Может быть nil. Вызов — межпроцессный, до ~1 мс.
	Owner func(proto policy.Proto, src, dst netip.AddrPort) string
	// Selector — подбор и кэш стратегий обхода (живёт дольше туннеля); nil — без обхода.
	Selector *bypass.Selector
	// NetKey — ключ текущей сети для кэша стратегий.
	NetKey func() string
	Nodes  *nodehealth.Store // здоровье узлов (этап 2); nil — без него
	// Fallback — память переходов AUTO на сервер (живёт дольше туннеля,
	// сохраняется на диск); nil — только на время туннеля.
	Fallback *FallbackMemory
	// Hops — замеры числа хопов и потолки после утечек подделки (живут дольше
	// туннеля: смена режима и перезапуск VPN их не теряют); nil — свои.
	Hops *HopStore
	// WG — путь «через сервер» (устройство WireGuard) на момент вызова; nil или
	// вернул nil — сервера нет, соединения с маршрутом OutWG получают отказ.
	// Функция, а не значение: сервер меняется на ходу без перезапуска туннеля.
	WG func() Outbound
}

// Outbound — исходящие соединения через сервер (wg.Device).
type Outbound interface {
	DialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
	DialUDP(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
}

func (t *Tunnel) wgOut() Outbound {
	if t.cfg.WG == nil {
		return nil
	}
	return t.cfg.WG()
}

// session — одно соединение приложения; реестр нужен, чтобы оборвать все
// соединения при смене сети, а позже — для поиска зависших.
type session struct {
	proto     string
	dst       netip.AddrPort
	start     time.Time
	flow      relay.Flow
	reset     atomic.Pointer[string] // причина принудительного обрыва
	service   atomic.Pointer[string] // id сервиса по последней метке (для сброса по сервису)
	group     atomic.Pointer[string] // группа сервиса по последней метке
	viaServer atomic.Bool            // соединение идёт через сервер WireGuard (для ResetServer)
	abort     func()
}

type Tunnel struct {
	cfg Config
	// connSeq — номера соединений для кэша здоровья узлов; nodePol — настройки,
	// с которыми последний раз задан список исключений узлов.
	nodePol  atomic.Pointer[policy.Engine]
	nodeBase nodehealth.StatsSnapshot // счётчики кэша здоровья на старте туннеля
	vhosts   map[string]string        // «сеть|IP» → имя видеоузла из SNI (под hopsMu)
	s        *stack.Stack
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup // активные обработчики соединений

	mu       sync.Mutex
	sessions map[*session]struct{}

	// SniffOff — отладка: не читать первый пакет (A/B-сравнение задержки).
	SniffOff atomic.Bool

	rejectMu     sync.Mutex
	rejected     map[flowKey]flowVerdict // UDP-потоки с принятым решением (QUIC reject/drop)
	fb           *FallbackMemory         // AUTO: группы, у которых обход в этой сети не работает
	bh           *bypassHealth           // «Обход»: группы, у которых обход в этой сети не работает (экран)
	netChangedAt atomic.Int64            // unix-нано последней смены сети (ResetDirect)
	rttMu        sync.Mutex
	connAvg      map[string]time.Duration // типичное время прямого подключения по сетям (порог гонки)
	// quicRejectAt — время первого отказа QUIC по адресу (замер отката на TCP).
	quicRejectAt map[netip.Addr]time.Time
	hopsMu       sync.Mutex
	hs           *HopStore                // число хопов по «сеть|подсеть» (TTL подделки) и потолки
	nodeBad      map[string]time.Time     // «сеть|подсеть|стратегия» → до какого времени не начинать с неё
	nodeGood     map[string]nodeGoodEntry // «сеть|подсеть» → стратегия, давшая там данные
	lastDeath    map[string]time.Time     // «сеть|подсеть» → последняя смерть соединения (диагностика)
	ttfb         map[string]*ttfbRing     // «сеть|группа» → замеры TTFB (срок D2)
	deaths       map[string]deathCount    // «сеть|подсеть|стратегия» → смерти D1/D2 подряд

	ownerSem chan struct{} // ограничение одновременных запросов «чьё соединение»

	// policyGen растёт при каждой смене настроек: обработчик, начавший работу
	// со старыми настройками, не запоминает решение, принятое по ним.
	policyGen atomic.Uint64

	parsedMu sync.Mutex
	parsed   *parsedStrategies // разобранные стратегии текущих настроек

	onesie onesieHosts // стартовые узлы Onesie по сетям (onesie.go)

	pathLim pathLimiter // общий предел проб пути (pathprobe.go)

	liveKills liveKillLimiter // предел RST карантина открытого соединения на узел (livequar.go)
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
	t := &Tunnel{cfg: cfg, s: s, ctx: ctx, cancel: cancel, sessions: map[*session]struct{}{}, rejected: map[flowKey]flowVerdict{}, quicRejectAt: map[netip.Addr]time.Time{}, hs: cfg.Hops, nodeBad: map[string]time.Time{}, nodeGood: map[string]nodeGoodEntry{}, lastDeath: map[string]time.Time{}, ttfb: map[string]*ttfbRing{}, deaths: map[string]deathCount{}, ownerSem: make(chan struct{}, ownerSlots), vhosts: map[string]string{}, fb: cfg.Fallback, bh: newBypassHealth()}
	if t.hs == nil {
		t.hs = NewHopStore()
	}
	if t.fb == nil {
		t.fb = newFallbackMemory(nil)
	}
	if cfg.Nodes != nil {
		t.nodeBase = cfg.Nodes.Stats()
	}

	tcpFwd := tcp.NewForwarder(s, 0, tcpMaxInFlight, t.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, t.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	logx.Infof("ядро: туннель запущен (MTU %d, DNS %s → %v)", cfg.MTU, cfg.DNSAddr, cfg.DNS.Upstreams())
	logx.Infof("настройки: %s", cfg.Policy.Load().Summary())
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

// ResetDirect — смена сети: обрывает только прямые соединения (их путь умер,
// приложения переподключатся через новую сеть). Соединения через сервер идут
// внутри туннеля WireGuard: адрес в туннеле тот же, а сам туннель переезжает
// на новую сеть (Rebind) — они продолжаются без разрыва, приложение не замечает.
func (t *Tunnel) ResetDirect(reason string) (reset, kept int) {
	t.mu.Lock()
	list := make([]*session, 0, len(t.sessions))
	for s := range t.sessions {
		if s.viaServer.Load() {
			kept++
			continue
		}
		list = append(list, s)
	}
	t.mu.Unlock()
	for _, s := range list {
		s.reset.Store(&reason)
		s.abort()
	}
	t.cfg.Stats.KeptOnNetChange.Add(int64(kept))
	t.netChangedAt.Store(time.Now().UnixNano())
	return len(list), kept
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

func (t *Tunnel) netKey() string {
	if t.cfg.NetKey == nil {
		return "unknown"
	}
	if k := t.cfg.NetKey(); k != "" {
		return k
	}
	return "unknown"
}
