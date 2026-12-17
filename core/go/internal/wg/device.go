package wg

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/wg/netstack"
)

// Resolver узнаёт адреса имени сервера через DNS текущей сети (не через туннель).
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

const resolveTimeout = 6 * time.Second

// Device — поднятое устройство WireGuard: wireguard-go поверх своего
// userspace-стека gVisor. Соединения «через сервер» ядро открывает в этом
// стеке (DialTCP/DialUDP), и они уходят в туннель; системный TUN не нужен.
type Device struct {
	name    string
	cfg     *Config
	dev     *device.Device
	net     *netstack.Net
	resolve Resolver

	mu        sync.Mutex
	endpoints []netip.AddrPort
	closed    bool

	started  time.Time
	timing   timing         // пороги статуса — по таймерам конфига (AmneziaWG 3 их меняет)
	kickTo   netip.AddrPort // куда слать пакет-«толчок» (внутри AllowedIPs)
	lastKick atomic.Int64   // unix-нано последнего толчка

	live liveness // живость пути через сервер (liveness.go)
}

// kickEvery — толчки не чаще: библиотека и так повторяет рукопожатие раз в RekeyTimeout.
const kickEvery = 5 * time.Second

// timing — пороги состояния. Рукопожатие обновляется, пока идёт трафик, не
// реже RekeyAfterTime (WireGuard — 120 с); без трафика его подталкивает kick.
type timing struct {
	kickAfter      time.Duration // рукопожатие старше — подтолкнуть
	staleAfter     time.Duration // старше — «сервер не отвечает» (для UI)
	connectTimeout time.Duration // первое рукопожатие дольше — «не отвечает»
}

func timingOf(c *Config) timing {
	sec := func(r Range, def uint32) time.Duration {
		if r.IsZero() {
			return time.Duration(def) * time.Second
		}
		return time.Duration(r.Hi) * time.Second
	}
	rekeyAfter := sec(c.AWG.RekeyAfterTime, 120)
	rejectAfter := sec(c.AWG.RejectAfterTime, 180)
	rekeyTimeout := sec(c.AWG.RekeyTimeout, 5)
	kick := min(rekeyAfter, rejectAfter)
	return timing{
		kickAfter:      kick,
		staleAfter:     kick + max(60*time.Second, 3*rekeyTimeout), // WireGuard: 180 с
		connectTimeout: max(15*time.Second, 3*rekeyTimeout),        // WireGuard: 15 с
	}
}

// Start поднимает устройство. name — имя сервера для журнала. Ошибки — по-русски,
// без ключей: их текст показывается в UI.
func Start(cfg *Config, name string, protect Protector, resolve Resolver) (*Device, error) {
	eps, err := resolveEndpoints(cfg, resolve)
	if err != nil {
		return nil, err
	}
	local := make([]netip.Addr, 0, len(cfg.Addresses))
	for _, a := range cfg.Addresses {
		local = append(local, a.Addr())
	}
	tun, tnet, err := netstack.CreateNetTUN(local, cfg.DNS, cfg.mtu())
	if err != nil {
		return nil, fmt.Errorf("стек WireGuard не создан: %v", err)
	}
	dev := device.NewDevice(tun, newProtectedBind(protect), newLogger())
	uapi, err := cfg.UAPI(eps)
	if err == nil {
		err = dev.IpcSet(uapi)
	}
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard-go не принял конфиг: %v", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("WireGuard не поднялся: %v", err)
	}
	d := &Device{name: name, cfg: cfg, dev: dev, net: tnet, resolve: resolve, endpoints: eps,
		started: time.Now(), kickTo: kickTarget(cfg), timing: timingOf(cfg)}
	logx.Infof("WireGuard: сервер «%s» %s, протокол %s, адрес в туннеле %v, MTU %d", name, d.endpointText(), cfg.Summary().Protocol, cfg.Addresses, cfg.mtu())
	// Рукопожатие сразу, а не при первом пакете приложений: UI видит
	// «подключён». Толчок — и первая проба живости (liveness.go).
	d.live.start(d)
	return d, nil
}

// kickTarget — адрес для пакета-толчка: должен попасть в AllowedIPs (иначе
// wireguard-go его отбросит и рукопожатия не будет) и в семейство адресов
// туннеля (IPv6-DNS при туннеле без IPv6 не достижим). DNS из конфига —
// сначала IPv4, затем 1.1.1.1:53 (полный туннель), затем первый адрес первой
// разрешённой подсети.
func kickTarget(c *Config) netip.AddrPort {
	allowed := func(a netip.Addr) bool {
		fam := len(c.Addresses) == 0 // семейства туннеля неизвестны — не отсеиваем
		for _, ta := range c.Addresses {
			fam = fam || ta.Addr().Is4() == a.Is4()
		}
		if !fam {
			return false
		}
		for _, p := range c.Peers {
			for _, pf := range p.AllowedIPs {
				if pf.Contains(a) {
					return true
				}
			}
		}
		return false
	}
	for _, v4 := range []bool{true, false} {
		for _, d := range c.DNS {
			if d.Is4() == v4 && allowed(d) {
				return netip.AddrPortFrom(d, 53)
			}
		}
	}
	if a := netip.MustParseAddr("1.1.1.1"); allowed(a) {
		return netip.AddrPortFrom(a, 53)
	}
	for _, p := range c.Peers {
		for _, pf := range p.AllowedIPs {
			a := pf.Masked().Addr().Next()
			if !a.IsValid() || !pf.Contains(a) {
				a = pf.Addr() // /32 и /128: единственный адрес подсети
			}
			return netip.AddrPortFrom(a, 9) // discard
		}
	}
	return netip.AddrPort{}
}

// kick — пакет в туннель: wireguard-go начинает рукопожатие, если ключей
// сессии нет или они старше 2 минут. Без него рукопожатие было бы только при
// трафике приложений, и статус «подключён» нельзя было бы показать честно.
// Если можно, толчок — проба живости (DNS-запрос, liveness.go). force — без
// ограничения частоты kickEvery.
func (d *Device) kick(force bool) {
	if !d.kickTo.IsValid() {
		return
	}
	now := time.Now().UnixNano()
	last := d.lastKick.Load()
	if (!force && now-last < int64(kickEvery)) || !d.lastKick.CompareAndSwap(last, now) {
		return
	}
	if d.live.sendProbe(uint16(now)) {
		return
	}
	c, err := d.net.DialUDPAddrPort(netip.AddrPort{}, d.kickTo)
	if err != nil {
		return
	}
	c.Write([]byte{0})
	c.Close()
}

// resolveEndpoints — адреса серверов по пирам: IP как есть, имя — через DNS сети.
func resolveEndpoints(cfg *Config, resolve Resolver) ([]netip.AddrPort, error) {
	out := make([]netip.AddrPort, 0, len(cfg.Peers))
	for i := range cfg.Peers {
		p := &cfg.Peers[i]
		if a, err := netip.ParseAddr(p.Host); err == nil {
			out = append(out, netip.AddrPortFrom(a.Unmap(), p.Port))
			continue
		}
		if resolve == nil {
			return nil, fmt.Errorf("адрес сервера %s не узнать: нет DNS", p.Host)
		}
		ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
		addrs, err := resolve(ctx, p.Host)
		cancel()
		if err != nil || len(addrs) == 0 {
			if err == nil {
				err = fmt.Errorf("нет адресов")
			}
			return nil, fmt.Errorf("адрес сервера %s не найден в DNS: %v", p.Host, err)
		}
		out = append(out, netip.AddrPortFrom(addrs[0], p.Port))
	}
	return out, nil
}

func (d *Device) endpointText() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var parts []string
	for i, ep := range d.endpoints {
		p := &d.cfg.Peers[i]
		if p.Host != ep.Addr().String() {
			parts = append(parts, fmt.Sprintf("%s (%s)", p.Endpoint(), ep))
		} else {
			parts = append(parts, ep.String())
		}
	}
	return strings.Join(parts, ", ")
}

// Name — имя сервера из списка.
func (d *Device) Name() string { return d.name }

// DialTCP открывает TCP-соединение через сервер.
//
// При ошибке — нулевой интерфейс, а не (*gonet.TCPConn)(nil) внутри net.Conn:
// иначе проверка c != nil у вызывающего ложно истинна, и Close такого
// «соединения» роняет процесс (так и было: падение ядра 2026-12-16).
func (d *Device) DialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	c, err := d.net.DialContextTCPAddrPort(ctx, dst)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// HasIPv6 — у туннеля есть адрес IPv6 (иначе IPv6 через сервер не пройдёт).
func (d *Device) HasIPv6() bool {
	for _, a := range d.cfg.Addresses {
		if a.Addr().Is6() {
			return true
		}
	}
	return false
}

// DialUDP открывает «подключённый» UDP-сокет к dst через сервер.
func (d *Device) DialUDP(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
	c, err := d.net.DialUDPAddrPort(netip.AddrPort{}, dst)
	if err != nil {
		return nil, err // нулевой интерфейс (см. DialTCP)
	}
	return c, nil
}

// Rebind — физическая сеть сменилась: заново узнаём адреса серверов по именам
// (у сервера может быть другой адрес для другой сети) и пересоздаём UDP-сокеты,
// чтобы пакеты пошли через новую сеть.
func (d *Device) Rebind() {
	eps, err := resolveEndpoints(d.cfg, d.resolve)
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	var changed strings.Builder
	if err == nil {
		for i, ep := range eps {
			if ep != d.endpoints[i] {
				fmt.Fprintf(&changed, "public_key=%s\nupdate_only=true\nendpoint=%s\n", d.cfg.Peers[i].PublicKey.hex(), ep)
			}
		}
		d.endpoints = eps
	}
	d.mu.Unlock()
	if err != nil {
		logx.Warnf("WireGuard: адрес сервера не обновлён после смены сети: %v — остаётся прежний", err)
	} else if changed.Len() > 0 {
		if err := d.dev.IpcSet(changed.String()); err != nil {
			logx.Warnf("WireGuard: новый адрес сервера не применён: %v", err)
		} else {
			logx.Infof("WireGuard: адрес сервера после смены сети → %s", d.endpointText())
		}
	}
	if err := d.dev.BindUpdate(); err != nil {
		logx.Warnf("WireGuard: сокеты не пересозданы после смены сети: %v", err)
	}
	// Рукопожатие через новую сеть сразу: после долгой мёртвой сети ключи
	// сессии устарели, а повтор по таймеру wireguard-go — до RekeyTimeout
	// (5 с) позже. Со свежими ключами это лишь их смена, данные не рвутся;
	// частоту ограничивает сама библиотека.
	for i := range d.cfg.Peers {
		if p := d.dev.LookupPeer(device.NoisePublicKey(d.cfg.Peers[i].PublicKey)); p != nil {
			p.SendHandshakeInitiation(false)
		}
	}
	// Путь через новую сеть не доказан, пока сервер не ответит: проба сразу.
	// Ключи сессии моложе 2 минут — рукопожатия wireguard-go сам не начнёт,
	// и без пробы мёртвая новая сеть (белые списки) выглядела бы живой.
	d.live.episode(d, true)
}

// Status — состояние для UI и журнала.
type Status struct {
	Up              bool   `json:"up"`
	Server          string `json:"server"`
	Endpoint        string `json:"endpoint"`
	HandshakeAgeSec int64  `json:"handshakeAgeSec"` // -1 — рукопожатия не было
	UpSec           int64  `json:"upSec"`           // сколько секунд устройство поднято
	// Пороги для UI (по таймерам конфига): рукопожатие старше StaleAfterSec —
	// «не отвечает»; без рукопожатия дольше ConnectTimeoutSec после подъёма — тоже.
	StaleAfterSec     int64 `json:"staleAfterSec"`
	ConnectTimeoutSec int64 `json:"connectTimeoutSec"`
	// Responding — путь через сервер передаёт данные (проба живости, см.
	// watch): «не отвечает» видно за секунды, а не по возрасту рукопожатия.
	Responding bool   `json:"responding"`
	Rx         int64  `json:"rx"`
	Tx         int64  `json:"tx"`
	Error      string `json:"error,omitempty"`
}

// Status читает счётчики wireguard-go. Ответ IpcGet содержит ключи — из него
// берутся только время рукопожатия и объёмы.
func (d *Device) Status() Status {
	st := Status{Up: true, Server: d.name, Endpoint: d.endpointText(), HandshakeAgeSec: -1,
		UpSec:             int64(time.Since(d.started) / time.Second),
		StaleAfterSec:     int64(d.timing.staleAfter / time.Second),
		ConnectTimeoutSec: int64(d.timing.connectTimeout / time.Second),
		Responding:        d.Healthy()}
	dump, err := d.dev.IpcGet()
	if err != nil {
		st.Error = err.Error()
		return st
	}
	var latest int64
	for line := range strings.SplitSeq(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "last_handshake_time_sec":
			latest = max(latest, n)
		case "rx_bytes":
			st.Rx += n
		case "tx_bytes":
			st.Tx += n
		}
	}
	if latest > 0 {
		st.HandshakeAgeSec = max(0, time.Now().Unix()-latest)
	}
	// Рукопожатия нет или оно устарело — подталкиваем, пока кто-то смотрит на
	// статус (UI опрашивает раз в секунду только при открытом экране).
	if st.HandshakeAgeSec < 0 || st.HandshakeAgeSec > int64(d.timing.kickAfter/time.Second) {
		d.kick(false)
	}
	return st
}

// Close останавливает устройство: соединения через сервер рвутся.
func (d *Device) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	d.mu.Unlock()
	d.live.stop()
	d.dev.Close()
	logx.Infof("WireGuard: сервер «%s» отключён", d.name)
}

// ── журнал wireguard-go ──────────────────────────────────────────────────

// peerRe — «peer(AbCd…WxYz)»: wireguard-go подписывает сообщения частью
// открытого ключа сервера. Ключи в журнал не пишем даже частично.
var peerRe = regexp.MustCompile(`peer\([^)]*\)`)

func redact(format string, args ...any) string {
	return peerRe.ReplaceAllString(fmt.Sprintf(format, args...), "сервер")
}

func newLogger() *device.Logger {
	return &device.Logger{
		Verbosef: func(format string, args ...any) {
			if logx.Enabled(logx.Debug) {
				logx.Debugf("wg: %s", redact(format, args...))
			}
		},
		// Ошибки повторяются (нет сети — каждые 5 с): не чаще раза в 30 с на вид.
		Errorf: func(format string, args ...any) {
			logx.Every("wg-err "+format, 30*time.Second, logx.Warn, "wg: %s", redact(format, args...))
		},
	}
}
