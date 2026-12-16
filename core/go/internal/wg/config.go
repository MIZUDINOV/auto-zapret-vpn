// Package wg — WireGuard ядра: разбор и проверка конфига wg-quick и
// устройство wireguard-go поверх userspace-стека gVisor.
//
// Правило проекта: ключи не попадают ни в журнал, ни в ответы UI. Поэтому
// ключи хранятся в типе Key, который при печати показывает заглушку, а тексты
// ошибок никогда не повторяют значение ключа.
package wg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxConfigSize — больше этого конфиг WireGuard не бывает; файл крупнее — не он.
const MaxConfigSize = 64 << 10

// DefaultMTU — MTU интерфейса WireGuard по умолчанию (как у wg-quick и wireguard-android).
const DefaultMTU = 1420

// Key — ключ WireGuard (32 байта). Печатается заглушкой, чтобы не утечь в журнал.
type Key [32]byte

func (Key) String() string   { return "<ключ скрыт>" }
func (Key) GoString() string { return "wg.Key{<скрыт>}" }

func (k Key) hex() string { return hex.EncodeToString(k[:]) }

// Peer — секция [Peer].
type Peer struct {
	PublicKey    Key
	PresharedKey *Key
	AllowedIPs   []netip.Prefix
	Host         string // адрес или имя сервера из Endpoint, без скобок
	Port         uint16
	Keepalive    Range // секунды или диапазон (AmneziaWG); нулевой — выключено
}

// Endpoint — адрес сервера, как его показывать человеку («host:port», IPv6 в скобках).
func (p *Peer) Endpoint() string {
	if strings.Contains(p.Host, ":") {
		return "[" + p.Host + "]:" + strconv.Itoa(int(p.Port))
	}
	return p.Host + ":" + strconv.Itoa(int(p.Port))
}

// Config — разобранный и проверенный конфиг.
type Config struct {
	PrivateKey Key
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	MTU        int // 0 — DefaultMTU
	ListenPort int
	AWG        AWG // параметры AmneziaWG; нулевые — обычный WireGuard
	Peers      []Peer
}

// Severity — серьёзность замечания.
type Severity string

const (
	SevError   Severity = "error"   // конфиг не принять
	SevWarning Severity = "warning" // принять, но предупредить
)

// Issue — замечание к строке конфига. Line == 0 — к конфигу целиком.
type Issue struct {
	Line     int      `json:"line"`
	Severity Severity `json:"severity"`
	Msg      string   `json:"msg"`
}

// Summary — что показать в UI перед сохранением. Секретов не содержит.
type Summary struct {
	Endpoint   string   `json:"endpoint"` // первый пир
	Addresses  []string `json:"addresses"`
	DNS        []string `json:"dns"`
	Peers      int      `json:"peers"`
	MTU        int      `json:"mtu"`
	FullTunnel bool     `json:"fullTunnel"` // AllowedIPs покрывают весь IPv4
	// Protocol — «WireGuard» или «AmneziaWG …» (минимальная версия по параметрам).
	Protocol string `json:"protocol"`
}

// Result — итог проверки для UI (zvWGParse).
type Result struct {
	OK      bool     `json:"ok"`
	Issues  []Issue  `json:"issues"`
	Summary *Summary `json:"summary,omitempty"`
}

// Check разбирает text и возвращает итог для UI.
func Check(text string) Result {
	c, issues := Parse(text)
	if c != nil {
		if err := libraryCheck(c); err != nil {
			issues = append(issues, Issue{Severity: SevError, Msg: "amneziawg-go не принял конфиг: " + libraryMessage(err)})
			c = nil
		}
	}
	r := Result{OK: c != nil, Issues: issues}
	if r.Issues == nil {
		r.Issues = []Issue{}
	}
	if c != nil {
		s := c.Summary()
		r.Summary = &s
	}
	return r
}

// Summary — сводка без секретов.
func (c *Config) Summary() Summary {
	s := Summary{Peers: len(c.Peers), MTU: c.mtu(), FullTunnel: c.FullTunnel(), Protocol: "WireGuard"}
	if v := c.AWG.version(); v != "" {
		s.Protocol = v
	}
	if len(c.Peers) > 0 {
		s.Endpoint = c.Peers[0].Endpoint()
	}
	for _, a := range c.Addresses {
		s.Addresses = append(s.Addresses, a.String())
	}
	for _, d := range c.DNS {
		s.DNS = append(s.DNS, d.String())
	}
	if s.Addresses == nil {
		s.Addresses = []string{}
	}
	if s.DNS == nil {
		s.DNS = []string{}
	}
	return s
}

func (c *Config) mtu() int {
	if c.MTU == 0 {
		return DefaultMTU
	}
	return c.MTU
}

// FullTunnel — AllowedIPs пиров вместе покрывают весь IPv4.
func (c *Config) FullTunnel() bool {
	var all []netip.Prefix
	for _, p := range c.Peers {
		all = append(all, p.AllowedIPs...)
	}
	return coversAllV4(all)
}

// coversAllV4 — объединение префиксов покрывает 0.0.0.0/0 (в том числе
// разбиением вроде 0.0.0.0/1 + 128.0.0.0/1).
func coversAllV4(ps []netip.Prefix) bool {
	type span struct{ lo, hi uint64 }
	var spans []span
	for _, p := range ps {
		if !p.Addr().Is4() {
			continue
		}
		a := p.Masked().Addr().As4()
		lo := uint64(a[0])<<24 | uint64(a[1])<<16 | uint64(a[2])<<8 | uint64(a[3])
		spans = append(spans, span{lo, lo + (uint64(1) << (32 - p.Bits())) - 1})
	}
	slices.SortFunc(spans, func(x, y span) int {
		switch {
		case x.lo < y.lo:
			return -1
		case x.lo > y.lo:
			return 1
		}
		return 0
	})
	var next uint64 // первый ещё не покрытый адрес
	for _, s := range spans {
		if s.lo > next {
			return false
		}
		if s.hi+1 > next {
			next = s.hi + 1
		}
	}
	return next > 0xFFFFFFFF
}

// UAPI — конфиг в формате IpcSet amneziawg-go. endpoints — адреса серверов
// (уже разрешённые имена) по одному на пир, в порядке c.Peers. Параметры
// устройства (в том числе AmneziaWG) — до первого public_key.
func (c *Config) UAPI(endpoints []netip.AddrPort) (string, error) {
	if len(endpoints) != len(c.Peers) {
		return "", fmt.Errorf("адресов серверов %d, а пиров %d", len(endpoints), len(c.Peers))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", c.PrivateKey.hex())
	if c.ListenPort != 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", c.ListenPort)
	}
	c.AWG.writeUAPI(&b)
	b.WriteString("replace_peers=true\n")
	for i, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.hex())
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PresharedKey.hex())
		}
		ep := endpoints[i]
		ep = netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
		fmt.Fprintf(&b, "endpoint=%s\n", ep)
		fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", p.Keepalive)
		b.WriteString("replace_allowed_ips=true\n")
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String(), nil
}

// ── разбор ───────────────────────────────────────────────────────────────

// Параметры wg-quick, которые к самому туннелю не относятся: на Android их
// выполнять некому и незачем.
var wgQuickOnly = map[string]bool{
	"preup": true, "postup": true, "predown": true, "postdown": true,
	"table": true, "saveconfig": true, "fwmark": true,
}

type parser struct {
	issues []Issue
	cfg    Config

	section   string // "", "interface", "peer"
	ifaceLine int    // строка заголовка [Interface]; 0 — не было
	peer      *Peer
	peerLine  int
	peerLines []int          // строки заголовков [Peer] по порядку
	seen      map[string]int // одиночный параметр текущей секции → строка
	ifaceSeen map[string]int // то же для [Interface] после её закрытия
}

func (p *parser) add(line int, sev Severity, format string, args ...any) {
	p.issues = append(p.issues, Issue{Line: line, Severity: sev, Msg: fmt.Sprintf(format, args...)})
}

func (p *parser) errorf(line int, format string, args ...any) {
	p.add(line, SevError, format, args...)
}

func (p *parser) warnf(line int, format string, args ...any) {
	p.add(line, SevWarning, format, args...)
}

// Parse разбирает конфиг wg-quick. Если есть хоть одна ошибка, конфиг nil;
// предупреждения конфиг не отменяют.
func Parse(text string) (*Config, []Issue) {
	p := &parser{}
	if len(text) > MaxConfigSize {
		p.errorf(0, "Файл больше 64 КБ — это не конфиг WireGuard")
		return nil, p.issues
	}
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		p.errorf(0, "Это не текст — выберите файл конфигурации WireGuard (.conf)")
		return nil, p.issues
	}
	text = strings.TrimPrefix(text, "\uFEFF")
	if strings.TrimSpace(text) == "" {
		p.errorf(0, "Конфиг пустой")
		return nil, p.issues
	}

	for i, raw := range strings.Split(text, "\n") {
		p.line(i+1, raw)
	}
	p.closeSection()
	p.finish()

	if slices.ContainsFunc(p.issues, func(is Issue) bool { return is.Severity == SevError }) {
		return nil, p.issues
	}
	c := p.cfg
	return &c, p.issues
}

func (p *parser) line(n int, raw string) {
	s := raw
	if i := strings.IndexByte(s, '#'); i >= 0 { // как у wg-quick: всё после # — комментарий
		s = s[:i]
	}
	s = strings.TrimSpace(strings.TrimSuffix(s, "\r"))
	if s == "" {
		return
	}
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			p.errorf(n, "Заголовок секции не закрыт «]»")
			return
		}
		p.closeSection()
		name := strings.ToLower(strings.TrimSpace(s[1 : len(s)-1]))
		switch name {
		case "interface":
			if p.ifaceLine != 0 {
				p.errorf(n, "Секция [Interface] повторяется (первая — строка %d)", p.ifaceLine)
			} else {
				p.ifaceLine = n
			}
			p.section = "interface"
		case "peer":
			p.peer = &Peer{}
			p.peerLine = n
			p.section = "peer"
		default:
			p.errorf(n, "Неизвестная секция [%s] — ожидаются [Interface] и [Peer]", shown(strings.TrimSpace(s[1:len(s)-1])))
			p.section = "unknown"
		}
		p.seen = map[string]int{}
		return
	}
	eq := strings.IndexByte(s, '=')
	if eq < 0 {
		p.errorf(n, "Строка не похожа на «Параметр = значение»")
		return
	}
	key := strings.TrimSpace(s[:eq])
	val := strings.TrimSpace(s[eq+1:])
	lkey := strings.ToLower(key)
	if key == "" {
		p.errorf(n, "Нет имени параметра перед «=»")
		return
	}
	if !validKeyName(key) {
		// «PrivateKey <ключ>=» без « = »: до первого «=» — весь ключ. Не повторяем его.
		p.errorf(n, "Строка не похожа на «Параметр = значение»")
		return
	}
	switch p.section {
	case "":
		p.errorf(n, "%s указан вне секции [Interface] или [Peer]", key)
	case "interface":
		p.ifaceKey(n, key, lkey, val)
	case "peer":
		p.peerKey(n, key, lkey, val)
	case "unknown":
		// ошибка уже есть у заголовка секции
	}
}

// once — одиночный параметр не повторяется в секции.
func (p *parser) once(n int, key, lkey string) bool {
	if first, ok := p.seen[lkey]; ok {
		p.errorf(n, "%s указан повторно (первый раз — строка %d)", key, first)
		return false
	}
	p.seen[lkey] = n
	return true
}

func (p *parser) ifaceKey(n int, key, lkey, val string) {
	switch {
	case lkey == "privatekey":
		if !p.once(n, key, lkey) {
			return
		}
		if k, ok := p.key(n, key, val); ok {
			p.cfg.PrivateKey = k
		}
	case lkey == "address":
		p.seen[lkey] = n
		for _, item := range splitList(val) {
			pf, err := parsePrefix(item)
			if err != nil {
				p.errorf(n, "Address: «%s» — не IP-адрес (пример: 10.0.0.2/32)", shown(item))
				continue
			}
			p.cfg.Addresses = append(p.cfg.Addresses, pf)
		}
	case lkey == "dns":
		for _, item := range splitList(val) {
			a, err := netip.ParseAddr(item)
			if err != nil {
				p.warnf(n, "DNS: «%s» — не IP-адрес; поисковые домены не поддерживаются, пропущено", shown(item))
				continue
			}
			p.cfg.DNS = append(p.cfg.DNS, a.Unmap())
		}
	case lkey == "mtu":
		if !p.once(n, key, lkey) {
			return
		}
		v, err := strconv.Atoi(val)
		if err != nil || v < 1280 || v > 65535 {
			p.errorf(n, "MTU: «%s» — нужно число от 1280 до 65535", shown(val))
			return
		}
		p.cfg.MTU = v
	case lkey == "listenport":
		if !p.once(n, key, lkey) {
			return
		}
		v, err := strconv.Atoi(val)
		if err != nil || v < 0 || v > 65535 {
			p.errorf(n, "ListenPort: «%s» — нужно число от 0 до 65535", shown(val))
			return
		}
		p.cfg.ListenPort = v
	case wgQuickOnly[lkey]:
		p.warnf(n, "%s — параметр wg-quick, на Android не нужен, пропущен", key)
	case lkey == "excludedapplications" || lkey == "includedapplications":
		// Пишут экспорты приложений WireGuard/AmneziaWG; приложения у нас выбирает режим.
		p.warnf(n, "%s — список приложений из другого VPN-приложения, здесь не используется, пропущен", key)
	case p.awgKey(n, key, lkey, val):
	default:
		p.errorf(n, "Неизвестный параметр %s в [Interface]", key)
	}
}

func (p *parser) peerKey(n int, key, lkey, val string) {
	pr := p.peer
	switch {
	case lkey == "publickey":
		if !p.once(n, key, lkey) {
			return
		}
		if k, ok := p.key(n, key, val); ok {
			pr.PublicKey = k
		}
	case lkey == "presharedkey":
		if !p.once(n, key, lkey) {
			return
		}
		if k, ok := p.key(n, key, val); ok {
			pr.PresharedKey = &k
		}
	case lkey == "allowedips":
		p.seen[lkey] = n
		for _, item := range splitList(val) {
			pf, err := parsePrefix(item)
			if err != nil {
				p.errorf(n, "AllowedIPs: «%s» — не подсеть (пример: 0.0.0.0/0)", shown(item))
				continue
			}
			pr.AllowedIPs = append(pr.AllowedIPs, pf.Masked())
		}
	case lkey == "endpoint":
		if !p.once(n, key, lkey) {
			return
		}
		host, port, msg := parseEndpoint(val)
		if msg != "" {
			p.errorf(n, "Endpoint: %s", msg)
			return
		}
		pr.Host, pr.Port = host, port
	case lkey == "persistentkeepalive":
		if !p.once(n, key, lkey) {
			return
		}
		if strings.EqualFold(val, "off") || val == "" {
			pr.Keepalive = Range{}
			return
		}
		// AmneziaWG допускает диапазон «25-35» (интервал выбирается случайно).
		v, ok := parseRange(val)
		if !ok || v.Hi > 65535 {
			p.errorf(n, "PersistentKeepalive: «%s» — нужно число секунд от 0 до 65535, диапазон «от-до» или off", shown(val))
			return
		}
		pr.Keepalive = v
	default:
		p.errorf(n, "Неизвестный параметр %s в [Peer]", key)
	}
}

// key разбирает ключ. Значение ключа в текст ошибки не попадает.
func (p *parser) key(n int, name, val string) (Key, bool) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(val)
	if err != nil || len(b) != len(k) {
		p.errorf(n, "%s: неверный ключ — ожидается 44 символа base64 (32 байта)", name)
		return k, false
	}
	copy(k[:], b)
	return k, true
}

// closeSection завершает текущую секцию: проверяет обязательные поля пира.
func (p *parser) closeSection() {
	if p.section == "peer" && p.peer != nil {
		pr, n := p.peer, p.peerLine
		if _, ok := p.seen["publickey"]; !ok {
			p.errorf(n, "В [Peer] нет PublicKey — открытого ключа сервера")
		}
		if _, ok := p.seen["endpoint"]; !ok {
			p.errorf(n, "В [Peer] нет Endpoint — адреса сервера")
		}
		if _, ok := p.seen["allowedips"]; !ok {
			p.errorf(n, "В [Peer] нет AllowedIPs — через сервер ничего не пойдёт")
		}
		p.cfg.Peers = append(p.cfg.Peers, *pr)
		p.peerLines = append(p.peerLines, n)
	}
	if p.section == "interface" {
		p.ifaceSeen = p.seen
		if _, ok := p.seen["privatekey"]; !ok {
			p.errorf(p.ifaceLine, "В [Interface] нет PrivateKey — закрытого ключа")
		}
		if _, ok := p.seen["address"]; !ok {
			p.errorf(p.ifaceLine, "В [Interface] нет Address — адреса внутри туннеля")
		}
	}
	p.section = ""
	p.peer = nil
}

// finish — проверки конфига целиком.
func (p *parser) finish() {
	if p.ifaceLine == 0 {
		p.errorf(0, "Нет секции [Interface] — это не конфиг WireGuard")
	}
	if len(p.peerLines) == 0 {
		p.errorf(0, "Нет секции [Peer] — не указан сервер")
	}
	for i := range p.cfg.Peers {
		for j := range i {
			a, b := &p.cfg.Peers[i], &p.cfg.Peers[j]
			if a.PublicKey == b.PublicKey && a.PublicKey != (Key{}) {
				p.errorf(p.peerLines[i], "Этот [Peer] повторяет PublicKey пира со строки %d", p.peerLines[j])
			}
		}
	}
	if p.ifaceLine != 0 {
		p.awgCheck(p.ifaceLine)
	}
	if p.ifaceLine != 0 && len(p.peerLines) > 0 && !slices.ContainsFunc(p.issues, func(is Issue) bool { return is.Severity == SevError }) {
		if !p.cfg.FullTunnel() {
			p.warnf(0, "AllowedIPs не покрывают весь интернет (0.0.0.0/0) — часть сайтов через сервер не откроется")
		}
	}
}

func splitList(val string) []string {
	var out []string
	for item := range strings.SplitSeq(val, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// parsePrefix — «a.b.c.d/n» или просто адрес (тогда /32 или /128).
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		pf, err := netip.ParsePrefix(s)
		if err != nil {
			return pf, err
		}
		return netip.PrefixFrom(pf.Addr().Unmap(), pf.Bits()), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// parseEndpoint — «host:port» или «[v6]:port». msg != "" — ошибка для человека.
func parseEndpoint(s string) (host string, port uint16, msg string) {
	host, port, msg = parseEndpointRaw(s)
	if msg != "" && (shown(s) != s) {
		msg = "не похоже на адрес:порт (пример: vpn.example.com:51820)"
	}
	return host, port, msg
}

func parseEndpointRaw(s string) (host string, port uint16, msg string) {
	var ps string
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 || !strings.HasPrefix(s[end+1:], ":") {
			return "", 0, fmt.Sprintf("«%s» — ожидается [IPv6]:порт", s)
		}
		host, ps = s[1:end], s[end+2:]
		if _, err := netip.ParseAddr(host); err != nil {
			return "", 0, fmt.Sprintf("«%s» — в скобках не IPv6-адрес", host)
		}
	default:
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return "", 0, fmt.Sprintf("«%s» — не указан порт (пример: vpn.example.com:51820)", s)
		}
		host, ps = s[:i], s[i+1:]
		if strings.Contains(host, ":") {
			return "", 0, fmt.Sprintf("«%s» — IPv6-адрес пишется в скобках: [адрес]:порт", s)
		}
		if host == "" {
			return "", 0, fmt.Sprintf("«%s» — не указан адрес сервера", s)
		}
		if _, err := netip.ParseAddr(host); err != nil && !validHostname(host) {
			return "", 0, fmt.Sprintf("«%s» — не адрес и не имя сервера", host)
		}
	}
	v, err := strconv.Atoi(ps)
	if err != nil || v < 1 || v > 65535 {
		return "", 0, fmt.Sprintf("порт «%s» — нужно число от 1 до 65535", ps)
	}
	return host, uint16(v), ""
}

// validKeyName — имя параметра wg-quick: латиница и цифры. Иное — не имя (а,
// например, ключ, слипшийся с именем), его в тексте ошибки не повторяем.
func validKeyName(k string) bool {
	if len(k) > 30 {
		return false
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// shown — значение для текста замечания. Длинное или похожее на ключ base64
// не повторяем: строки конфига бывают перепутаны, и в «Address» может стоять ключ.
func shown(v string) string {
	if len(v) > 40 || looksLikeKey(v) {
		return "…"
	}
	return v
}

func looksLikeKey(v string) bool {
	if len(v) < 40 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '=') {
			return false
		}
	}
	return true
}

func validHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}
