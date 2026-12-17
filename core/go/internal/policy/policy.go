package policy

import (
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// OtherGroup — группа соединения приложения сервиса к сайту, которого нет
// в группах сервиса (например, реклама в приложении YouTube).
const OtherGroup = "other"

// Source — откуда взята метка сервиса.
type Source uint8

const (
	SourceNone Source = iota
	SourceApp         // приложение, открывшее соединение (UID)
	SourceSNI         // имя сайта из ClientHello / HTTP Host
	SourceDNS         // имя сайта из ответов нашего DNS для этого IP
	SourceCIDR        // адрес из сетей сервиса
)

func (s Source) String() string {
	switch s {
	case SourceApp:
		return "приложение"
	case SourceSNI:
		return "SNI"
	case SourceDNS:
		return "DNS"
	case SourceCIDR:
		return "сеть"
	default:
		return "нет"
	}
}

// Input — что известно о соединении. Имена — в нижнем регистре, без точки в конце.
type Input struct {
	App      string     // имя пакета приложения-владельца; "" если неизвестно или системное
	SNI      string     // SNI / HTTP Host; "" до первого пакета
	DNSNames []string   // имена, под которыми наш DNS выдавал этот IP
	Dst      netip.Addr // адрес сервера
	ECH      bool       // в ClientHello есть ECH (настоящий или GREASE)
	// DNSPartial: список DNSNames может быть неполным (имена вытеснялись или
	// истекли) — тогда «все имена IP относятся к сервису» утверждать нельзя.
	DNSPartial bool
	// ViaServer — режим AUTO: обход этой группы в текущей сети сейчас не
	// работает (решает туннель по неудачам и зависаниям), значение — причина
	// для журнала. Тогда группа идёт через сервер; в DIRECT и WIREGUARD не
	// действует (ТЗ: «Обход» на сервер не переключается).
	ViaServer string
}

// Label — метка соединения для маршрута, журнала и выбора стратегии.
type Label struct {
	Service    string // id сервиса; "" — без метки
	Name       string // название сервиса для журнала
	Group      string // группа сервиса или OtherGroup
	Host       string // имя сайта, по которому определена группа ("" если нет)
	Source     Source // откуда известен сервис
	HostSource Source // откуда известно имя Host (SNI или DNS)
	// Site — регистрируемый домен (eTLD+1) для соединений вне групп сервисов
	// (браузер, прочие приложения, сайты вне групп приложения сервиса): ключ
	// самообучения обхода. "" — имени нет (IP, ECH без DNS-имени).
	Site  string
	svc   int // индекс сервиса в конфиге
	group int // индекс группы; -1 для OtherGroup
}

func (l Label) Known() bool { return l.Service != "" }

// LearnService — сервис ключей памяти обхода для сайтов без профиля:
// {Net, "*", Site} в Selector и памяти переходов AUTO.
const LearnService = "*"

// BypassKey — сервис и группа для памяти обхода: группа сервиса или
// «*»+сайт для самообучения; ("", "") — памяти нет.
func (l Label) BypassKey() (service, group string) {
	switch {
	case l.Known() && l.group >= 0:
		return l.Service, l.Group
	case l.Site != "":
		return LearnService, l.Site
	}
	return "", ""
}

// echPublic — внешние имена настоящего ECH (общие для многих сайтов).
var echPublic = map[string]bool{"cloudflare-ech.com": true}

func h0(in Input) string { return strings.TrimSuffix(strings.ToLower(in.SNI), ".") }

// siteOf — регистрируемый домен соединения: из SNI, при ECH (внешнее имя
// общее для многих сайтов) — из имени DNS; IP и ошибки — "".
func siteOf(in Input) string {
	h := in.SNI
	// ECH (у Chrome почти всегда — GREASE): внешнее имя может быть общим
	// (cloudflare-ech.com); как в matchByName — DNS, только если SNI нет среди
	// имён этого IP.
	if h == "" || (in.ECH && len(in.DNSNames) > 0 && !slices.Contains(in.DNSNames, h)) {
		h = ""
		if len(in.DNSNames) > 0 {
			h = in.DNSNames[0]
		}
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || (in.ECH && h == h0(in)) && echPublic[h] {
		return "" // внешнее имя настоящего ECH — общее для многих сайтов
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	s, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return ""
	}
	return s
}

// String — «YouTube·video www.youtube.com (SNI)» для журнала.
func (l Label) String() string {
	if !l.Known() {
		if l.Host != "" {
			return l.Host
		}
		return "—"
	}
	s := l.Name + "·" + l.Group
	if l.Host != "" {
		s += " " + l.Host
	}
	src := l.Source.String()
	if l.Source == SourceApp && l.HostSource != SourceNone {
		src += "+" + l.HostSource.String()
	}
	return s + " (" + src + ")"
}

type ruleKind uint8

const (
	ruleSuffix  ruleKind = iota // домен и поддомены
	ruleExact                   // ^домен: только сам домен
	ruleExclude                 // !домен: исключение
)

type ref struct{ svc, group int }

type cidrRef struct {
	p   netip.Prefix
	svc int
}

// Engine — неизменяемый снимок настроек, подготовленный для быстрого сопоставления.
// Туннель держит указатель на текущий снимок и меняет его целиком.
type Engine struct {
	cfg     Config
	suffix  map[string]ref
	exact   map[string]ref
	exclude map[string]int // домен → сервис, из которого он исключён
	apps    map[string]int
	cidrs   []cidrRef
	sniff   map[uint16]bool
	groups  map[string]*Group // «сервис|группа» → группа (свойства узлов, порог подтверждения)
}

// New готовит снимок; конфиг должен пройти Validate.
func New(cfg Config) (*Engine, error) {
	e := &Engine{
		cfg:     cfg,
		suffix:  map[string]ref{},
		exact:   map[string]ref{},
		exclude: map[string]int{},
		apps:    map[string]int{},
		sniff:   map[uint16]bool{},
		groups:  map[string]*Group{},
	}
	for si, s := range cfg.Services {
		if !s.Enabled {
			continue
		}
		for _, a := range s.Apps {
			if _, dup := e.apps[a]; !dup {
				e.apps[a] = si
			}
		}
		for gi, g := range s.Groups {
			e.groups[s.ID+"|"+g.ID] = &e.cfg.Services[si].Groups[gi]
			for _, rule := range g.Domains {
				d, kind, err := parseRule(rule)
				if err != nil {
					return nil, err
				}
				switch kind {
				case ruleExclude:
					e.exclude[d] = si
				case ruleExact:
					if _, dup := e.exact[d]; !dup {
						e.exact[d] = ref{si, gi}
					}
				default:
					if _, dup := e.suffix[d]; !dup {
						e.suffix[d] = ref{si, gi}
					}
				}
			}
		}
		for _, p := range s.CIDRs {
			pp, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, err
			}
			if pp.Addr().Is4In6() && pp.Bits() >= 96 { // ::ffff:a.b.c.d/N → a.b.c.d/(N-96)
				pp = netip.PrefixFrom(pp.Addr().Unmap(), pp.Bits()-96)
			}
			e.cidrs = append(e.cidrs, cidrRef{pp.Masked(), si})
		}
	}
	for _, p := range cfg.Bypass.SniffPorts {
		e.sniff[uint16(p)] = true
	}
	return e, nil
}

func (e *Engine) Config() Config { return e.cfg }

// Group — свойства группы сервиса по id (nil — нет такой включённой группы,
// например OtherGroup). Не менять: общий снимок.
func (e *Engine) Group(service, group string) *Group {
	if service == "" {
		return nil
	}
	return e.groups[service+"|"+group]
}

// IsNode: host — узел раздачи группы (по шаблонам NodeHost).
func (g *Group) IsNode(host string) bool {
	if g == nil {
		return false
	}
	for _, p := range g.NodeHost {
		if ok, _ := path.Match(p, host); ok {
			return true
		}
	}
	return false
}

// ManyNodes: у группы много взаимозаменяемых узлов раздачи.
func (g *Group) ManyNodes() bool { return g != nil && len(g.NodeHost) > 0 }

// Quarantine: отказавший узел — отказ на SYN, а не путь через сервер.
func (g *Group) Quarantine() bool { return g.ManyNodes() && g.NodeFail == NodeFailQuarantine }

// IsMedia: строгий сторож узлов видео (см. Group.Media).
func (g *Group) IsMedia() bool { return g.ManyNodes() && g.Media }

// ConfirmBytes — порог подтверждения стратегии данными (0 — по умолчанию).
func (g *Group) ConfirmBytes() int {
	if g == nil || g.ConfirmKB == 0 {
		return 0
	}
	return g.ConfirmKB << 10
}

// HasBlock: есть ли включённый сервис с маршрутом block (тогда туннель ждёт
// ответа о приложении-владельце до подключения, чтобы блокировать сразу).
func (e *Engine) HasBlock() bool {
	for _, s := range e.cfg.Services {
		if s.Enabled && s.Route == RouteBlock {
			return true
		}
	}
	return false
}

// SniffPort: читать ли первый пакет приложения на этом порту.
func (e *Engine) SniffPort(port uint16) bool { return e.sniff[port] }

// matchHost ищет правило для имени. Исключение («!домен») для самого имени или
// любого его родителя побеждает; иначе берётся самое точное правило: само имя
// (точное или с поддоменами), затем родительские домены.
func (e *Engine) matchHost(host string) (ref, bool) {
	if host == "" {
		return ref{}, false
	}
	if hasUpper(host) {
		host = strings.ToLower(host)
	}
	host = strings.TrimSuffix(host, ".")
	if len(e.exclude) > 0 {
		for sub := host; ; {
			if _, ex := e.exclude[sub]; ex {
				return ref{}, false
			}
			i := strings.IndexByte(sub, '.')
			if i < 0 {
				break
			}
			sub = sub[i+1:]
		}
	}
	if r, ok := e.exact[host]; ok {
		return r, true
	}
	for sub := host; ; {
		if r, ok := e.suffix[sub]; ok {
			return r, true
		}
		i := strings.IndexByte(sub, '.')
		if i < 0 {
			return ref{}, false
		}
		sub = sub[i+1:]
	}
}

func hasUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}

func (e *Engine) label(svc, group int, host string, src, hostSrc Source) Label {
	s := e.cfg.Services[svc]
	l := Label{Service: s.ID, Name: s.Name, Group: OtherGroup, Host: host, Source: src, HostSource: hostSrc, svc: svc, group: -1}
	if group >= 0 {
		l.Group, l.group = s.Groups[group].ID, group
	}
	return l
}

// matchByName ищет сервис по имени сайта. SNI главнее DNS: если SNI есть,
// метка берётся только из него — иначе общий IP Google (www.google.com и
// youtube.com на одном адресе) давал бы чужую метку по DNS. Исключение — ECH:
// настоящее имя спрятано, снаружи общее публичное имя, и тогда смотрим DNS.
// ECH-флаг стоит и у «пустого» GREASE ECH (Chrome шлёт его всегда), поэтому
// DNS берётся, только если SNI не входит в имена этого IP.
func (e *Engine) matchByName(in Input) (r ref, host string, src Source, ok bool) {
	if in.SNI != "" {
		if r, ok := e.matchHost(in.SNI); ok {
			return r, in.SNI, SourceSNI, true
		}
		if !in.ECH || slices.Contains(in.DNSNames, in.SNI) {
			return ref{}, "", SourceNone, false
		}
	}
	for _, n := range in.DNSNames {
		if r, ok := e.matchHost(n); ok {
			return r, n, SourceDNS, true
		}
	}
	return ref{}, "", SourceNone, false
}

func firstHost(in Input) (string, Source) {
	switch {
	case in.SNI != "":
		return in.SNI, SourceSNI
	case len(in.DNSNames) > 0:
		return in.DNSNames[0], SourceDNS
	}
	return "", SourceNone
}

// Classify определяет сервис и группу соединения.
//
// Порядок: имя сайта (SNI, затем DNS) вместе с приложением-владельцем, затем
// только приложение, затем сети.
//   - Приложение сервиса к сайту своего сервиса → сервис, группа по имени.
//   - Приложение к сайту другого сервиса (встроенный плеер YouTube в Telegram)
//     → сервис сайта: ему нужен свой обход и своё правило QUIC.
//   - Приложение к сайту вне сервисов → сервис приложения, группа OtherGroup.
func (e *Engine) Classify(in Input) Label {
	l := e.classify(in)
	if l.group < 0 {
		l.Site = siteOf(in)
	}
	return l
}

// appIndex — сервис приложения; app — имя пакета или несколько через запятую
// (общий UID): подходит любое из них.
func (e *Engine) appIndex(app string) (int, bool) {
	if app == "" {
		return 0, false
	}
	if si, ok := e.apps[app]; ok {
		return si, true
	}
	if !strings.Contains(app, ",") {
		return 0, false
	}
	for _, a := range strings.Split(app, ",") {
		if si, ok := e.apps[a]; ok {
			return si, true
		}
	}
	return 0, false
}

func (e *Engine) classify(in Input) Label {
	r, host, hsrc, named := e.matchByName(in)
	if si, ok := e.appIndex(in.App); ok {
		if named && r.svc == si {
			return e.label(si, r.group, host, SourceApp, hsrc)
		}
		if named {
			return e.label(r.svc, r.group, host, hsrc, hsrc)
		}
		h, hs := firstHost(in)
		return e.label(si, -1, h, SourceApp, hs)
	}
	if named {
		return e.label(r.svc, r.group, host, hsrc, hsrc)
	}
	if in.Dst.IsValid() {
		dst := in.Dst.Unmap()
		for _, c := range e.cidrs {
			if c.p.Contains(dst) {
				h, _ := firstHost(in)
				return e.label(c.svc, -1, h, SourceCIDR, SourceNone)
			}
		}
	}
	h, hs := firstHost(in)
	return Label{Host: h, HostSource: hs, group: -1}
}

// Certain: можно ли доверять метке настолько, чтобы заблокировать соединение
// до первого пакета (на SYN). Да — если сервис известен по приложению, сети
// или SNI. По одним DNS-именам — только на портах, где первый пакет не читается
// (sniffable == false), и только если все имена IP относятся к этому сервису:
// кэш знает лишь имена, прошедшие через наш DNS, а у Google один IP на многие
// сервисы, поэтому на 443/80 ждём SNI.
func (e *Engine) Certain(in Input, l Label, sniffable bool) bool {
	if !l.Known() {
		return false
	}
	switch l.Source {
	case SourceApp, SourceCIDR, SourceSNI:
		return true
	}
	if sniffable || len(in.DNSNames) == 0 || in.DNSPartial {
		return false
	}
	for _, n := range in.DNSNames {
		r, ok := e.matchHost(n)
		if !ok || r.svc != l.svc {
			return false
		}
	}
	return true
}

// Outbound — куда направить соединение.
type Outbound uint8

const (
	OutDirect Outbound = iota // напрямую через текущую сеть
	OutWG                     // через WireGuard (этап 5)
	OutBlock                  // отклонить
)

func (o Outbound) String() string {
	switch o {
	case OutWG:
		return "через сервер"
	case OutBlock:
		return "блок"
	default:
		return "напрямую"
	}
}

// Proto — транспорт соединения.
type Proto uint8

const (
	TCP Proto = iota
	UDP
)

// Decision — решение по соединению.
type Decision struct {
	Out    Outbound
	Bypass bool // применять обход DPI (только TCP: группы сервиса с обходом и самообучение)
	// Learn — самообучение сайта без профиля (Label.Site): первая ступень «none».
	Learn bool
	QUIC  QUIC // для UDP/443: allow, reject или drop
	Label Label
	// Note — пояснение для журнала, если решение не очевидно из маршрута
	// (например, «маршрут wg, режим DIRECT → напрямую»).
	Note string
}

// Decide выбирает маршрут по режиму, маршруту сервиса и метке.
//
//	режим DIRECT:    block → блок; bypass → напрямую с обходом (известные группы),
//	                 остальное → напрямую; wg → напрямую (сервера в этом режиме нет);
//	                 без метки → DefaultRoute (wg → напрямую).
//	режим WIREGUARD: block → блок; всё остальное → через сервер.
//	режим AUTO:      block → блок; bypass → напрямую с обходом (известные группы),
//	                 прочее этого сервиса → через сервер; direct → напрямую;
//	                 wg и без метки → через сервер (DefaultRoute в AUTO не действует).
//
// QUIC (UDP/443): правило группы. По одним DNS-именам отклоняем, только если все
// имена IP ведут в группы с reject/drop — иначе заденем другие сервисы Google на
// том же адресе. QUIC приложения сервиса с обходом к адресу без имени получает
// самое строгое правило групп сервиса: это точно его трафик, и на TCP ему лучше.
func (e *Engine) Decide(in Input, l Label, proto Proto, port uint16) Decision {
	d := Decision{Label: l, QUIC: QUICAllow}
	route := e.cfg.DefaultRoute
	known := l.Known()
	if known {
		route = e.cfg.Services[l.svc].Route
	}
	inGroup := known && l.group >= 0
	// Самообучение: сайт без группы сервиса (браузер, прочие приложения, сайт
	// вне групп приложения сервиса) с именем; маршрут не «сервер» и не «блок».
	learn := !inGroup && l.Site != "" && (route == RouteDirect || route == RouteBypass)

	switch {
	case route == RouteBlock:
		d.Out = OutBlock
	case e.cfg.Mode == ModeWireGuard:
		d.Out = OutWG
	case e.cfg.Mode == ModeAuto:
		switch {
		case route == RouteBypass && inGroup && in.ViaServer != "":
			d.Out, d.Note = OutWG, in.ViaServer
		case route == RouteBypass && inGroup:
			d.Out, d.Bypass = OutDirect, true
		case learn && e.cfg.LearnAuto && in.ViaServer != "":
			d.Out, d.Note = OutWG, in.ViaServer
		case learn && e.cfg.LearnAuto:
			d.Out, d.Bypass, d.Learn = OutDirect, true, true
		case route == RouteDirect && known:
			d.Out = OutDirect
		default:
			d.Out = OutWG
		}
	default: // DIRECT
		d.Out = OutDirect
		switch {
		case route == RouteBypass && inGroup:
			d.Bypass = true
		case learn:
			d.Bypass, d.Learn = true, true
		case route == RouteWG:
			d.Note = "маршрут wg, режим DIRECT → напрямую"
		}
	}
	if proto != TCP {
		d.Bypass, d.Learn = false, false
	}
	if proto == UDP && port == 443 {
		d.QUIC = e.quicRule(in, l, route, d.Out)
	}
	return d
}

func (e *Engine) quicRule(in Input, l Label, route Route, out Outbound) QUIC {
	if out == OutBlock {
		return QUICReject
	}
	if !l.Known() || e.cfg.Mode == ModeWireGuard {
		return QUICAllow
	}
	svc := e.cfg.Services[l.svc]
	if l.group < 0 {
		if l.Source == SourceApp && route == RouteBypass && l.Host == "" {
			return strictest(svc.Groups)
		}
		return QUICAllow
	}
	if out != OutDirect {
		return QUICAllow
	}
	q := svc.Groups[l.group].QUIC
	if q == QUICAllow || l.Source != SourceDNS || l.HostSource != SourceDNS {
		return q
	}
	if in.DNSPartial {
		return QUICAllow
	}
	for _, n := range in.DNSNames {
		r, ok := e.matchHost(n)
		if !ok || e.cfg.Services[r.svc].Groups[r.group].QUIC == QUICAllow {
			return QUICAllow
		}
	}
	return q
}

func strictest(groups []Group) QUIC {
	q := QUICAllow
	for _, g := range groups {
		switch g.QUIC {
		case QUICReject:
			q = QUICReject
		case QUICDrop:
			if q == QUICAllow {
				q = QUICDrop
			}
		}
	}
	return q
}

// OwnStrategies: у группы метки свой список стратегий (не общий).
func (e *Engine) OwnStrategies(l Label) bool {
	if svc, _ := l.BypassKey(); svc == LearnService {
		return len(e.cfg.Bypass.LearnStrategies) > 0
	}
	return l.Known() && l.group >= 0 && len(e.cfg.Services[l.svc].Groups[l.group].Strategies) > 0
}

// Strategies — стратегии обхода для группы метки: свой список группы или общий.
func (e *Engine) Strategies(l Label) []string {
	if l.Known() && l.group >= 0 {
		if g := e.cfg.Services[l.svc].Groups[l.group]; len(g.Strategies) > 0 {
			return g.Strategies
		}
	} else if l.Site != "" && len(e.cfg.Bypass.LearnStrategies) > 0 {
		return e.cfg.Bypass.LearnStrategies
	}
	return e.cfg.Bypass.Strategies
}

// ExcludedHost: не следить за зависанием (долгие опросы сервиса).
func (e *Engine) ExcludedHost(l Label) bool {
	if !l.Known() || l.Host == "" {
		return false
	}
	for _, h := range e.cfg.Services[l.svc].ExcludeHosts {
		if h == l.Host || strings.HasSuffix(l.Host, "."+h) {
			return true
		}
	}
	return false
}

// Summary — одна строка о настройках для журнала.
// DebugFail — режим отладочной поломки обхода для метки ("" — не сломан).
func (e *Engine) DebugFail(l Label) string {
	if len(e.cfg.DebugFailBypass) == 0 || l.Service == "" {
		return ""
	}
	if v, ok := e.cfg.DebugFailBypass[l.Service+":"+l.Group]; ok {
		return v
	}
	return e.cfg.DebugFailBypass[l.Service]
}

func (e *Engine) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "режим %s (умолчания v%d)", e.cfg.Mode, e.cfg.DefaultsVersion)
	switch e.cfg.Mode {
	case ModeDirect:
		fmt.Fprintf(&b, ", без метки → %s", e.cfg.DefaultRoute)
	default:
		b.WriteString(", без метки → через сервер")
	}
	for _, s := range e.cfg.Services {
		if !s.Enabled {
			fmt.Fprintf(&b, "; %s выключен", s.Name)
			continue
		}
		domains, quic := 0, map[QUIC]int{}
		for _, g := range s.Groups {
			domains += len(g.Domains)
			quic[g.QUIC]++
		}
		fmt.Fprintf(&b, "; %s: маршрут %s, приложений %d, групп %d, доменов %d", s.Name, s.Route, len(s.Apps), len(s.Groups), domains)
		if len(s.CIDRs) > 0 {
			fmt.Fprintf(&b, ", сетей %d", len(s.CIDRs))
		}
		if quic[QUICReject]+quic[QUICDrop] > 0 {
			fmt.Fprintf(&b, ", QUIC отклоняется в %d гр.", quic[QUICReject]+quic[QUICDrop])
		}
	}
	fmt.Fprintf(&b, "; стратегий обхода %d, бюджет %d мс/%d попытки", len(e.cfg.Bypass.Strategies), e.cfg.Bypass.BudgetMs, e.cfg.Bypass.MaxAttempts)
	if e.cfg.ForceStrategy != "" {
		fmt.Fprintf(&b, "; ПРИНУДИТЕЛЬНАЯ стратегия %s", e.cfg.ForceStrategy)
	}
	if len(e.cfg.DebugFailBypass) > 0 {
		fmt.Fprintf(&b, "; ОТЛАДКА: обход сломан %v", e.cfg.DebugFailBypass)
	}
	return b.String()
}
