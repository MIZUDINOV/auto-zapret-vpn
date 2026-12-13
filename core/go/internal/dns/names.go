package dns

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// MaxNamesPerIP — сколько имён помним на один IP: у Google один адрес
	// отдаётся под многими именами (www.google.com, youtube.com, ...).
	MaxNamesPerIP = 4
	minTTL        = 60 * time.Second // короче не держим: приложения кэшируют адреса дольше TTL
	maxTTL        = 2 * time.Hour
)

type nameTTL struct {
	name string
	exp  int64 // UnixNano
}

type ipEntry struct {
	names [MaxNamesPerIP]nameTTL // свежие первыми
	n     int
	// partial: имена этого IP вытеснялись из-за предела MaxNamesPerIP — список
	// может быть неполным, и вывод «все имена IP относятся к сервису» ненадёжен.
	partial bool
	slot    int // позиция IP в кольце вытеснения
}

// Names — какой IP каким именам принадлежит, по ответам нашего DNS.
//
// Для IP запоминаются имя вопроса (то, что спросило приложение) и каноническое
// имя — владелец записи A/AAAA в конце цепочки CNAME. Промежуточные звенья не
// храним, чтобы на общем IP Google слоты доставались разным сервисам. Адреса
// из подсказок HTTPS/SVCB (ipv4hint, ipv6hint) учитываются, только если запись
// принадлежит цепочке вопроса, и привязываются к её именам, а не к TargetName:
// иначе любой домен мог бы выдать чужой IP за googlevideo.com.
// Срок жизни — TTL ответа, зажатый в [60 с, 2 ч].
type Names struct {
	mu   sync.RWMutex
	m    map[netip.Addr]*ipEntry
	ring []netip.Addr // кольцо вытеснения; пустой адрес — освободившийся слот
	next int
	now  func() time.Time
}

func NewNames(capacity int) *Names {
	return &Names{m: make(map[netip.Addr]*ipEntry, capacity), ring: make([]netip.Addr, capacity), now: time.Now}
}

// Learned — что узнали из ответа (для журнала и детектора подмены).
type Learned struct {
	Question string
	Type     dnsmessage.Type
	IPs      int
	// Suspicious — адреса, которых в публичном ответе быть не должно
	// (127/8, частные, CGNAT, 198.18/15, они же внутри NAT64): признак подмены.
	Suspicious []netip.Addr
	// BlockedByResolver — ответ 0.0.0.0 или ::, так отвечают DNS-блокировщики рекламы.
	BlockedByResolver bool
}

type owned struct {
	owner string
	ip    netip.Addr
	ttl   uint32
}

// Learn разбирает ответ DNS и запоминает «IP → имена».
// Ответы с ошибкой и усечённые (TC) не учитываются: полный придёт по TCP.
func (n *Names) Learn(resp []byte) Learned {
	var out Learned
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || h.RCode != dnsmessage.RCodeSuccess || h.Truncated {
		return out
	}
	q, err := p.Question()
	if err != nil {
		return out
	}
	out.Question, out.Type = normalize(q.Name.String()), q.Type
	if err := p.SkipAllQuestions(); err != nil {
		return out
	}

	cname := map[string]string{} // владелец → цель
	var addrs []owned
	// Имя владельца переводим в строку один раз на серию записей с тем же владельцем.
	var lastName dnsmessage.Name
	lastOwner := ""
	ownerOf := func(nm dnsmessage.Name) string {
		if nm.Length != lastName.Length || nm.Data != lastName.Data || lastOwner == "" {
			lastName, lastOwner = nm, normalize(nm.String())
		}
		return lastOwner
	}

	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch rh.Type {
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return out
			}
			cname[ownerOf(rh.Name)] = normalize(r.CNAME.String())
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return out
			}
			addrs = append(addrs, owned{ownerOf(rh.Name), netip.AddrFrom4(r.A), rh.TTL})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return out
			}
			addrs = append(addrs, owned{ownerOf(rh.Name), netip.AddrFrom16(r.AAAA).Unmap(), rh.TTL})
		case dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB:
			var r dnsmessage.SVCBResource
			if rh.Type == dnsmessage.TypeHTTPS {
				hr, err := p.HTTPSResource()
				if err != nil {
					return out
				}
				r = hr.SVCBResource
			} else if r, err = p.SVCBResource(); err != nil {
				return out
			}
			if r.Priority == 0 { // AliasMode: подсказок нет
				continue
			}
			owner := ownerOf(rh.Name)
			if v, ok := r.GetParam(dnsmessage.SVCParamIPv4Hint); ok {
				for i := 0; i+4 <= len(v); i += 4 {
					addrs = append(addrs, owned{owner, netip.AddrFrom4([4]byte(v[i : i+4])), rh.TTL})
				}
			}
			if v, ok := r.GetParam(dnsmessage.SVCParamIPv6Hint); ok {
				for i := 0; i+16 <= len(v); i += 16 {
					addrs = append(addrs, owned{owner, netip.AddrFrom16([16]byte(v[i : i+16])).Unmap(), rh.TTL})
				}
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return out
			}
		}
	}

	// Цепочка от вопроса по CNAME; записи чужих владельцев игнорируем.
	chain := map[string]bool{out.Question: true}
	canonical := out.Question
	for cur, hops := out.Question, 0; hops < 16; hops++ {
		next, ok := cname[cur]
		if !ok || chain[next] {
			break
		}
		chain[next] = true
		canonical, cur = next, next
	}

	now := n.now()
	lan := isLANName(out.Question)
	for _, a := range addrs {
		if !chain[a.owner] {
			continue
		}
		switch {
		case a.ip.IsUnspecified():
			out.BlockedByResolver = true
			continue // 0.0.0.0 — «заблокировано», а не адрес сервера
		case !lan && suspicious(a.ip):
			out.Suspicious = append(out.Suspicious, a.ip)
		}
		ttl := min(max(time.Duration(a.ttl)*time.Second, minTTL), maxTTL)
		exp := now.Add(ttl).UnixNano()
		// Сначала каноническое имя, затем вопрос — вопрос окажется первым.
		if canonical != out.Question {
			n.put(a.ip, canonical, exp)
		}
		n.put(a.ip, out.Question, exp)
		out.IPs++
	}
	return out
}

func normalize(s string) string {
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

var (
	cgnat     = netip.MustParsePrefix("100.64.0.0/10")
	benchmark = netip.MustParsePrefix("198.18.0.0/15")
	reserved  = netip.MustParsePrefix("240.0.0.0/4")
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
)

// suspicious: адрес, которого не должно быть в публичном ответе.
func suspicious(ip netip.Addr) bool {
	if nat64.Contains(ip) { // DNS64 синтезирует 64:ff9b::a.b.c.d из подменённого IPv4
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte(b[12:16]))
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || cgnat.Contains(ip) || benchmark.Contains(ip) || reserved.Contains(ip)
}

// isLANName: имена локальной сети законно отвечают частными адресами.
func isLANName(name string) bool {
	if !strings.Contains(name, ".") {
		return true
	}
	for _, s := range []string{".lan", ".local", ".home.arpa", ".home", ".box", ".internal", ".localdomain", ".router"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

func (n *Names) put(ip netip.Addr, name string, exp int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e := n.m[ip]
	if e == nil {
		e = &ipEntry{}
		n.m[ip] = e
	} else {
		n.ring[e.slot] = netip.Addr{} // освежённый IP переезжает в конец кольца
	}
	if old := n.ring[n.next]; old.IsValid() {
		delete(n.m, old)
	}
	n.ring[n.next] = ip
	e.slot = n.next
	n.next = (n.next + 1) % len(n.ring)

	// Уже есть — убрать, чтобы вставить первым с новым сроком.
	for i := 0; i < e.n; i++ {
		if e.names[i].name == name {
			copy(e.names[i:e.n-1], e.names[i+1:e.n])
			e.n--
			break
		}
	}
	if e.n == MaxNamesPerIP {
		e.n-- // вытесняем самое старое имя
		e.partial = true
	}
	copy(e.names[1:e.n+1], e.names[:e.n])
	e.names[0] = nameTTL{name, exp}
	e.n++
}

// Get дописывает в dst живые имена IP (свежие первыми) без лишних выделений памяти.
// partial = true, если список может быть неполным: имена вытеснялись из-за
// предела или часть уже истекла. Тогда нельзя утверждать, что «все имена IP»
// относятся к одному сервису.
func (n *Names) Get(dst []string, ip netip.Addr) (names []string, partial bool) {
	now := n.now().UnixNano()
	n.mu.RLock()
	defer n.mu.RUnlock()
	e := n.m[ip.Unmap()]
	if e == nil {
		return dst, false
	}
	partial = e.partial
	for i := 0; i < e.n; i++ {
		if e.names[i].exp > now {
			dst = append(dst, e.names[i].name)
		} else {
			partial = true
		}
	}
	return dst, partial
}

// AppendNames — Get без признака неполноты.
func (n *Names) AppendNames(dst []string, ip netip.Addr) []string {
	names, _ := n.Get(dst, ip)
	return names
}

// Lookup — самое свежее живое имя IP или "".
func (n *Names) Lookup(ip netip.Addr) string {
	var buf [MaxNamesPerIP]string
	if names := n.AppendNames(buf[:0], ip); len(names) > 0 {
		return names[0]
	}
	return ""
}

// Len — сколько IP в кэше (для статистики).
func (n *Names) Len() int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return len(n.m)
}
