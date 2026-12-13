package dns

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"dev.zvpn/core/internal/policy"
)

type rr struct {
	name  string
	typ   dnsmessage.Type
	value string // CNAME-цель, IP или для HTTPS — "target|ipv4hint|ipv6hint"
	ttl   uint32
}

func response(t *testing.T, q string, qt dnsmessage.Type, answers ...rr) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(q), Type: qt, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for _, a := range answers {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(a.name), Class: dnsmessage.ClassINET, TTL: a.ttl}
		switch a.typ {
		case dnsmessage.TypeCNAME:
			b.CNAMEResource(h, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(a.value)})
		case dnsmessage.TypeA:
			b.AResource(h, dnsmessage.AResource{A: netip.MustParseAddr(a.value).As4()})
		case dnsmessage.TypeAAAA:
			b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(a.value).As16()})
		case dnsmessage.TypeHTTPS:
			v4 := netip.MustParseAddr("142.250.10.10").As4()
			v6 := netip.MustParseAddr("2a00:1450::10").As16()
			b.HTTPSResource(h, dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
				Priority: 1, Target: dnsmessage.MustNewName("."),
				Params: []dnsmessage.SVCParam{
					{Key: dnsmessage.SVCParamIPv4Hint, Value: v4[:]},
					{Key: dnsmessage.SVCParamIPv6Hint, Value: v6[:]},
				}}})
		}
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func names(n *Names, ip string) []string { return n.AppendNames(nil, netip.MustParseAddr(ip)) }

// googlevideo: rr3---sn-x.googlevideo.com → CNAME rr3.sn-x.googlevideo.com → IP.
// IP получает имя вопроса и звено цепочки, и policy даёт метку YouTube·video.
func TestCNAMEChain(t *testing.T) {
	n := NewNames(16)
	l := n.Learn(response(t, "rr3---sn-x.googlevideo.com.", dnsmessage.TypeA,
		rr{"rr3---sn-x.googlevideo.com.", dnsmessage.TypeCNAME, "rr3.sn-x.googlevideo.com.", 300},
		rr{"rr3.sn-x.googlevideo.com.", dnsmessage.TypeA, "77.37.1.2", 300}))
	if l.Question != "rr3---sn-x.googlevideo.com" || l.IPs != 1 || len(l.Suspicious) != 0 {
		t.Fatalf("learned %+v", l)
	}
	got := names(n, "77.37.1.2")
	if !slices.Equal(got, []string{"rr3---sn-x.googlevideo.com", "rr3.sn-x.googlevideo.com"}) {
		t.Fatalf("names %v", got)
	}
	e, _ := policy.New(policy.Default())
	if lab := e.Classify(policy.Input{DNSNames: got}); lab.Service != "youtube" || lab.Group != "video" {
		t.Fatalf("label %v", lab)
	}
	// Метка и по звену цепочки, когда имени вопроса нет (например, вытеснено).
	if lab := e.Classify(policy.Input{DNSNames: got[1:]}); lab.Group != "video" {
		t.Fatalf("label by chain link %v", lab)
	}
}

// youtube.com → CNAME youtube-ui.l.google.com: метка по любому звену.
func TestCNAMEToGoogleInfra(t *testing.T) {
	n := NewNames(16)
	n.Learn(response(t, "www.youtube.com.", dnsmessage.TypeAAAA,
		rr{"www.youtube.com.", dnsmessage.TypeCNAME, "youtube-ui.l.google.com.", 60},
		rr{"youtube-ui.l.google.com.", dnsmessage.TypeAAAA, "2a00:1450:4010::5d", 60}))
	got := names(n, "2a00:1450:4010::5d")
	if len(got) != 2 || got[0] != "www.youtube.com" || got[1] != "youtube-ui.l.google.com" {
		t.Fatalf("names %v", got)
	}
}

// Подсказки адресов из HTTPS-записи тоже дают имя.
func TestHTTPSHints(t *testing.T) {
	n := NewNames(16)
	l := n.Learn(response(t, "www.youtube.com.", dnsmessage.TypeHTTPS,
		rr{"www.youtube.com.", dnsmessage.TypeHTTPS, "", 300}))
	if l.IPs != 2 {
		t.Fatalf("learned %+v", l)
	}
	if got := names(n, "142.250.10.10"); len(got) != 1 || got[0] != "www.youtube.com" {
		t.Fatalf("v4 hint %v", got)
	}
	if got := names(n, "2a00:1450::10"); len(got) != 1 {
		t.Fatalf("v6 hint %v", got)
	}
}

// Один IP под многими именами: помним 4 самых свежих, свежие первыми.
func TestSharedIPKeepsFourNewest(t *testing.T) {
	n := NewNames(16)
	for _, q := range []string{"a.example.", "b.example.", "c.example.", "d.example.", "e.example.", "b.example."} {
		n.Learn(response(t, q, dnsmessage.TypeA, rr{q, dnsmessage.TypeA, "142.250.74.14", 300}))
	}
	got, partial := n.Get(nil, netip.MustParseAddr("142.250.74.14"))
	if !slices.Equal(got, []string{"b.example", "e.example", "d.example", "c.example"}) || !partial {
		t.Fatalf("names %v partial %v", got, partial)
	}
}

func TestTTLClamp(t *testing.T) {
	n := NewNames(16)
	now := time.Unix(1_000_000, 0)
	n.now = func() time.Time { return now }
	n.Learn(response(t, "short.example.", dnsmessage.TypeA, rr{"short.example.", dnsmessage.TypeA, "1.2.3.4", 5}))
	n.Learn(response(t, "long.example.", dnsmessage.TypeA, rr{"long.example.", dnsmessage.TypeA, "5.6.7.8", 86400}))
	now = now.Add(50 * time.Second) // TTL 5 с зажат до 60 с: ещё живо
	if names(n, "1.2.3.4") == nil {
		t.Fatal("short TTL not clamped up")
	}
	now = now.Add(20 * time.Second)
	if names(n, "1.2.3.4") != nil {
		t.Fatal("expired name still returned")
	}
	now = now.Add(2 * time.Hour) // сутки зажаты до 2 ч
	if names(n, "5.6.7.8") != nil {
		t.Fatal("long TTL not clamped down")
	}
}

func TestEvictionByIP(t *testing.T) {
	n := NewNames(2)
	for i, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		q := string(rune('a'+i)) + ".example."
		n.Learn(response(t, q, dnsmessage.TypeA, rr{q, dnsmessage.TypeA, ip, 300}))
	}
	if n.Lookup(netip.MustParseAddr("1.1.1.1")) != "" || n.Lookup(netip.MustParseAddr("3.3.3.3")) != "c.example" || n.Len() != 2 {
		t.Fatal("eviction")
	}
}

func TestSuspiciousAnswer(t *testing.T) {
	n := NewNames(16)
	l := n.Learn(response(t, "www.youtube.com.", dnsmessage.TypeA, rr{"www.youtube.com.", dnsmessage.TypeA, "127.0.0.1", 300}))
	if len(l.Suspicious) != 1 {
		t.Fatalf("spoof not flagged: %+v", l)
	}
	for _, ip := range []string{"10.1.2.3", "192.168.1.1", "169.254.1.1", "100.64.0.1", "198.18.0.1", "64:ff9b::7f00:1"} {
		if !suspicious(netip.MustParseAddr(ip)) {
			t.Errorf("%s not suspicious", ip)
		}
	}
	if suspicious(netip.MustParseAddr("142.250.74.14")) {
		t.Error("public address flagged")
	}
}

func TestErrorResponseIgnored(t *testing.T) {
	n := NewNames(16)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true, RCode: dnsmessage.RCodeNameError})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("x.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	out, _ := b.Finish()
	if l := n.Learn(out); l.IPs != 0 || n.Len() != 0 {
		t.Fatal("NXDOMAIN learned")
	}
	n.Learn([]byte{1, 2, 3}) // мусор — без паники
}

func TestUppercaseNormalized(t *testing.T) {
	n := NewNames(16)
	n.Learn(response(t, "WWW.YouTube.COM.", dnsmessage.TypeA, rr{"WWW.YouTube.COM.", dnsmessage.TypeA, "8.8.4.4", 300}))
	if got := n.Lookup(netip.MustParseAddr("8.8.4.4")); got != "www.youtube.com" {
		t.Fatalf("got %q", got)
	}
}

func BenchmarkAppendNames(b *testing.B) {
	n := NewNames(4096)
	ip := netip.MustParseAddr("77.37.1.2")
	for _, q := range []string{"a.example", "b.example", "c.example"} {
		n.put(ip, q, time.Now().Add(time.Hour).UnixNano())
	}
	var buf [MaxNamesPerIP]string
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		n.AppendNames(buf[:0], ip)
	}
}

// --- Регрессионные тесты на находки ревью (2026-12-13) ---

// HTTPS-запись чужого домена с целью googlevideo и своей подсказкой адреса
// не должна выдавать этот адрес за YouTube.
func TestSVCBTargetDoesNotLabelHints(t *testing.T) {
	n := NewNames(16)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("evil.example."), Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	hint := netip.MustParseAddr("203.0.113.5").As4()
	b.HTTPSResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("evil.example."), Class: dnsmessage.ClassINET, TTL: 300},
		dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{Priority: 1, Target: dnsmessage.MustNewName("rr1.googlevideo.com."),
			Params: []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamIPv4Hint, Value: hint[:]}}}})
	out, _ := b.Finish()
	n.Learn(out)
	got := names(n, "203.0.113.5")
	if !slices.Equal(got, []string{"evil.example"}) {
		t.Fatalf("names %v", got)
	}
	e, _ := policy.New(policy.Default())
	if l := e.Classify(policy.Input{DNSNames: got}); l.Known() {
		t.Fatalf("poisoned label %v", l)
	}
}

// Записи владельцев вне цепочки вопроса не привязываются.
func TestUnrelatedOwnerIgnored(t *testing.T) {
	n := NewNames(16)
	n.Learn(response(t, "a.example.", dnsmessage.TypeA,
		rr{"a.example.", dnsmessage.TypeA, "9.9.9.1", 300},
		rr{"youtube.com.", dnsmessage.TypeA, "9.9.9.2", 300}))
	if got := names(n, "9.9.9.1"); !slices.Equal(got, []string{"a.example"}) {
		t.Fatalf("9.9.9.1: %v", got)
	}
	if got := names(n, "9.9.9.2"); got != nil {
		t.Fatalf("injected record learned: %v", got)
	}
}

// Длинная цепочка: хранится вопрос и каноническое имя (конец цепочки).
func TestLongChainKeepsQuestionAndCanonical(t *testing.T) {
	n := NewNames(16)
	n.Learn(response(t, "www.youtube.com.", dnsmessage.TypeA,
		rr{"www.youtube.com.", dnsmessage.TypeCNAME, "a.example.", 60},
		rr{"a.example.", dnsmessage.TypeCNAME, "b.example.", 60},
		rr{"b.example.", dnsmessage.TypeCNAME, "c.example.", 60},
		rr{"c.example.", dnsmessage.TypeCNAME, "edge.example.", 60},
		rr{"edge.example.", dnsmessage.TypeA, "1.2.3.4", 60}))
	if got := names(n, "1.2.3.4"); !slices.Equal(got, []string{"www.youtube.com", "edge.example"}) {
		t.Fatalf("names %v", got)
	}
}

// Освежённый IP не вытесняется раньше старых.
func TestRefreshMovesIPInRing(t *testing.T) {
	n := NewNames(2)
	learn := func(q, ip string) {
		n.Learn(response(t, q, dnsmessage.TypeA, rr{q, dnsmessage.TypeA, ip, 300}))
	}
	learn("yt.example.", "1.1.1.1")
	learn("b.example.", "2.2.2.2")
	learn("yt.example.", "1.1.1.1") // освежили
	learn("c.example.", "3.3.3.3")
	if n.Lookup(netip.MustParseAddr("1.1.1.1")) != "yt.example" || n.Lookup(netip.MustParseAddr("2.2.2.2")) != "" {
		t.Fatal("refreshed IP evicted before stale one")
	}
	if n.Len() != 2 {
		t.Fatalf("len %d", n.Len())
	}
}

// Истёкшее имя делает список неполным: «все имена — YouTube» уже не верно.
func TestExpiredNameMarksPartial(t *testing.T) {
	n := NewNames(16)
	now := time.Unix(1_000_000, 0)
	n.now = func() time.Time { return now }
	n.Learn(response(t, "www.google.com.", dnsmessage.TypeA, rr{"www.google.com.", dnsmessage.TypeA, "142.250.1.1", 60}))
	now = now.Add(30 * time.Second)
	n.Learn(response(t, "www.youtube.com.", dnsmessage.TypeA, rr{"www.youtube.com.", dnsmessage.TypeA, "142.250.1.1", 3600}))
	now = now.Add(40 * time.Second) // google истёк
	got, partial := n.Get(nil, netip.MustParseAddr("142.250.1.1"))
	if !slices.Equal(got, []string{"www.youtube.com"}) || !partial {
		t.Fatalf("names %v partial %v", got, partial)
	}
	e, _ := policy.New(policy.Default())
	in := policy.Input{DNSNames: got, DNSPartial: partial}
	if e.Certain(in, e.Classify(in), false) {
		t.Fatal("partial names must not be certain")
	}
	if d := e.Decide(in, e.Classify(in), policy.UDP, 443); d.QUIC != policy.QUICAllow {
		t.Fatalf("partial names must not reject QUIC: %s", d.QUIC)
	}
}

func TestResolverBlockAndLAN(t *testing.T) {
	n := NewNames(16)
	l := n.Learn(response(t, "ads.example.", dnsmessage.TypeA, rr{"ads.example.", dnsmessage.TypeA, "0.0.0.0", 300}))
	if !l.BlockedByResolver || len(l.Suspicious) != 0 || n.Len() != 0 {
		t.Fatalf("0.0.0.0: %+v", l)
	}
	l = n.Learn(response(t, "router.lan.", dnsmessage.TypeA, rr{"router.lan.", dnsmessage.TypeA, "192.168.1.1", 300}))
	if len(l.Suspicious) != 0 {
		t.Fatal("LAN name flagged as spoof")
	}
}

func TestTruncatedIgnored(t *testing.T) {
	n := NewNames(16)
	resp := response(t, "x.example.", dnsmessage.TypeA, rr{"x.example.", dnsmessage.TypeA, "1.2.3.4", 300})
	resp[2] |= 0x02 // TC
	if l := n.Learn(resp); l.IPs != 0 {
		t.Fatal("truncated response learned")
	}
}

func TestConcurrentLearnAndRead(t *testing.T) {
	n := NewNames(64)
	resp := response(t, "x.example.", dnsmessage.TypeA, rr{"x.example.", dnsmessage.TypeA, "1.2.3.4", 300})
	done := make(chan bool)
	for g := 0; g < 4; g++ {
		go func() {
			var buf [MaxNamesPerIP]string
			for i := 0; i < 2000; i++ {
				n.Learn(resp)
				n.Get(buf[:0], netip.MustParseAddr("1.2.3.4"))
			}
			done <- true
		}()
	}
	for g := 0; g < 4; g++ {
		<-done
	}
	if n.Lookup(netip.MustParseAddr("1.2.3.4")) != "x.example" {
		t.Fatal("lost name")
	}
}
