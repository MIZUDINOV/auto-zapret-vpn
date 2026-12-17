package policy

import (
	"net/netip"
	"strings"
	"testing"
)

func engine(t testing.TB, c Config) *Engine {
	t.Helper()
	e, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestDefaultValid(t *testing.T) {
	c := testDefault()
	if err := c.Validate(false); err != nil {
		t.Fatal(err)
	}
	c.Mode = ModeAuto
	if err := c.Validate(false); err == nil {
		t.Fatal("AUTO without WireGuard must be rejected")
	}
	if err := c.Validate(true); err != nil {
		t.Fatal(err)
	}
}

func TestValidateErrors(t *testing.T) {
	c := testDefault()
	c.Services[0].Groups[0].Domains = append(c.Services[0].Groups[0].Domains, "bad domain!")
	c.Services[1].Route = "nowhere"
	c.Services[2].CIDRs = append(c.Services[2].CIDRs, "300.1.1.0/24")
	c.Services[0].Apps = append(c.Services[0].Apps, "not a package")
	c.Bypass.BudgetMs = 1
	err := c.Validate(false)
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"bad domain!", "nowhere", "300.1.1.0/24", "not a package", "budgetMs"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q: %v", want, err)
		}
	}
}

func TestMatchRules(t *testing.T) {
	c := testDefault()
	c.Services[0].Groups[1].Domains = append(c.Services[0].Groups[1].Domains, "^exact.example", "!m.youtube.com")
	e := engine(t, c)
	cases := []struct {
		host  string
		svc   string
		group string
	}{
		{"rr3---sn-abc.googlevideo.com", "youtube", "video"},
		{"googlevideo.com", "youtube", "video"},
		{"WWW.YouTube.COM.", "youtube", "api"},
		{"i.ytimg.com", "youtube", "img"},
		{"exact.example", "youtube", "api"},
		{"sub.exact.example", "", ""},
		{"m.youtube.com", "", ""}, // исключение
		{"a.m.youtube.com", "", ""},
		{"notyoutube.com", "", ""},
		{"scontent.cdninstagram.com", "instagram", "media"},
		{"t.me", "telegram", "main"},
		{"com", "", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		l := e.Classify(Input{SNI: c.host})
		if l.Service != c.svc || (c.svc != "" && l.Group != c.group) {
			t.Errorf("%q → %s·%s, want %s·%s", c.host, l.Service, l.Group, c.svc, c.group)
		}
	}
}

func TestClassifyPriority(t *testing.T) {
	e := engine(t, testDefault())
	yt := "com.google.android.youtube"

	// Приложение + SNI своей группы.
	l := e.Classify(Input{App: yt, SNI: "rr1---sn-x.googlevideo.com"})
	if l.Service != "youtube" || l.Group != "video" || l.Source != SourceApp || l.HostSource != SourceSNI {
		t.Fatalf("app+sni: %+v", l)
	}
	// Приложение YouTube к чужому сайту: сервис YouTube, группа other.
	l = e.Classify(Input{App: yt, SNI: "www.google.com"})
	if l.Service != "youtube" || l.Group != OtherGroup || l.Host != "www.google.com" {
		t.Fatalf("app other: %+v", l)
	}
	// Приложение YouTube к сайту Instagram (встроенная ссылка): метка сайта.
	l = e.Classify(Input{App: yt, SNI: "www.instagram.com"})
	if l.Service != "instagram" || l.Source != SourceSNI {
		t.Fatalf("app vs foreign service: %+v", l)
	}
	// Приложение + только DNS.
	l = e.Classify(Input{App: yt, DNSNames: []string{"edge.example", "i.ytimg.com"}})
	if l.Group != "img" || l.HostSource != SourceDNS || l.Host != "i.ytimg.com" {
		t.Fatalf("app+dns: %+v", l)
	}
	// Браузер: SNI важнее DNS.
	l = e.Classify(Input{App: "com.android.chrome", SNI: "www.youtube.com", DNSNames: []string{"scontent.cdninstagram.com"}})
	if l.Service != "youtube" || l.Source != SourceSNI {
		t.Fatalf("sni over dns: %+v", l)
	}
	// ECH: снаружи публичное имя, метка из DNS.
	l = e.Classify(Input{SNI: "cloudflare-ech.com", ECH: true, DNSNames: []string{"www.youtube.com"}})
	if l.Service != "youtube" || l.Source != SourceDNS || l.Host != "www.youtube.com" {
		t.Fatalf("ech: %+v", l)
	}
	// Только адрес из сетей Telegram.
	l = e.Classify(Input{Dst: netip.MustParseAddr("149.154.167.99")})
	if l.Service != "telegram" || l.Source != SourceCIDR || l.Group != OtherGroup {
		t.Fatalf("cidr: %+v", l)
	}
	l = e.Classify(Input{Dst: netip.MustParseAddr("2001:67c:4e8::1")})
	if l.Service != "telegram" {
		t.Fatalf("cidr v6: %+v", l)
	}
	// IPv4 в IPv6-обёртке.
	l = e.Classify(Input{Dst: netip.MustParseAddr("::ffff:149.154.167.99")})
	if l.Service != "telegram" {
		t.Fatalf("cidr mapped: %+v", l)
	}
	// Ничего не известно.
	l = e.Classify(Input{SNI: "example.com", Dst: netip.MustParseAddr("93.184.216.34")})
	if l.Known() || l.Host != "example.com" {
		t.Fatalf("none: %+v", l)
	}
	if !strings.Contains(e.Classify(Input{App: yt, SNI: "rr1---sn-x.googlevideo.com"}).String(), "YouTube·video") {
		t.Fatal("label string")
	}
}

func TestDisabledServiceIgnored(t *testing.T) {
	c := testDefault()
	c.Services[0].Enabled = false
	e := engine(t, c)
	if l := e.Classify(Input{App: "com.google.android.youtube", SNI: "www.youtube.com"}); l.Known() {
		t.Fatalf("disabled service matched: %+v", l)
	}
}

func TestCertain(t *testing.T) {
	e := engine(t, testDefault())
	in := Input{DNSNames: []string{"www.youtube.com", "i.ytimg.com"}}
	if !e.Certain(in, e.Classify(in), false) {
		t.Fatal("all names YouTube → certain")
	}
	in = Input{DNSNames: []string{"www.youtube.com", "www.google.com"}} // общий IP
	if e.Certain(in, e.Classify(in), false) {
		t.Fatal("shared IP must not be certain")
	}
	in = Input{App: "org.telegram.messenger"}
	if !e.Certain(in, e.Classify(in), false) {
		t.Fatal("app → certain")
	}
	in = Input{Dst: netip.MustParseAddr("91.108.4.1")}
	if !e.Certain(in, e.Classify(in), false) {
		t.Fatal("cidr → certain")
	}
}

func TestDecideTable(t *testing.T) {
	type row struct {
		mode   Mode
		in     Input
		proto  Proto
		port   uint16
		out    Outbound
		bypass bool
		quic   QUIC
	}
	yt := "com.google.android.youtube"
	video := Input{App: yt, SNI: "rr1---sn-x.googlevideo.com"}
	ytOther := Input{App: yt, SNI: "www.google.com"}
	insta := Input{SNI: "www.instagram.com"}
	tg := Input{App: "org.telegram.messenger"}
	none := Input{SNI: "example.com"}
	// Туннель пометил: обход видео в этой сети не работает.
	videoVia := video
	videoVia.ViaServer = "обход не работает в этой сети"
	rows := []row{
		// AUTO + ViaServer: видео через сервер, QUIC тоже через сервер (не отказ).
		{ModeAuto, videoVia, TCP, 443, OutWG, false, QUICAllow},
		{ModeAuto, videoVia, UDP, 443, OutWG, false, QUICAllow},
		// В DIRECT и WIREGUARD отметка не действует (ТЗ: «Обход» не переключается).
		{ModeDirect, videoVia, TCP, 443, OutDirect, true, QUICAllow},
		{ModeDirect, videoVia, UDP, 443, OutDirect, false, QUICReject},
		{ModeWireGuard, videoVia, TCP, 443, OutWG, false, QUICAllow},
		// DIRECT
		{ModeDirect, video, TCP, 443, OutDirect, true, QUICAllow},
		{ModeDirect, video, UDP, 443, OutDirect, false, QUICReject},
		{ModeDirect, ytOther, TCP, 443, OutDirect, true, QUICAllow}, // сайт вне групп — самообучение
		{ModeDirect, insta, TCP, 443, OutDirect, true, QUICAllow},
		{ModeDirect, insta, UDP, 443, OutDirect, false, QUICReject},
		{ModeDirect, tg, TCP, 443, OutDirect, false, QUICAllow},
		{ModeDirect, none, TCP, 443, OutDirect, true, QUICAllow}, // прочий сайт — самообучение
		{ModeDirect, none, UDP, 443, OutDirect, false, QUICAllow},
		// WIREGUARD
		{ModeWireGuard, video, TCP, 443, OutWG, false, QUICAllow},
		{ModeWireGuard, video, UDP, 443, OutWG, false, QUICAllow},
		{ModeWireGuard, none, TCP, 443, OutWG, false, QUICAllow},
		// AUTO
		{ModeAuto, video, TCP, 443, OutDirect, true, QUICAllow},
		{ModeAuto, video, UDP, 443, OutDirect, false, QUICReject},
		{ModeAuto, ytOther, TCP, 443, OutWG, false, QUICAllow},
		{ModeAuto, insta, TCP, 443, OutDirect, true, QUICAllow}, // ТЗ: сначала обход, при неудаче — сервер
		{ModeAuto, insta, UDP, 443, OutDirect, false, QUICReject},
		{ModeAuto, tg, TCP, 443, OutWG, false, QUICAllow},
		{ModeAuto, none, TCP, 443, OutWG, false, QUICAllow}, // ТЗ: остальное через сервер
	}
	// AUTO с «Прочие сайты: сначала напрямую».
	noneVia := none
	noneVia.ViaServer = "обход не работает"
	learnRows := []row{
		{ModeAuto, none, TCP, 443, OutDirect, true, QUICAllow},
		{ModeAuto, noneVia, TCP, 443, OutWG, false, QUICAllow},
		{ModeAuto, none, UDP, 443, OutDirect, false, QUICAllow}, // QUIC прочего сайта — тоже напрямую
		{ModeAuto, noneVia, UDP, 443, OutWG, false, QUICAllow},
		{ModeAuto, ytOther, TCP, 443, OutDirect, true, QUICAllow},
		{ModeAuto, tg, TCP, 443, OutWG, false, QUICAllow}, // маршрут сервиса wg — сервер
		{ModeAuto, video, TCP, 443, OutDirect, true, QUICAllow},
	}
	for i, r := range append(rows, learnRows...) {
		c := testDefault()
		c.Mode = r.mode
		c.LearnAuto = i >= len(rows)
		e := engine(t, c)
		d := e.Decide(r.in, e.Classify(r.in), r.proto, r.port)
		if d.Out != r.out || d.Bypass != r.bypass || d.QUIC != r.quic {
			t.Errorf("row %d (%s %+v proto %d): out=%s bypass=%v quic=%s", i, r.mode, r.in, r.proto, d.Out, d.Bypass, d.QUIC)
		}
	}
}

func TestDecideBlock(t *testing.T) {
	c := testDefault()
	c.Services[2].Route = RouteBlock
	e := engine(t, c)
	l := e.Classify(Input{App: "org.telegram.messenger"})
	in := Input{App: "org.telegram.messenger"}
	if d := e.Decide(in, l, TCP, 443); d.Out != OutBlock {
		t.Fatalf("tcp: %+v", d)
	}
	if d := e.Decide(in, l, UDP, 443); d.Out != OutBlock || d.QUIC != QUICReject {
		t.Fatalf("udp: %+v", d)
	}
	c.Mode = ModeWireGuard
	e = engine(t, c)
	if d := e.Decide(in, l, TCP, 443); d.Out != OutBlock {
		t.Fatalf("block wins over WireGuard: %+v", d)
	}
}

func TestDecideDirectWGNote(t *testing.T) {
	e := engine(t, testDefault())
	in := Input{App: "org.telegram.messenger"}
	d := e.Decide(in, e.Classify(in), TCP, 443)
	if d.Out != OutDirect || d.Note == "" {
		t.Fatalf("%+v", d)
	}
}

func TestSniffPortsAndSummary(t *testing.T) {
	e := engine(t, testDefault())
	if !e.SniffPort(443) || !e.SniffPort(80) || e.SniffPort(22) {
		t.Fatal("sniff ports")
	}
	s := e.Summary()
	for _, want := range []string{"режим direct", "YouTube", "Telegram", "сетей 14", "стратегий обхода 11"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q: %s", want, s)
		}
	}
}

func BenchmarkClassify(b *testing.B) {
	e := engine(b, testDefault())
	inputs := []Input{
		{App: "com.google.android.youtube", SNI: "rr3---sn-abcdefg.googlevideo.com"},
		{SNI: "www.example.com", DNSNames: []string{"edge-1.example.net", "www.example.com"}, Dst: netip.MustParseAddr("93.184.216.34")},
		{Dst: netip.MustParseAddr("149.154.167.99")},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		in := inputs[i%len(inputs)]
		e.Decide(in, e.Classify(in), TCP, 443)
	}
}

// --- Регрессионные тесты на находки ревью (2026-12-13) ---

// SNI главнее DNS: www.google.com на общем с YouTube IP — не YouTube.
func TestSNIBeatsDNS(t *testing.T) {
	c := testDefault()
	c.Mode = ModeAuto
	e := engine(t, c)
	in := Input{SNI: "www.google.com", DNSNames: []string{"youtube.com", "www.google.com"}}
	l := e.Classify(in)
	if l.Known() {
		t.Fatalf("google.com labeled %v", l)
	}
	if d := e.Decide(in, l, TCP, 443); d.Out != OutWG || d.Bypass {
		t.Fatalf("decision %+v", d)
	}
	// GREASE ECH (Chrome шлёт всегда): SNI настоящий и есть среди имён IP → DNS не смотрим.
	in.ECH = true
	if l := e.Classify(in); l.Known() {
		t.Fatalf("GREASE ECH relabeled from DNS: %v", l)
	}
	// Приложение YouTube к www.google.com: группа other, без обхода.
	in = Input{App: "com.google.android.youtube", SNI: "www.google.com", DNSNames: []string{"youtube.com"}}
	if l := e.Classify(in); l.Group != OtherGroup {
		t.Fatalf("app branch used DNS group: %v", l)
	}
}

// Встроенный плеер YouTube в Telegram: обход и правило QUIC от YouTube.
func TestEmbeddedForeignService(t *testing.T) {
	e := engine(t, testDefault())
	in := Input{App: "org.telegram.messenger", SNI: "rr1---sn-x.googlevideo.com"}
	l := e.Classify(in)
	if l.Service != "youtube" || l.Group != "video" {
		t.Fatalf("label %v", l)
	}
	if d := e.Decide(in, l, TCP, 443); !d.Bypass {
		t.Fatalf("no bypass: %+v", d)
	}
}

// QUIC приложения YouTube к адресу без имени — reject (самое строгое правило сервиса).
func TestAppQUICWithoutName(t *testing.T) {
	for _, mode := range []Mode{ModeDirect, ModeAuto} {
		c := testDefault()
		c.Mode = mode
		e := engine(t, c)
		in := Input{App: "com.google.android.youtube", Dst: netip.MustParseAddr("173.194.1.1")}
		if d := e.Decide(in, e.Classify(in), UDP, 443); d.QUIC != QUICReject {
			t.Errorf("%s: quic %s", mode, d.QUIC)
		}
		// К известному чужому сайту (www.google.com) — не трогаем.
		in.SNI = "www.google.com"
		if d := e.Decide(in, e.Classify(in), UDP, 443); d.QUIC != QUICAllow {
			t.Errorf("%s: other host quic %s", mode, d.QUIC)
		}
	}
}

// QUIC по одним DNS-именам отклоняется, только если все имена IP — в группах с reject.
func TestQUICRejectNeedsAllNames(t *testing.T) {
	e := engine(t, testDefault())
	all := Input{DNSNames: []string{"www.youtube.com", "i.ytimg.com"}}
	if d := e.Decide(all, e.Classify(all), UDP, 443); d.QUIC != QUICReject {
		t.Fatalf("all youtube: %s", d.QUIC)
	}
	shared := Input{DNSNames: []string{"www.youtube.com", "www.google.com"}}
	if d := e.Decide(shared, e.Classify(shared), UDP, 443); d.QUIC != QUICAllow {
		t.Fatalf("shared IP: %s", d.QUIC)
	}
}

// Блокировка на SYN по одним DNS-именам — только на портах без чтения первого пакета.
func TestCertainSniffable(t *testing.T) {
	e := engine(t, testDefault())
	in := Input{DNSNames: []string{"www.youtube.com"}}
	l := e.Classify(in)
	if e.Certain(in, l, true) {
		t.Fatal("443: must wait for SNI")
	}
	if !e.Certain(in, l, false) {
		t.Fatal("other port: all names → certain")
	}
}

// Исключение родителя побеждает более точное включение.
func TestParentExclusionWins(t *testing.T) {
	c := testDefault()
	c.Services[0].Groups[1].Domains = append(c.Services[0].Groups[1].Domains, "!l.google.com")
	e := engine(t, c)
	if l := e.Classify(Input{SNI: "youtube-ui.l.google.com"}); l.Known() {
		t.Fatalf("excluded parent ignored: %v", l)
	}
}

func TestMappedV6CIDR(t *testing.T) {
	c := testDefault()
	c.Services[2].CIDRs = []string{"::ffff:91.108.4.0/118"}
	e := engine(t, c)
	if l := e.Classify(Input{Dst: netip.MustParseAddr("91.108.4.5")}); l.Service != "telegram" {
		t.Fatalf("4in6 prefix: %v", l)
	}
}

func TestGgphtOnlyYouTubeHosts(t *testing.T) {
	e := engine(t, testDefault())
	if l := e.Classify(Input{SNI: "lh3.ggpht.com"}); l.Known() {
		t.Fatalf("Play image host labeled YouTube: %v", l)
	}
	if l := e.Classify(Input{SNI: "yt3.ggpht.com"}); l.Group != "img" {
		t.Fatalf("yt3: %v", l)
	}
}

func TestAutoSummaryAndDefaultRoute(t *testing.T) {
	c := testDefault()
	c.Mode = ModeAuto
	e := engine(t, c)
	if !strings.Contains(e.Summary(), "без метки → через сервер") {
		t.Fatal(e.Summary())
	}
	in := Input{SNI: "example.com"}
	if d := e.Decide(in, e.Classify(in), TCP, 443); d.Out != OutWG {
		t.Fatalf("AUTO unlabeled: %+v", d)
	}
}

// Все стратегии по умолчанию разбираются модулем обхода (иначе они молча пропадают).
func TestDefaultStrategiesAreValid(t *testing.T) {
	ids := testDefault().Bypass.Strategies
	for _, s := range testDefault().Services {
		for _, g := range s.Groups {
			ids = append(ids, g.Strategies...)
		}
	}
	for _, id := range ids {
		if _, err := desyncParse(id); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// Группа со своим списком берёт его; явный список пользователя действует на все группы.
func TestGroupStrategies(t *testing.T) {
	e, err := New(testDefault())
	if err != nil {
		t.Fatal(err)
	}
	video := e.Classify(Input{SNI: "rr1---sn-abc.googlevideo.com"})
	api := e.Classify(Input{SNI: "youtubei.googleapis.com"})
	ig := e.Classify(Input{SNI: "instagram.com"}) // группа без своего списка
	if v := e.Strategies(video); len(v) == 0 || v[0] != "tlsrec(sld+3)+fake(-1,tpl)" {
		t.Fatalf("video: %v", v)
	}
	if a := e.Strategies(api); len(a) != 3 || a[0] != "longsplit" {
		t.Fatalf("api: %v", a)
	}
	if g := e.Strategies(ig); g[0] != testDefault().Bypass.Strategies[0] {
		t.Fatalf("instagram: %v", g)
	}
	if !e.OwnStrategies(video) || !e.OwnStrategies(api) || e.OwnStrategies(ig) || e.OwnStrategies(Label{}) {
		t.Fatal("OwnStrategies")
	}
	c, _, err := Load([]byte(`{"bypass":{"strategies":["split(1)"]}}`), false, true)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if v := e2.Strategies(video); len(v) != 1 || v[0] != "split(1)" {
		t.Fatalf("override: %v", v)
	}
}
