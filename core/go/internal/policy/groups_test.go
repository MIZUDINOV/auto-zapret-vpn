package policy

import "testing"

func TestGroupNodes(t *testing.T) {
	e, err := New(Default())
	if err != nil {
		t.Fatal(err)
	}
	v := e.Group("youtube", "video")
	if !v.ManyNodes() || !v.Quarantine() || !v.IsMedia() || v.ConfirmBytes() != 64<<10 {
		t.Fatalf("youtube/video: %+v", v)
	}
	for host, want := range map[string]bool{
		"rr4---sn-u15hn5-5v.googlevideo.com": true,
		"r1---sn-oj5hn5-5u.googlevideo.com":  true,
		"redirector.googlevideo.com":         false,
		"www.youtube.com":                    false,
	} {
		if v.IsNode(host) != want {
			t.Errorf("video IsNode(%s) != %v", host, want)
		}
	}
	m := e.Group("instagram", "media")
	if !m.ManyNodes() || m.Quarantine() || m.IsMedia() || m.ConfirmBytes() != 0 {
		t.Fatalf("instagram/media: %+v", m)
	}
	for host, want := range map[string]bool{
		"scontent-hel3-1.cdninstagram.com": true,
		"scontent-arn2-1.xx.fbcdn.net":     true,
		"instagram.fvno8-1.fna.fbcdn.net":  true,
		"static.cdninstagram.com":          false,
		"f4970264-netseer.xz.fbcdn.net":    false,
	} {
		if m.IsNode(host) != want {
			t.Errorf("media IsNode(%s) != %v", host, want)
		}
	}
	if g := e.Group("instagram", "main"); g.ManyNodes() || g.ConfirmBytes() != 0 {
		t.Fatalf("instagram/main: %+v", g)
	}
	if e.Group("youtube", OtherGroup) != nil || e.Group("", "video") != nil {
		t.Fatal("нет такой группы — nil")
	}
	var nilg *Group
	if nilg.IsNode("x") || nilg.ManyNodes() || nilg.Quarantine() || nilg.ConfirmBytes() != 0 {
		t.Fatal("nil-группа")
	}
}

func TestGroupNodesValidate(t *testing.T) {
	for _, g := range []Group{
		{ID: "a", QUIC: QUICAllow, NodeHost: []string{"[x"}},
		{ID: "a", QUIC: QUICAllow, NodeHost: []string{""}},
		{ID: "a", QUIC: QUICAllow, NodeFail: "drop"},
		{ID: "a", QUIC: QUICAllow, ConfirmKB: 8},
		{ID: "a", QUIC: QUICAllow, Media: true},
	} {
		c := Default()
		c.Services = append(c.Services, Service{ID: "x", Name: "X", Route: RouteBypass, Groups: []Group{g}})
		if err := c.Validate(false); err == nil {
			t.Errorf("%+v: ошибка не найдена", g)
		}
	}
}

func TestSiteAndBypassKey(t *testing.T) {
	e, _ := New(Default())
	for _, c := range []struct {
		in        Input
		site      string
		svc, grp  string
		learnable bool
	}{
		{Input{SNI: "www.rutracker.org"}, "rutracker.org", LearnService, "rutracker.org", true},
		{Input{SNI: "a.b.example.co.uk"}, "example.co.uk", LearnService, "example.co.uk", true},
		{Input{SNI: "www.youtube.com"}, "", "youtube", "api", false},
		{Input{App: "com.google.android.youtube", SNI: "ads.example.com"}, "example.com", LearnService, "example.com", true},
		{Input{DNSNames: []string{"cdn.site.ru"}}, "site.ru", LearnService, "site.ru", true},
		{Input{SNI: "cloudflare-ech.com", ECH: true, DNSNames: []string{"news.site.org"}}, "site.org", LearnService, "site.org", true},
		{Input{SNI: "cloudflare-ech.com", ECH: true}, "", "", "", false},
		{Input{SNI: "1.2.3.4"}, "", "", "", false},
		{Input{}, "", "", "", false},
	} {
		l := e.Classify(c.in)
		s, g := l.BypassKey()
		if l.Site != c.site || s != c.svc || g != c.grp {
			t.Errorf("%+v: site=%q key=%s/%s", c.in, l.Site, s, g)
		}
	}
	l := e.Classify(Input{SNI: "www.rutracker.org"})
	if !e.OwnStrategies(l) || e.Strategies(l)[0] != "none" {
		t.Fatalf("стратегии самообучения: %v", e.Strategies(l))
	}
}

// Общий UID: в имени приложения несколько пакетов через запятую.
func TestSharedUIDApps(t *testing.T) {
	e, _ := New(Default())
	l := e.Classify(Input{App: "com.example.a,com.google.android.youtube"})
	if l.Service != "youtube" || l.Source != SourceApp {
		t.Fatalf("общий UID: %+v", l)
	}
	if l := e.Classify(Input{App: "com.example.a,com.example.b"}); l.Known() {
		t.Fatalf("чужие пакеты: %+v", l)
	}
}

// Переключатель «прочие сайты в Авто» не рвёт соединения и не стирает память.
func TestChangesLearnAuto(t *testing.T) {
	a := Default()
	b := Default()
	b.LearnAuto = true
	if all, svc := Changes(a, b); all || len(svc) != 0 {
		t.Fatalf("learnAuto: all=%v services=%v", all, svc)
	}
	c, warn := Merge(Default(), Overrides{LearnAuto: ptr(true)})
	if !c.LearnAuto || len(warn) != 0 {
		t.Fatalf("merge learnAuto: %v %v", c.LearnAuto, warn)
	}
}
