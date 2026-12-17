package policy

import (
	"slices"
	"strings"
	"testing"
)

func ptr[T any](v T) *T { return &v }

func TestMergeApplies(t *testing.T) {
	o := Overrides{
		Mode: ptr(ModeDirect),
		Services: map[string]ServiceOverride{
			"youtube": {
				AddDomains:    map[string][]string{"api": {"youtube.example"}},
				RemoveDomains: []string{"yt.be"},
				QUIC:          map[string]QUIC{"api": QUICAllow},
				AddApps:       []string{"com.vanced.android.youtube"},
			},
			"instagram": {Enabled: ptr(false)},
		},
		Custom: []Service{{ID: "discord", Name: "Discord", Enabled: true, Route: RouteBypass,
			Groups: []Group{{ID: "main", QUIC: QUICReject, Domains: []string{"discord.com"}}}}},
		Bypass: &BypassOverride{BudgetMs: ptr(3000), Strategies: []string{"tlsrec(s+1)"}},
	}
	c, warn := Merge(testDefault(), o)
	if len(warn) != 0 {
		t.Fatalf("warnings: %v", warn)
	}
	if err := c.Validate(false); err != nil {
		t.Fatal(err)
	}
	e := engine(t, c)
	if l := e.Classify(Input{SNI: "youtube.example"}); l.Service != "youtube" || l.Group != "api" {
		t.Fatalf("added domain: %+v", l)
	}
	if l := e.Classify(Input{SNI: "yt.be"}); l.Known() {
		t.Fatalf("removed domain still matches: %+v", l)
	}
	if l := e.Classify(Input{App: "com.vanced.android.youtube"}); l.Service != "youtube" {
		t.Fatal("added app")
	}
	if l := e.Classify(Input{SNI: "www.instagram.com"}); l.Known() {
		t.Fatal("disabled service")
	}
	if l := e.Classify(Input{SNI: "discord.com"}); l.Service != "discord" {
		t.Fatal("custom service")
	}
	if c.Bypass.BudgetMs != 3000 || len(c.Bypass.Strategies) != 1 || c.Bypass.MaxAttempts != 3 {
		t.Fatalf("bypass: %+v", c.Bypass)
	}
	// Умолчания не испорчены правками.
	if d := testDefault(); slices.Contains(d.Services[0].Groups[1].Domains, "youtube.example") || !d.Services[1].Enabled {
		t.Fatal("defaults mutated")
	}
}

// Новые умолчания (новый домен в группе) доходят до пользователя с правками.
func TestMergeKeepsNewDefaults(t *testing.T) {
	newDef := testDefault()
	newDef.DefaultsVersion++
	newDef.Services[0].Groups[0].Domains = append(newDef.Services[0].Groups[0].Domains, "video.new-cdn.example")
	o := Overrides{DefaultsVersion: DefaultsVersion, Services: map[string]ServiceOverride{
		"youtube": {AddDomains: map[string][]string{"api": {"youtube.example"}}},
	}}
	c, _ := Merge(newDef, o)
	e := engine(t, c)
	if e.Classify(Input{SNI: "video.new-cdn.example"}).Group != "video" {
		t.Fatal("new default domain lost")
	}
	if e.Classify(Input{SNI: "youtube.example"}).Group != "api" {
		t.Fatal("user domain lost")
	}
}

func TestMergeWarnings(t *testing.T) {
	o := Overrides{
		Services: map[string]ServiceOverride{
			"gone":    {Enabled: ptr(false)},
			"youtube": {AddDomains: map[string][]string{"nogroup": {"a.example"}}, QUIC: map[string]QUIC{"nogroup": QUICDrop}},
		},
		Custom: []Service{{ID: "youtube"}},
	}
	_, warn := Merge(testDefault(), o)
	if len(warn) != 4 {
		t.Fatalf("warnings: %v", warn)
	}
}

func TestLoad(t *testing.T) {
	c, warn, err := Load(nil, false, false)
	if err != nil || len(warn) != 0 || c.DefaultsVersion != DefaultsVersion {
		t.Fatalf("empty: %v %v", warn, err)
	}
	c, _, err = Load([]byte(`{"services":{"youtube":{"route":"bypass","quic":{"video":"drop"}}}}`), false, false)
	if err != nil || c.Services[0].Groups[0].QUIC != QUICDrop {
		t.Fatalf("valid: %v", err)
	}
	// Повреждённый JSON и неверные правки: умолчания и ошибка, а не отказ запуска.
	for _, bad := range []string{`{"services":`, `{"services":{"youtube":{"route":"warp"}}}`} {
		c, _, err := Load([]byte(bad), false, false)
		if err == nil || c.Mode != ModeDirect || len(c.Services) != len(Default().Services) {
			t.Errorf("%s: err=%v mode=%s", bad, err, c.Mode)
		}
	}
	// ForceStrategy не попадает в JSON.
	d := testDefault()
	d.ForceStrategy = "tlsrec(s+1)"
	if strings.Contains(string(d.JSON()), "tlsrec(s+1)\"") && strings.Contains(string(d.JSON()), "ForceStrategy") {
		t.Fatal("force strategy serialized")
	}
	if p, err := Parse(testDefault().JSON(), false); err != nil || p.Bypass.BudgetMs != testDefault().Bypass.BudgetMs {
		t.Fatalf("roundtrip: %v", err)
	}
}

// Режим AUTO сохранён, а WireGuard нет: режим DIRECT, остальные правки на месте.
func TestLoadKeepsOverridesWhenWGMissing(t *testing.T) {
	c, warn, err := Load([]byte(`{"mode":"auto","services":{"instagram":{"route":"block"}}}`), false, false)
	if err != nil || c.Mode != ModeDirect || c.Services[1].Route != RouteBlock || len(warn) != 1 {
		t.Fatalf("mode=%s route=%s warn=%v err=%v", c.Mode, c.Services[1].Route, warn, err)
	}
}

func TestDisabledCustomServiceWarns(t *testing.T) {
	_, warn := Merge(testDefault(), Overrides{Custom: []Service{{ID: "z", Name: "Z", Route: RouteDirect,
		Groups: []Group{{ID: "g", QUIC: QUICAllow, Domains: []string{"z.com"}}}}}})
	if len(warn) != 1 || !strings.Contains(warn[0], "выключен") {
		t.Fatalf("warn %v", warn)
	}
}

func TestLoadStrictRejectsWGModes(t *testing.T) {
	if _, _, err := Load([]byte(`{"mode":"auto"}`), false, true); err == nil {
		t.Fatal("strict load accepted AUTO without WireGuard")
	}
}

func TestChanges(t *testing.T) {
	a := testDefault()
	if all, s := Changes(a, testDefault()); all || len(s) != 0 {
		t.Fatal("no changes expected")
	}
	b, _ := Merge(testDefault(), Overrides{Services: map[string]ServiceOverride{"youtube": {QUIC: map[string]QUIC{"video": QUICAllow}}}})
	if all, s := Changes(a, b); all || len(s) != 1 || s[0] != "youtube" {
		t.Fatalf("quic change: all=%v %v", all, s)
	}
	b, _ = Merge(testDefault(), Overrides{Services: map[string]ServiceOverride{"telegram": {AddApps: []string{"x.y.z"}}}})
	if _, s := Changes(a, b); len(s) != 1 || s[0] != "telegram" {
		t.Fatalf("apps change: %v", s)
	}
	m := ModeDirect
	b, _ = Merge(testDefault(), Overrides{Mode: &m, DefaultRoute: ptr(RouteBlock)})
	if all, _ := Changes(a, b); !all {
		t.Fatal("default route change must reset all")
	}
}

func TestDebugFailBypass(t *testing.T) {
	c, warn, err := Load([]byte(`{"debug":{"failBypass":{"youtube:video":"stall","youtube":"connect","instagram":"bogus"}}}`), false, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) != 1 || c.DebugFailBypass["youtube:video"] != "stall" || c.DebugFailBypass["youtube"] != "connect" {
		t.Fatalf("config %v warn %v", c.DebugFailBypass, warn)
	}
	e, _ := New(c)
	video := e.Classify(Input{SNI: "rr1---sn-x.googlevideo.com"})
	api := e.Classify(Input{SNI: "youtubei.googleapis.com"})
	if e.DebugFail(video) != "stall" || e.DebugFail(api) != "connect" || e.DebugFail(Label{}) != "" {
		t.Fatalf("video %q api %q", e.DebugFail(video), e.DebugFail(api))
	}
	if !strings.Contains(e.Summary(), "ОТЛАДКА") {
		t.Fatal("debug failure must be visible in the settings summary")
	}
	if c.JSON() != nil && strings.Contains(string(c.JSON()), "failBypass") {
		t.Fatal("debug settings must not be saved")
	}
}
