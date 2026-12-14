package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Умолчания этапа 0: все режимы пустые (= off), deathDemotes=false, в JSON
// поля watch нет.
func TestWatchDefaults(t *testing.T) {
	d := Default()
	if w := d.Bypass.Watch; w.Episodes != "" || w.HeadersKill != "" || w.LateStall != "" || w.Quarantine != "" ||
		w.Chronic != "" || w.Sweep != "" || len(w.NodeExempt) != 0 || w.DeathDemotes {
		t.Fatalf("умолчания watch: %+v", w)
	}
	if strings.Contains(string(d.JSON()), `"watch"`) {
		t.Fatal("пустой watch попал в JSON")
	}
	if err := d.Validate(false); err != nil {
		t.Fatal(err)
	}
}

// Правки накладываются по одному полю; nil — значение умолчаний остаётся.
func TestWatchOverrideByField(t *testing.T) {
	def := Default()
	def.Bypass.Watch = Watch{Episodes: WatchObserve, HeadersKill: WatchObserve, Sweep: WatchObserve,
		NodeExempt: []string{"4---sn-x"}}
	c, warn := Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{
		Episodes:     ptr(WatchOn),
		Quarantine:   ptr(WatchObserve),
		DeathDemotes: ptr(true),
	}}})
	if len(warn) != 0 {
		t.Fatalf("warnings: %v", warn)
	}
	want := Watch{Episodes: WatchOn, HeadersKill: WatchObserve, Quarantine: WatchObserve, Sweep: WatchObserve,
		NodeExempt: []string{"4---sn-x"}, DeathDemotes: true}
	if w := c.Bypass.Watch; w.Episodes != want.Episodes || w.HeadersKill != want.HeadersKill ||
		w.LateStall != "" || w.Quarantine != want.Quarantine || w.Chronic != "" || w.Sweep != want.Sweep ||
		!slices.Equal(w.NodeExempt, want.NodeExempt) || !w.DeathDemotes {
		t.Fatalf("watch %+v, want %+v", w, want)
	}
	// Прочие параметры обхода не тронуты.
	if c.Bypass.BudgetMs != def.Bypass.BudgetMs || c.Bypass.MaxAttempts != def.Bypass.MaxAttempts {
		t.Fatalf("bypass %+v", c.Bypass)
	}
	// Пустой список очищает исключения умолчаний; правка не делит срез с умолчаниями.
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{NodeExempt: &[]string{}}}})
	if len(c.Bypass.Watch.NodeExempt) != 0 || c.Bypass.Watch.Episodes != WatchObserve {
		t.Fatalf("clear exempt: %+v", c.Bypass.Watch)
	}
	c, _ = Merge(def, Overrides{})
	c.Bypass.Watch.NodeExempt[0] = "changed"
	if def.Bypass.Watch.NodeExempt[0] != "4---sn-x" {
		t.Fatal("умолчания испорчены через общий срез")
	}
}

// Строка отката из плана (§4.1) разбирается и проходит проверку.
func TestWatchRollbackOverrides(t *testing.T) {
	js := `{"bypass":{"watch":{"episodes":"off","headersKill":"off","quarantine":"off","chronic":"off","sweep":"off","deathDemotes":true}}}`
	c, warn, err := Load([]byte(js), false, true)
	if err != nil || len(warn) != 0 {
		t.Fatalf("err=%v warn=%v", err, warn)
	}
	w := c.Bypass.Watch
	if w.Episodes != WatchOff || w.HeadersKill != WatchOff || w.Quarantine != WatchOff || w.Chronic != WatchOff ||
		w.Sweep != WatchOff || w.LateStall != "" || !w.DeathDemotes {
		t.Fatalf("watch %+v", w)
	}
	// Туда-обратно через полный JSON.
	p, err := Parse(c.JSON(), false)
	if err != nil || p.Bypass.Watch.Episodes != WatchOff || !p.Bypass.Watch.DeathDemotes {
		t.Fatalf("roundtrip: %+v %v", p.Bypass.Watch, err)
	}
}

func TestWatchValidate(t *testing.T) {
	good := []Watch{
		{},
		{Episodes: WatchOn, HeadersKill: WatchObserve, LateStall: WatchObserve, Quarantine: WatchOn, Chronic: WatchOff, Sweep: WatchOn},
		{LateStall: WatchOff, NodeExempt: []string{"176.59.62.209", "2a00:1450::1", "rr4---sn-x.googlevideo.com", "4---sn-x"}},
	}
	for _, w := range good {
		c := Default()
		c.Bypass.Watch = w
		if err := c.Validate(false); err != nil {
			t.Errorf("%+v: %v", w, err)
		}
	}
	bad := map[string]Watch{
		"episodes":    {Episodes: "yes"},
		"headersKill": {HeadersKill: "ON"},
		"lateStall":   {LateStall: WatchOn},
		"quarantine":  {Quarantine: "shadow"},
		"chronic":     {Chronic: " "},
		"sweep":       {Sweep: "1"},
		"nodeExempt":  {NodeExempt: []string{"bad host!"}},
	}
	for field, w := range bad {
		c := Default()
		c.Bypass.Watch = w
		err := c.Validate(false)
		if err == nil || !strings.Contains(err.Error(), "bypass.watch."+field) {
			t.Errorf("%s: %+v: ошибка %v", field, w, err)
		}
	}
	c := Default()
	c.Bypass.Watch.NodeExempt = []string{""}
	if c.Validate(false) == nil {
		t.Error("пустой узел в nodeExempt принят")
	}
	c.Bypass.Watch.NodeExempt = make([]string, maxNodeExempt+1)
	for i := range c.Bypass.Watch.NodeExempt {
		c.Bypass.Watch.NodeExempt[i] = "10.0.0.1"
	}
	if c.Validate(false) == nil {
		t.Error("слишком длинный nodeExempt принят")
	}
	// Неверный режим в правках — Load отклоняет правки, остаются умолчания.
	if c, _, err := Load([]byte(`{"bypass":{"watch":{"lateStall":"on"}}}`), false, true); err == nil || c.Bypass.Watch.LateStall != "" {
		t.Fatalf("lateStall=on принят: %v", err)
	}
}

// Смена одних режимов сторожа не сбрасывает соединения.
func TestWatchChangesNoReset(t *testing.T) {
	a := Default()
	b, _ := Merge(Default(), Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{
		Episodes: ptr(WatchOn), HeadersKill: ptr(WatchOn), LateStall: ptr(WatchObserve), Quarantine: ptr(WatchOn),
		Chronic: ptr(WatchOn), Sweep: ptr(WatchOn), NodeExempt: &[]string{"176.59.62.209"}, DeathDemotes: ptr(true),
	}}})
	if all, s := Changes(a, b); all || len(s) != 0 {
		t.Fatalf("смена watch сбрасывает соединения: all=%v services=%v", all, s)
	}
	if all, s := Changes(b, a); all || len(s) != 0 {
		t.Fatalf("откат watch сбрасывает соединения: all=%v services=%v", all, s)
	}
}

// Engine.Watch отдаёт копию: правка результата не меняет снимок.
func TestEngineWatchCopy(t *testing.T) {
	c := Default()
	c.Bypass.Watch = Watch{Quarantine: WatchObserve, NodeExempt: []string{"10.0.0.1"}}
	e := engine(t, c)
	w := e.Watch()
	if w.Quarantine != WatchObserve || !slices.Equal(w.NodeExempt, []string{"10.0.0.1"}) {
		t.Fatalf("watch %+v", w)
	}
	w.NodeExempt[0] = "changed"
	if e.Watch().NodeExempt[0] != "10.0.0.1" {
		t.Fatal("Engine.Watch отдаёт общий срез")
	}
	if got := engine(t, Default()).Watch(); got.Episodes != "" || got.NodeExempt != nil {
		t.Fatalf("умолчания: %+v", got)
	}
}

// Правки watch в JSON: отсутствующее поле — nil (оставить), не пустая строка.
func TestWatchOverrideJSON(t *testing.T) {
	var o Overrides
	if err := json.Unmarshal([]byte(`{"bypass":{"watch":{"sweep":"observe","nodeExempt":[]}}}`), &o); err != nil {
		t.Fatal(err)
	}
	w := o.Bypass.Watch
	if w == nil || w.Sweep == nil || *w.Sweep != WatchObserve || w.Episodes != nil || w.DeathDemotes != nil ||
		w.NodeExempt == nil || len(*w.NodeExempt) != 0 {
		t.Fatalf("override %+v", w)
	}
}
