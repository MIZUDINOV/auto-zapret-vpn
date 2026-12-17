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
	d := testDefault()
	if w := d.Bypass.Watch; w.Episodes != "" || w.HeadersKill != "" || w.LateStall != "" || w.Quarantine != "" ||
		w.Chronic != "" || w.Sweep != "" || len(w.NodeExempt) != 0 || w.DeathDemotes ||
		w.OnesieCut != "" || w.OnesieCutMs != 0 || w.OnesieCutAll || w.PathProbe != "" || w.OnesieSpare != "" ||
		w.LiveQuarantine != "" || w.LiveQuarSuspect {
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
	def := testDefault()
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
		c := testDefault()
		c.Bypass.Watch = w
		if err := c.Validate(false); err != nil {
			t.Errorf("%+v: %v", w, err)
		}
	}
	bad := map[string]Watch{
		"onesieCut":   {OnesieCut: "cut"},
		"pathProbe":   {PathProbe: WatchOn},
		"episodes":    {Episodes: "yes"},
		"headersKill": {HeadersKill: "ON"},
		"lateStall":   {LateStall: WatchOn},
		"quarantine":  {Quarantine: "shadow"},
		"chronic":     {Chronic: " "},
		"sweep":       {Sweep: "1"},
		"nodeExempt":  {NodeExempt: []string{"bad host!"}},
	}
	for field, w := range bad {
		c := testDefault()
		c.Bypass.Watch = w
		err := c.Validate(false)
		if err == nil || !strings.Contains(err.Error(), "bypass.watch."+field) {
			t.Errorf("%s: %+v: ошибка %v", field, w, err)
		}
	}
	c := testDefault()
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

// Onesie по сроку: режимы off|observe|on, срок 0 (умолчание) или 500…6000 мс;
// правки накладываются по одному полю; строка включения из отчёта разбирается.
func TestWatchOnesieCut(t *testing.T) {
	for _, w := range []Watch{{OnesieCut: WatchOff}, {OnesieCut: WatchObserve, OnesieCutMs: 500},
		{OnesieCut: WatchOn, OnesieCutMs: 6000, OnesieCutAll: true}, {OnesieCutMs: 2000}} {
		c := testDefault()
		c.Bypass.Watch = w
		if err := c.Validate(false); err != nil {
			t.Errorf("%+v: %v", w, err)
		}
	}
	for _, ms := range []int{-1, 1, 499, 6001, 100000} {
		c := testDefault()
		c.Bypass.Watch.OnesieCutMs = ms
		if err := c.Validate(false); err == nil || !strings.Contains(err.Error(), "bypass.watch.onesieCutMs") {
			t.Errorf("onesieCutMs=%d: %v", ms, err)
		}
	}
	js := `{"bypass":{"watch":{"onesieCut":"on","onesieCutMs":2000}}}`
	c, warn, err := Load([]byte(js), false, true)
	if err != nil || len(warn) != 0 {
		t.Fatalf("err=%v warn=%v", err, warn)
	}
	if w := c.Bypass.Watch; w.OnesieCut != WatchOn || w.OnesieCutMs != 2000 || w.OnesieCutAll || w.HeadersKill != "" {
		t.Fatalf("watch %+v", w)
	}
	if p, err := Parse(c.JSON(), false); err != nil || p.Bypass.Watch.OnesieCut != WatchOn || p.Bypass.Watch.OnesieCutMs != 2000 {
		t.Fatalf("roundtrip: %+v %v", p.Bypass.Watch, err)
	}
	// По одному полю: срок без режима оставляет режим умолчаний.
	def := testDefault()
	def.Bypass.Watch = Watch{OnesieCut: WatchObserve, OnesieCutMs: 1500}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{OnesieCutMs: ptr(3000), OnesieCutAll: ptr(true)}}})
	if w := c.Bypass.Watch; w.OnesieCut != WatchObserve || w.OnesieCutMs != 3000 || !w.OnesieCutAll {
		t.Fatalf("по полю: %+v", w)
	}
	// Неверные правки отклоняются целиком.
	for _, js := range []string{`{"bypass":{"watch":{"onesieCutMs":100}}}`, `{"bypass":{"watch":{"onesieCut":"yes"}}}`} {
		if c, _, err := Load([]byte(js), false, true); err == nil || c.Bypass.Watch.OnesieCutMs != 0 || c.Bypass.Watch.OnesieCut != "" {
			t.Errorf("%s принят: %v", js, err)
		}
	}
	var o Overrides
	if err := json.Unmarshal([]byte(`{"bypass":{"watch":{"onesieCut":"observe"}}}`), &o); err != nil {
		t.Fatal(err)
	}
	if w := o.Bypass.Watch; w.OnesieCut == nil || *w.OnesieCut != WatchObserve || w.OnesieCutMs != nil || w.OnesieCutAll != nil {
		t.Fatalf("override %+v", w)
	}
}

// Смена одних режимов сторожа не сбрасывает соединения.
func TestWatchChangesNoReset(t *testing.T) {
	a := testDefault()
	b, _ := Merge(testDefault(), Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{
		Episodes: ptr(WatchOn), HeadersKill: ptr(WatchOn), LateStall: ptr(WatchObserve), Quarantine: ptr(WatchOn),
		Chronic: ptr(WatchOn), Sweep: ptr(WatchOn), NodeExempt: &[]string{"176.59.62.209"}, DeathDemotes: ptr(true),
		OnesieCut: ptr(WatchOn), OnesieCutMs: ptr(2500), OnesieCutAll: ptr(true), PathProbe: ptr(WatchOff),
		OnesieSpare: ptr(WatchOn), LiveQuarantine: ptr(WatchOn), LiveQuarSuspect: ptr(true),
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
	c := testDefault()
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
	if got := engine(t, testDefault()).Watch(); got.Episodes != "" || got.NodeExempt != nil {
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

// Проба пути: только off|observe ("" — observe в туннеле); on и прочее
// отклоняются; правка накладывается по одному полю и переживает JSON.
func TestWatchPathProbe(t *testing.T) {
	for _, m := range []string{"", WatchOff, WatchObserve} {
		c := testDefault()
		c.Bypass.Watch.PathProbe = m
		if err := c.Validate(false); err != nil {
			t.Errorf("%q: %v", m, err)
		}
	}
	for _, m := range []string{WatchOn, "yes", "OBSERVE"} {
		c := testDefault()
		c.Bypass.Watch.PathProbe = m
		if err := c.Validate(false); err == nil || !strings.Contains(err.Error(), "bypass.watch.pathProbe") {
			t.Errorf("%q: %v", m, err)
		}
	}
	if c, _, err := Load([]byte(`{"bypass":{"watch":{"pathProbe":"on"}}}`), false, true); err == nil || c.Bypass.Watch.PathProbe != "" {
		t.Fatalf("pathProbe=on принят: %v", err)
	}
	c, warn, err := Load([]byte(`{"bypass":{"watch":{"pathProbe":"off"}}}`), false, true)
	if err != nil || len(warn) != 0 {
		t.Fatalf("err=%v warn=%v", err, warn)
	}
	if w := c.Bypass.Watch; w.PathProbe != WatchOff || w.HeadersKill != "" || w.OnesieCut != "" {
		t.Fatalf("watch %+v", w)
	}
	if p, err := Parse(c.JSON(), false); err != nil || p.Bypass.Watch.PathProbe != WatchOff {
		t.Fatalf("roundtrip: %+v %v", p.Bypass.Watch, err)
	}
	// По одному полю: правка других режимов не трогает pathProbe умолчаний.
	def := testDefault()
	def.Bypass.Watch = Watch{PathProbe: WatchOff}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{Episodes: ptr(WatchOn)}}})
	if w := c.Bypass.Watch; w.PathProbe != WatchOff || w.Episodes != WatchOn {
		t.Fatalf("по полю: %+v", w)
	}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{PathProbe: ptr(WatchObserve)}}})
	if c.Bypass.Watch.PathProbe != WatchObserve {
		t.Fatalf("правка: %+v", c.Bypass.Watch)
	}
	var o Overrides
	if err := json.Unmarshal([]byte(`{"bypass":{"watch":{"pathProbe":"observe"}}}`), &o); err != nil {
		t.Fatal(err)
	}
	if w := o.Bypass.Watch; w.PathProbe == nil || *w.PathProbe != WatchObserve || w.OnesieCut != nil {
		t.Fatalf("override %+v", w)
	}
}

// Onesie не рвём (ABBA): только off|on ("" — off); observe и прочее
// отклоняются; правка накладывается по одному полю и переживает JSON.
func TestWatchOnesieSpare(t *testing.T) {
	for _, m := range []string{"", WatchOff, WatchOn} {
		c := testDefault()
		c.Bypass.Watch.OnesieSpare = m
		if err := c.Validate(false); err != nil {
			t.Errorf("%q: %v", m, err)
		}
	}
	for _, m := range []string{WatchObserve, "yes", "ON", " "} {
		c := testDefault()
		c.Bypass.Watch.OnesieSpare = m
		if err := c.Validate(false); err == nil || !strings.Contains(err.Error(), "bypass.watch.onesieSpare") {
			t.Errorf("%q: %v", m, err)
		}
	}
	if c, _, err := Load([]byte(`{"bypass":{"watch":{"onesieSpare":"observe"}}}`), false, true); err == nil || c.Bypass.Watch.OnesieSpare != "" {
		t.Fatalf("onesieSpare=observe принят: %v", err)
	}
	c, warn, err := Load([]byte(`{"bypass":{"watch":{"onesieSpare":"on"}}}`), false, true)
	if err != nil || len(warn) != 0 {
		t.Fatalf("err=%v warn=%v", err, warn)
	}
	if w := c.Bypass.Watch; w.OnesieSpare != WatchOn || w.OnesieCut != "" || w.HeadersKill != "" || w.Episodes != "" {
		t.Fatalf("watch %+v", w)
	}
	if !strings.Contains(string(c.JSON()), `"onesieSpare": "on"`) {
		t.Fatal("onesieSpare нет в JSON")
	}
	if p, err := Parse(c.JSON(), false); err != nil || p.Bypass.Watch.OnesieSpare != WatchOn {
		t.Fatalf("roundtrip: %+v %v", p.Bypass.Watch, err)
	}
	// По одному полю: правка других режимов не трогает onesieSpare, и наоборот.
	def := testDefault()
	def.Bypass.Watch = Watch{OnesieSpare: WatchOn, OnesieCut: WatchObserve}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{HeadersKill: ptr(WatchOn)}}})
	if w := c.Bypass.Watch; w.OnesieSpare != WatchOn || w.HeadersKill != WatchOn || w.OnesieCut != WatchObserve {
		t.Fatalf("по полю: %+v", w)
	}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{OnesieSpare: ptr(WatchOff)}}})
	if w := c.Bypass.Watch; w.OnesieSpare != WatchOff || w.OnesieCut != WatchObserve {
		t.Fatalf("правка: %+v", w)
	}
	var o Overrides
	if err := json.Unmarshal([]byte(`{"bypass":{"watch":{"onesieSpare":"off"}}}`), &o); err != nil {
		t.Fatal(err)
	}
	if w := o.Bypass.Watch; w.OnesieSpare == nil || *w.OnesieSpare != WatchOff || w.OnesieCut != nil || w.PathProbe != nil {
		t.Fatalf("override %+v", w)
	}
}

// Карантин открытого соединения: off|observe|on ("" — observe в туннеле);
// прочее отклоняется; правка накладывается по одному полю и переживает JSON.
func TestWatchLiveQuarantine(t *testing.T) {
	for _, m := range []string{"", WatchOff, WatchObserve, WatchOn} {
		c := testDefault()
		c.Bypass.Watch.LiveQuarantine = m
		if err := c.Validate(false); err != nil {
			t.Errorf("%q: %v", m, err)
		}
	}
	for _, m := range []string{"yes", "ON", " ", "shadow"} {
		c := testDefault()
		c.Bypass.Watch.LiveQuarantine = m
		if err := c.Validate(false); err == nil || !strings.Contains(err.Error(), "bypass.watch.liveQuarantine") {
			t.Errorf("%q: %v", m, err)
		}
	}
	if c, _, err := Load([]byte(`{"bypass":{"watch":{"liveQuarantine":"kill"}}}`), false, true); err == nil || c.Bypass.Watch.LiveQuarantine != "" {
		t.Fatalf("liveQuarantine=kill принят: %v", err)
	}
	c, warn, err := Load([]byte(`{"bypass":{"watch":{"liveQuarantine":"on"}}}`), false, true)
	if err != nil || len(warn) != 0 {
		t.Fatalf("err=%v warn=%v", err, warn)
	}
	if w := c.Bypass.Watch; w.LiveQuarantine != WatchOn || w.Quarantine != "" || w.Episodes != "" {
		t.Fatalf("watch %+v", w)
	}
	if !strings.Contains(string(c.JSON()), `"liveQuarantine": "on"`) {
		t.Fatal("liveQuarantine нет в JSON")
	}
	if p, err := Parse(c.JSON(), false); err != nil || p.Bypass.Watch.LiveQuarantine != WatchOn {
		t.Fatalf("roundtrip: %+v %v", p.Bypass.Watch, err)
	}
	def := testDefault()
	def.Bypass.Watch = Watch{LiveQuarantine: WatchOn, Quarantine: WatchObserve}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{Episodes: ptr(WatchOn)}}})
	if w := c.Bypass.Watch; w.LiveQuarantine != WatchOn || w.Episodes != WatchOn || w.Quarantine != WatchObserve {
		t.Fatalf("по полю: %+v", w)
	}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{LiveQuarantine: ptr(WatchOff)}}})
	if w := c.Bypass.Watch; w.LiveQuarantine != WatchOff || w.Quarantine != WatchObserve {
		t.Fatalf("правка: %+v", w)
	}
	var o Overrides
	if err := json.Unmarshal([]byte(`{"bypass":{"watch":{"liveQuarantine":"observe"}}}`), &o); err != nil {
		t.Fatal(err)
	}
	if w := o.Bypass.Watch; w.LiveQuarantine == nil || *w.LiveQuarantine != WatchObserve || w.Quarantine != nil {
		t.Fatalf("override %+v", w)
	}
}

// RST подозрения (опыт ABBA): bool, по умолчанию false (в JSON нет); правка
// накладывается по одному полю, не трогая liveQuarantine, и переживает JSON.
func TestWatchLiveQuarSuspect(t *testing.T) {
	c, warn, err := Load([]byte(`{"bypass":{"watch":{"liveQuarantine":"on","liveQuarSuspect":true}}}`), false, true)
	if err != nil || len(warn) != 0 {
		t.Fatalf("err=%v warn=%v", err, warn)
	}
	if w := c.Bypass.Watch; !w.LiveQuarSuspect || w.LiveQuarantine != WatchOn || w.Quarantine != "" {
		t.Fatalf("watch %+v", w)
	}
	if !strings.Contains(string(c.JSON()), `"liveQuarSuspect": true`) {
		t.Fatal("liveQuarSuspect нет в JSON")
	}
	if p, err := Parse(c.JSON(), false); err != nil || !p.Bypass.Watch.LiveQuarSuspect {
		t.Fatalf("roundtrip: %+v %v", p.Bypass.Watch, err)
	}
	if strings.Contains(string(testDefault().JSON()), "liveQuarSuspect") {
		t.Fatal("false попал в JSON")
	}
	def := testDefault()
	def.Bypass.Watch = Watch{LiveQuarantine: WatchOn, LiveQuarSuspect: true}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{LiveQuarantine: ptr(WatchObserve)}}})
	if w := c.Bypass.Watch; !w.LiveQuarSuspect || w.LiveQuarantine != WatchObserve {
		t.Fatalf("по полю: %+v", w)
	}
	c, _ = Merge(def, Overrides{Bypass: &BypassOverride{Watch: &WatchOverride{LiveQuarSuspect: ptr(false)}}})
	if w := c.Bypass.Watch; w.LiveQuarSuspect || w.LiveQuarantine != WatchOn {
		t.Fatalf("правка: %+v", w)
	}
	var o Overrides
	if err := json.Unmarshal([]byte(`{"bypass":{"watch":{"liveQuarantine":"on","liveQuarSuspect":true}}}`), &o); err != nil {
		t.Fatal(err)
	}
	w := o.Bypass.Watch
	if w.LiveQuarSuspect == nil || !*w.LiveQuarSuspect || w.LiveQuarantine == nil || *w.LiveQuarantine != WatchOn || w.Quarantine != nil {
		t.Fatalf("override %+v", w)
	}
	c, _ = Merge(testDefault(), o)
	if c.Bypass.Watch.LiveQuarantine != WatchOn || !c.Bypass.Watch.LiveQuarSuspect {
		t.Fatalf("merge %+v", c.Bypass.Watch)
	}
}
