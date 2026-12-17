package nodehealth

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock — подставные часы: Now (BOOTTIME) и стенные двигаются отдельно.
type fakeClock struct {
	ns   atomic.Int64
	wall atomic.Int64 // смещение стенных часов, нс
}

var wall0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func newFakeClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(int64(time.Hour)) // BOOTTIME не с нуля
	return c
}

func (c *fakeClock) Now() int64          { return c.ns.Load() }
func (c *fakeClock) Wall() time.Time     { return wall0.Add(time.Duration(c.ns.Load() + c.wall.Load())) }
func (c *fakeClock) Add(d time.Duration) { c.ns.Add(int64(d)) }

const (
	tNet  = "cell:T2"
	hostA = "rr11---sn-uxaxufvg0-n8ve.googlevideo.com"
)

var ipA = netip.MustParseAddr("176.59.62.215")

func kA() Key { return Key{Net: tNet, IP: ipA} }

func videoIP(i int) netip.Addr { return netip.AddrFrom4([4]byte{176, 59, 62, byte(200 + i)}) }
func videoHost(i int) string   { return fmt.Sprintf("rr%d---sn-uxaxufvg0-n8ve.googlevideo.com", i) }
func namesOf(i int) []string {
	return []string{videoHost(i), fmt.Sprintf("r%d---sn-uxaxufvg0-n8ve.googlevideo.com", i)}
}
func keyOf(i int) Key { return Key{Net: tNet, IP: videoIP(i)} }

func newStore(t *testing.T, mod func(*Params)) (*Store, *fakeClock) {
	t.Helper()
	p := DefaultParams()
	if mod != nil {
		mod(&p)
	}
	clk := newFakeClock()
	return New("", p, clk), clk
}

func hard(s *Store, k Key, conn uint64) Change {
	return s.Report(k, conn, EvD2None, false, On, On)
}

func served(s *Store, k Key, conn uint64) Change {
	return s.Report(k, conn, EvServed, false, On, On)
}

// quarantine — узел i: SNI и две жёсткие смерти с двух соединений.
func quarantine(t *testing.T, s *Store, clk *fakeClock, i int) Change {
	t.Helper()
	k := keyOf(i)
	s.Seen(k, videoHost(i), uint64(1000*i+1))
	hard(s, k, uint64(1000*i+1))
	clk.Add(time.Second)
	return hard(s, k, uint64(1000*i+2))
}

// expire — дождаться конца текущего срока записи (карантин/хронический).
func expire(s *Store, clk *fakeClock, k Key) {
	s.mu.Lock()
	left := s.m[k].until - clk.Now()
	s.mu.Unlock()
	clk.Add(time.Duration(max(0, left)))
}

func admit(s *Store, i int, conn uint64) Decision {
	return s.Admit(keyOf(i), namesOf(i), conn, On, On)
}

func state(s *Store, k Key) (State, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.lookup(k, s.clk.Now())
	if e == nil {
		return Healthy, false
	}
	return e.state, true
}

func TestTwoHardTwoConnsQuarantine(t *testing.T) {
	s, clk := newStore(t, nil)
	k := kA()
	s.Seen(k, hostA, 1)
	c := hard(s, k, 1)
	if c.From != Healthy || c.To != Suspect || !strings.Contains(c.Why, "1/2") {
		t.Fatalf("первое жёсткое: %+v", c)
	}
	clk.Add(6100 * time.Millisecond)
	c = hard(s, k, 2)
	if c.From != Suspect || c.To != Quarantined || c.TTL != 30*time.Second || !c.Sweep || c.Veto != "" {
		t.Fatalf("второе жёсткое с другого соединения: %+v", c)
	}
	if !strings.Contains(c.Why, "2× D2-пусто за 6,1 с") {
		t.Fatalf("Why: %q", c.Why)
	}
	d := s.Admit(k, []string{hostA}, 3, On, On)
	if d.Action != Refuse || d.Would != Refuse || d.State != Quarantined || d.Left != 30*time.Second || d.N != 1 {
		t.Fatalf("Admit: %+v", d)
	}
	if q, n, _ := s.Counts(tNet); q != 0 || n != 1 {
		t.Fatalf("Counts: %d %d", q, n)
	}
	if st := s.Stats(); st.NodeQuarantines != 1 || st.NodeStrikes != 2 || st.NodeRefused != 1 || st.NodeRefusingNow != 1 {
		t.Fatalf("Stats: %+v", st)
	}
}

func TestTwoHardSameConnSuspect(t *testing.T) {
	s, clk := newStore(t, nil)
	k := kA()
	s.Seen(k, hostA, 1)
	hard(s, k, 1)
	clk.Add(2 * time.Second)
	if c := s.Report(k, 1, EvD1, false, On, On); c.To != Suspect {
		t.Fatalf("то же соединение: %+v", c)
	}
	// Окно 30 с вышло — второе соединение открывает новое окно.
	clk.Add(31 * time.Second)
	if c := hard(s, k, 2); c.To != Suspect {
		t.Fatalf("вне окна: %+v", c)
	}
	// 30 с без жёстких → Healthy.
	clk.Add(30 * time.Second)
	if st, _ := state(s, k); st != Healthy {
		t.Fatalf("после окна: %v", st)
	}
}

func TestHardToQuarantineOne(t *testing.T) {
	s, _ := newStore(t, func(p *Params) { p.HardToQuarantine = 1 })
	s.Seen(kA(), hostA, 1)
	if c := hard(s, kA(), 1); c.To != Quarantined {
		t.Fatalf("HardToQuarantine=1: %+v", c)
	}
}

func TestServedVeto(t *testing.T) {
	s, clk := newStore(t, nil)
	k := kA()
	s.Seen(k, hostA, 1)
	hard(s, k, 1)
	clk.Add(time.Second)
	if c := served(s, k, 3); c.To != Healthy {
		t.Fatalf("Served в подозрении: %+v", c)
	}
	clk.Add(10 * time.Second) // старше 5 с, но после первой смерти окна
	c := hard(s, k, 2)
	if c.To == Quarantined || !strings.Contains(c.Veto, "данные") {
		t.Fatalf("вето по данным после первой смерти: %+v", c)
	}
	if s.Stats().NodeVeto != 1 {
		t.Fatal("NodeVeto")
	}

	// Данные за последние 5 с до окна — тоже вето.
	s2, clk2 := newStore(t, nil)
	s2.Seen(k, hostA, 1)
	served(s2, k, 9)
	clk2.Add(2 * time.Second)
	hard(s2, k, 1)
	clk2.Add(time.Second)
	if c := hard(s2, k, 2); c.To == Quarantined || !strings.Contains(c.Veto, "данные 3,0 с назад") {
		t.Fatalf("данные 3 с назад: %+v", c)
	}
}

func TestWeakNeverQuarantine(t *testing.T) {
	s, clk := newStore(t, nil)
	k := kA()
	s.Seen(k, hostA, 1)
	for i := range 14 {
		for _, ev := range []Event{EvD2Hdr, EvD3, EvLateStall} {
			if c := s.Report(k, uint64(i+1), ev, false, On, On); c.To != Healthy {
				t.Fatalf("слабое %v: %+v", ev, c)
			}
		}
		clk.Add(time.Second)
	}
	if s.Stats().NodeStrikes != 0 || s.refusing.Load() != 0 {
		t.Fatal("слабые события дали жёсткие")
	}
}

func TestHubNotAboveSuspect(t *testing.T) {
	s, clk := newStore(t, nil)
	k := kA()
	s.Seen(k, hostA, 1)
	for i := range 10 {
		served(s, k, uint64(100+i))
		clk.Add(500 * time.Millisecond)
	}
	clk.Add(10 * time.Second)
	hard(s, k, 1)
	clk.Add(time.Second)
	c := hard(s, k, 2)
	if c.To != Suspect || !strings.Contains(c.Veto, "хаб") {
		t.Fatalf("хаб: %+v", c)
	}
}

func TestExpiryProbationEscalation(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	if c := quarantine(t, s, clk, 1); c.TTL != 30*time.Second {
		t.Fatalf("первый карантин: %+v", c)
	}
	// Истечение → Probation; Served → Healthy.
	clk.Add(30 * time.Second)
	if d := admit(s, 1, 50); d.Action != Allow || d.State != Probation {
		t.Fatalf("после истечения: %+v", d)
	}
	if s.refusing.Load() != 0 {
		t.Fatal("refusing после истечения")
	}
	if c := served(s, k, 50); c.From != Probation || c.To != Healthy {
		t.Fatalf("испытание → данные: %+v", c)
	}

	// Эскалация: жёсткое на испытании → 60 → 120 → 240 → 240 с.
	s, clk = newStore(t, nil)
	quarantine(t, s, clk, 1)
	for _, want := range []time.Duration{60, 120, 240, 240} {
		expire(s, clk, k)
		if st, _ := state(s, k); st != Probation {
			t.Fatalf("ожидалось испытание, %v", st)
		}
		c := s.Report(k, 77, EvSilentAbort, false, On, Off)
		if c.From != Probation || c.To != Quarantined || c.TTL != want*time.Second {
			t.Fatalf("эскалация %v: %+v", want, c)
		}
	}
	// Сброс qStreak после 30 мин без карантина.
	clk.Add(30*time.Minute + 5*time.Minute)
	if st, _ := state(s, k); st != Healthy {
		t.Fatalf("через 35 мин: %v", st)
	}
	// chronic=off: карантинов за 60 мин уже больше трёх, здесь проверяется только серия.
	s.Report(k, 1, EvD2None, false, On, Off)
	if c := s.Report(k, 2, EvD2None, false, On, Off); c.To != Quarantined || c.TTL != 30*time.Second {
		t.Fatalf("после сброса qStreak: %+v", c)
	}
}

func TestQuarantineExtendNoEscalation(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	quarantine(t, s, clk, 1)
	clk.Add(20 * time.Second)
	c := s.Report(k, 1001, EvD2None, false, On, On) // старое соединение из пула
	if c.To != Quarantined || c.TTL != 30*time.Second {
		t.Fatalf("продление: %+v", c)
	}
	if d := admit(s, 1, 5); d.Left != 30*time.Second {
		t.Fatalf("Left после продления: %+v", d)
	}
	// Served со старого соединения → испытание.
	if c := served(s, k, 1002); c.To != Probation || c.TTL != 2*time.Minute {
		t.Fatalf("данные со старого соединения: %+v", c)
	}
}

// chronicChain — три карантина за 60 мин без данных → хронический L1.
func chronicChain(t *testing.T, s *Store, clk *fakeClock, i int) Change {
	t.Helper()
	k := keyOf(i)
	quarantine(t, s, clk, i)
	var c Change
	for range 2 {
		expire(s, clk, k)
		c = hard(s, k, 77)
	}
	return c
}

func TestChronicLevels(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	c := chronicChain(t, s, clk, 1)
	if c.To != Chronic || c.Level != 1 || c.TTL != 15*time.Minute || !c.Persist || !c.Sweep {
		t.Fatalf("хронический L1: %+v", c)
	}
	if !strings.Contains(c.Why, "3-й карантин") {
		t.Fatalf("Why: %q", c.Why)
	}
	if d := admit(s, 1, 10); d.Action != Refuse || d.Reason != "хронический L1" {
		t.Fatalf("отказ хроническому: %+v", d)
	}
	for _, want := range []struct {
		lvl uint8
		ttl time.Duration
	}{{2, time.Hour}, {3, 4 * time.Hour}, {3, 4 * time.Hour}} {
		expire(s, clk, k)
		d := admit(s, 1, 500)
		if d.Action != Probe || d.State != ChronicProbe {
			t.Fatalf("проба: %+v", d)
		}
		c := hard(s, k, 500)
		if c.From != ChronicProbe || c.To != Chronic || c.Level != want.lvl || c.TTL != want.ttl {
			t.Fatalf("проба → жёсткое: %+v, ждали L%d %v", c, want.lvl, want.ttl)
		}
	}
	if st := s.Stats(); st.NodeProbeFail != 3 || st.NodeRefusedChronic != 1 {
		t.Fatalf("Stats: %+v", st)
	}
}

func TestNoChronicWhenServed(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	s.Seen(k, videoHost(1), 1)
	for i := range 6 {
		served(s, k, uint64(100+i))
	}
	clk.Add(8 * time.Minute) // served10 затух ниже 5 (не хаб), served60 — почти нет
	c := chronicChain(t, s, clk, 1)
	if c.To != Quarantined {
		t.Fatalf("при доле данных выше 20%% хронического нет: %+v", c)
	}
}

func TestNoChronicWhenOff(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	quarantine(t, s, clk, 1)
	for range 2 {
		expire(s, clk, k)
		if c := s.Report(k, 77, EvD2None, false, On, Off); c.To != Quarantined {
			t.Fatalf("chronic=off: %+v", c)
		}
	}
}

func TestChronicProbe(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	clk.Add(15 * time.Minute)
	if d := admit(s, 1, 500); d.Action != Probe {
		t.Fatalf("первая — проба: %+v", d)
	}
	clk.Add(time.Second)
	if d := admit(s, 1, 501); d.Action != Refuse {
		t.Fatalf("пока проба висит — отказ: %+v", d)
	}
	clk.Add(4 * time.Second)
	if d := admit(s, 1, 502); d.Action != Allow || !strings.Contains(d.Reason, "проба висит") {
		t.Fatalf("проба висит ≥5 с — пропуск: %+v", d)
	}
	clk.Add(10 * time.Second) // 15 с — проба нейтральна
	if d := admit(s, 1, 503); d.Action != Probe {
		t.Fatalf("после нейтрализации новая проба: %+v", d)
	}
	s.ConnEnd(k, 503) // закрыта без вердикта
	if d := admit(s, 1, 504); d.Action != Probe {
		t.Fatalf("после ConnEnd новая проба: %+v", d)
	}
	// Слабое от пробы — не вердикт.
	if c := s.Report(k, 504, EvD2Hdr, false, On, On); c.To != ChronicProbe {
		t.Fatalf("слабое от пробы: %+v", c)
	}
	// Проба → данные: испытание, уровень −1.
	c := served(s, k, 504)
	if c.From != ChronicProbe || c.To != Probation || c.Level != 0 || !c.Persist {
		t.Fatalf("проба → данные: %+v", c)
	}
	if s.Stats().NodeProbeOK != 1 {
		t.Fatal("NodeProbeOK")
	}
}

func TestChronicServedAnyConn(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	clk.Add(time.Minute)
	c := served(s, k, 1002) // любое соединение
	if c.From != Chronic || c.To != Probation || c.Level != 0 {
		t.Fatalf("данные при хроническом: %+v", c)
	}
}

func TestLevelDecayAndForget(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	clk.Add(15 * time.Minute)
	admit(s, 1, 500)
	hard(s, k, 500) // L2, 1 ч
	clk.Add(time.Hour)
	admit(s, 1, 501)
	served(s, k, 501) // L1, испытание
	s.mu.Lock()
	lvl := s.m[k].level
	s.mu.Unlock()
	if lvl != 1 {
		t.Fatalf("уровень после данных: %d", lvl)
	}
	// 24 ч без жёстких (от последнего жёсткого час назад) → уровень 0 → удаление.
	clk.Add(22 * time.Hour)
	if _, ok := state(s, k); !ok {
		t.Fatal("удалена раньше суток")
	}
	clk.Add(time.Hour)
	if _, ok := state(s, k); ok {
		t.Fatal("уровень затух до 0 — запись должна быть удалена")
	}

	// 72 ч после последнего жёсткого → удаление (затухание уровня выключено).
	s, clk = newStore(t, func(p *Params) { p.LevelDecay = 1000 * time.Hour })
	chronicChain(t, s, clk, 1)
	clk.Add(15 * time.Minute)
	admit(s, 1, 500)
	served(s, k, 500)
	clk.Add(71 * time.Hour)
	if _, ok := state(s, k); !ok {
		t.Fatal("удалена раньше 72 ч")
	}
	clk.Add(time.Hour)
	if _, ok := state(s, k); ok {
		t.Fatal("через 72 ч запись должна быть удалена")
	}
}

func TestLevelDecayOneDay(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	clk.Add(15 * time.Minute)
	admit(s, 1, 500)
	hard(s, k, 500) // L2
	clk.Add(time.Hour)
	admit(s, 1, 501)
	hard(s, k, 501) // L3
	clk.Add(4 * time.Hour)
	admit(s, 1, 502)
	served(s, k, 502) // L2
	clk.Add(24*time.Hour - 4*time.Hour)
	s.mu.Lock()
	e := s.lookup(k, clk.Now())
	s.mu.Unlock()
	if e == nil || e.level != 1 {
		t.Fatalf("через сутки уровень 1: %+v", e)
	}
}

func TestCanonChange(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	quarantine(t, s, clk, 1)
	// Нет DNS-имён — нет отказа, запись остаётся.
	if d := s.Admit(k, nil, 9, On, On); d.Action != Allow || d.Reason != "нет DNS-имён" {
		t.Fatalf("без имён: %+v", d)
	}
	// DNS называет другой узел — запись удаляется.
	if d := s.Admit(k, namesOf(2), 9, On, On); d.Action != Allow || d.Reason != "узел переназначен" {
		t.Fatalf("другой узел: %+v", d)
	}
	if _, ok := state(s, k); ok || s.refusing.Load() != 0 {
		t.Fatal("запись не удалена")
	}
	// Seen с другим именем — тоже удаление.
	quarantine(t, s, clk, 1)
	s.Seen(k, videoHost(3), 99)
	if st, _ := state(s, k); st != Healthy || s.refusing.Load() != 0 {
		t.Fatalf("после Seen другого узла: %v", st)
	}
	// Запись без канонического имени не отказывает.
	s2, clk2 := newStore(t, nil)
	hard(s2, k, 1)
	clk2.Add(time.Second)
	hard(s2, k, 2)
	if d := s2.Admit(k, namesOf(1), 3, On, On); d.Action != Allow || d.State != Quarantined {
		t.Fatalf("без имени: %+v", d)
	}
}

func TestCanonNode(t *testing.T) {
	cases := map[string]string{
		"rr4---sn-x.googlevideo.com":                 "4---sn-x",
		"r4---sn-x.googlevideo.com":                  "4---sn-x",
		"RR4---SN-X.googlevideo.com.":                "4---sn-x",
		"rr11---sn-uxaxufvg0-n8ve.googlevideo.com":   "11---sn-uxaxufvg0-n8ve",
		"redirector.googlevideo.com":                 "",
		"www.youtube.com":                            "",
		"rr4---sn-x.c.googlevideo.com":               "",
		"x4---sn-x.googlevideo.com":                  "",
		"rr---sn-x.googlevideo.com":                  "",
		"rr4---sn-.googlevideo.com":                  "",
		"googlevideo.com":                            "",
		"":                                           "",
		"rr1a---sn-x.googlevideo.com":                "",
		"rr4---sn-8ph2xajvh-n8vs.googlevideo.com":    "4---sn-8ph2xajvh-n8vs",
		"r4---sn-8ph2xajvh-n8vs.googlevideo.com.":    "4---sn-8ph2xajvh-n8vs",
		"rr4---sn-x.googlevideo.com.evil.example":    "",
		"rr4---sn-x.googlevideo.com.googlevideo.com": "",
	}
	for in, want := range cases {
		if got := CanonNode(in); got != want {
			t.Errorf("CanonNode(%q)=%q, ждали %q", in, got, want)
		}
	}
	if a := testing.AllocsPerRun(100, func() { _ = CanonNode("rr4---sn-x.googlevideo.com") }); a != 0 {
		t.Errorf("CanonNode аллоцирует: %v", a)
	}
}

func TestParseMode(t *testing.T) {
	for s, want := range map[string]Mode{"": Observe, "off": Off, "observe": Observe, "on": On, "ON": Observe, "x": Observe} {
		if got := ParseMode(s, Observe); got != want {
			t.Errorf("ParseMode(%q)=%v", s, got)
		}
	}
	if Healthy.String() != "здоров" || ChronicProbe.String() != "хронический, проба" || EvD2None.String() != "D2-пусто" {
		t.Error("String")
	}
	if !EvSilentAbort.Hard() || EvD2Hdr.Hard() || !EvLateStall.Weak() || EvServed.Weak() || EvD1.Weak() {
		t.Error("Hard/Weak")
	}
}

func TestCapsRefusingAndChronic(t *testing.T) {
	// Узлы одной /24: правило кластера здесь не проверяется (лимиты — по узлам).
	s, clk := newStore(t, func(p *Params) { p.QTTL[0] = time.Hour; p.ClusterSick = -1 })
	helper := keyOf(50)
	for i := 1; i <= 7; i++ {
		served(s, helper, 1) // данные в сети: предохранитель не срабатывает
		clk.Add(10 * time.Second)
		c := quarantine(t, s, clk, i)
		if i <= 6 && c.To != Quarantined {
			t.Fatalf("узел %d: %+v", i, c)
		}
		if i == 7 && (c.To == Quarantined || c.Veto != "лимит 6") {
			t.Fatalf("седьмой сверх лимита: %+v", c)
		}
	}
	if st := s.Stats(); st.NodeOverCap != 1 || st.NodeRefusingNow != 6 {
		t.Fatalf("Stats: %+v", st)
	}

	// Хронических ≤4: пятый остаётся в обычном карантине.
	s, clk = newStore(t, func(p *Params) { p.ChronicQuarantines = 1 })
	for i := 1; i <= 5; i++ {
		served(s, helper, 1)
		clk.Add(10 * time.Second)
		c := quarantine(t, s, clk, i)
		want := Chronic
		if i == 5 {
			want = Quarantined
		}
		if c.To != want {
			t.Fatalf("узел %d: %+v", i, c)
		}
	}
	if _, q, ch := s.Counts(tNet); q != 1 || ch != 4 {
		t.Fatalf("Counts: q=%d chronic=%d", q, ch)
	}
}

func TestBreaker(t *testing.T) {
	s, clk := newStore(t, nil)
	quarantine(t, s, clk, 1)
	for i := 2; i <= 4; i++ {
		clk.Add(time.Second)
		s.Seen(keyOf(i), videoHost(i), uint64(i))
		hard(s, keyOf(i), uint64(i))
	}
	if s.Stats().NodeBreaker != 1 {
		t.Fatal("предохранитель не сработал")
	}
	if d := admit(s, 1, 9); d.Action != Allow || d.Reason != "предохранитель сети" {
		t.Fatalf("отказы приостановлены: %+v", d)
	}
	clk.Add(time.Second)
	if c := hard(s, keyOf(2), 22); c.To == Quarantined || c.Veto != "предохранитель сети" {
		t.Fatalf("новые карантины запрещены: %+v", c)
	}
	// Через 2 мин — снова можно.
	clk.Add(2 * time.Minute)
	served(s, keyOf(9), 1) // данные в сети — повторно не сработает
	clk.Add(10 * time.Second)
	if c := quarantine(t, s, clk, 5); c.To != Quarantined {
		t.Fatalf("после предохранителя: %+v", c)
	}

	// С данными в сети предохранитель не срабатывает.
	s, clk = newStore(t, nil)
	served(s, keyOf(9), 1)
	for i := 1; i <= 5; i++ {
		clk.Add(time.Second)
		hard(s, keyOf(i), uint64(i))
	}
	if s.Stats().NodeBreaker != 0 {
		t.Fatal("сработал при данных в сети")
	}
}

func TestActiveGrace(t *testing.T) {
	s, clk := newStore(t, func(p *Params) { p.RecentServed = time.Millisecond })
	k := keyOf(1)
	s.Seen(k, videoHost(1), 1)
	served(s, k, 7)
	clk.Add(2 * time.Millisecond)
	hard(s, k, 1)
	if c := hard(s, k, 2); c.To != Quarantined {
		t.Fatalf("карантин: %+v", c)
	}
	clk.Add(time.Second)
	if d := admit(s, 1, 3); d.Action != Allow || d.Reason != "живой поток" {
		t.Fatalf("activeGrace: %+v", d)
	}
	clk.Add(2 * time.Second)
	if d := admit(s, 1, 4); d.Action != Refuse {
		t.Fatalf("после 3 с: %+v", d)
	}
	if s.Stats().NodeSkipActive != 1 {
		t.Fatal("NodeSkipActive")
	}
}

func TestInsistProbe(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	quarantine(t, s, clk, 1)
	for i := range 3 {
		if d := admit(s, 1, uint64(10+i)); d.Action != Refuse {
			t.Fatalf("отказ %d: %+v", i, d)
		}
		clk.Add(time.Second)
	}
	d := admit(s, 1, 20)
	if d.Action != Probe || d.Reason != "приложение настаивает" {
		t.Fatalf("настаивает: %+v", d)
	}
	if d := admit(s, 1, 21); d.Action != Refuse {
		t.Fatalf("после пробы снова отказ: %+v", d)
	}
	// Проба → жёсткое: карантин продлён.
	if c := hard(s, k, 20); c.To != Quarantined || s.Stats().NodeProbeFail != 1 {
		t.Fatalf("проба → жёсткое: %+v", c)
	}
	// Следующая проба не раньше чем через 10 с.
	for range 3 {
		if d := admit(s, 1, 22); d.Action != Refuse {
			t.Fatalf("до 10 с: %+v", d)
		}
	}
	clk.Add(10 * time.Second)
	for range 3 {
		admit(s, 1, 23)
	}
	if d := admit(s, 1, 24); d.Action != Probe {
		t.Fatalf("вторая проба: %+v", d)
	}
	s.ConnEnd(k, 24)
	if s.Stats().NodeInsistProbe != 2 {
		t.Fatal("NodeInsistProbe")
	}
}

func TestRateLimit(t *testing.T) {
	s, clk := newStore(t, func(p *Params) { p.InsistRefusals = 4; p.InsistGap = time.Hour })
	quarantine(t, s, clk, 1)
	s.mu.Lock()
	s.m[keyOf(1)].lastProbe = clk.Now() // настойчивых проб не будет
	s.mu.Unlock()
	refused := 0
	for i := range 70 {
		if d := admit(s, 1, uint64(100+i)); d.Action == Refuse {
			refused++
		} else if d.Reason != "глобальный предел отказов" {
			t.Fatalf("№%d: %+v", i, d)
		}
	}
	if refused != 60 || s.Stats().NodeRateLimited != 10 {
		t.Fatalf("отказов %d, предел %d", refused, s.Stats().NodeRateLimited)
	}
	clk.Add(time.Second)
	if d := admit(s, 1, 999); d.Action != Refuse {
		t.Fatalf("через 1 с — один жетон: %+v", d)
	}
}

func TestShadow(t *testing.T) {
	// Наблюдение: состояния как при on, действие — всегда пропуск.
	so, clko := newStore(t, nil)
	sn, clkn := newStore(t, nil)
	for _, x := range []struct {
		s   *Store
		clk *fakeClock
		m   Mode
	}{{so, clko, Observe}, {sn, clkn, On}} {
		k := keyOf(1)
		x.s.Seen(k, videoHost(1), 1)
		x.s.Report(k, 1, EvD2None, false, x.m, x.m)
		x.clk.Add(time.Second)
		c := x.s.Report(k, 2, EvD2None, false, x.m, x.m)
		if c.To != Quarantined {
			t.Fatalf("%v: %+v", x.m, c)
		}
		d := x.s.Admit(k, namesOf(1), 3, x.m, x.m)
		if d.Would != Refuse || (x.m == Observe) != (d.Action == Allow) {
			t.Fatalf("%v: %+v", x.m, d)
		}
		shadow := d.Action != Refuse && d.Would == Refuse
		if x.m == Observe {
			// Исход теневого соединения идёт только в счётчики тени.
			if c := x.s.Report(k, 3, EvServed, shadow, x.m, x.m); c != (Change{}) {
				t.Fatalf("тень дала переход: %+v", c)
			}
			x.s.Report(k, 3, EvD2None, shadow, x.m, x.m)
		}
	}
	if st, _ := state(so, keyOf(1)); st != Quarantined {
		t.Fatalf("тень сменила состояние: %v", st)
	}
	st := so.Stats()
	if st.NodeShadowRefuse != 1 || st.NodeShadowServed != 1 || st.NodeShadowDead != 1 || st.NodeRefused != 0 || st.NodeStrikes != 2 {
		t.Fatalf("Stats тени: %+v", st)
	}
	if sn.Stats().NodeRefused != 1 {
		t.Fatal("on: NodeRefused")
	}
	// q=off: Admit всегда пропуск, Report ничего не делает.
	if d := sn.Admit(keyOf(1), namesOf(1), 4, Off, On); d != (Decision{}) {
		t.Fatalf("off: %+v", d)
	}
	if c := sn.Report(keyOf(2), 4, EvD2None, false, Off, On); c != (Change{}) {
		t.Fatalf("off Report: %+v", c)
	}
	// chronic=off: хроническая запись не отказывает и тени не даёт.
	s, clk := newStore(t, nil)
	chronicChain(t, s, clk, 1)
	if d := s.Admit(keyOf(1), namesOf(1), 5, On, Observe); d.Action != Allow || d.Would != Refuse {
		t.Fatalf("chronic=observe: %+v", d)
	}
	if d := s.Admit(keyOf(1), namesOf(1), 5, On, Off); d.Action != Allow || d.Would != Allow {
		t.Fatalf("chronic=off: %+v", d)
	}
}

func TestNetIsolation(t *testing.T) {
	s, clk := newStore(t, nil)
	quarantine(t, s, clk, 1)
	other := Key{Net: "wifi:home", IP: videoIP(1)}
	if d := s.Admit(other, namesOf(1), 9, On, On); d.Action != Allow {
		t.Fatalf("другая сеть: %+v", d)
	}
	if _, q, _ := s.Counts("wifi:home"); q != 0 {
		t.Fatal("Counts другой сети")
	}
	if !strings.Contains(s.Dump(tNet), "карантин") || strings.Contains(s.Dump("wifi:home"), "узел") {
		t.Fatalf("Dump:\n%s", s.Dump(""))
	}
}

func TestLRUNeverEvictsRefusing(t *testing.T) {
	s, clk := newStore(t, func(p *Params) {
		p.MaxEntries = 8
		p.MaxRefusing = 100
		p.QTTL[0] = 10 * time.Hour
		p.SuspectWindow = 2 * time.Second
	})
	for i := 1; i <= 3; i++ {
		clk.Add(61 * time.Second) // предохранитель не копится
		quarantine(t, s, clk, i)
	}
	for i := 10; i < 40; i++ {
		clk.Add(time.Second)
		served(s, keyOf(i), 1)
	}
	if len(s.m) > 8 {
		t.Fatalf("записей %d", len(s.m))
	}
	for i := 1; i <= 3; i++ {
		if st, ok := state(s, keyOf(i)); !ok || st != Quarantined {
			t.Fatalf("отказывающая %d вытеснена", i)
		}
	}
	// Все места заняты отказывающими — новая запись не создаётся.
	for i := 4; i <= 8; i++ {
		clk.Add(61 * time.Second)
		quarantine(t, s, clk, i)
	}
	if s.refusing.Load() != 8 {
		t.Fatalf("refusing %d", s.refusing.Load())
	}
	if c := served(s, keyOf(60), 1); c != (Change{}) || len(s.m) != 8 {
		t.Fatalf("создана сверх ёмкости: %+v, %d", c, len(s.m))
	}

	// Сетей ≤8: вытесняется давно не использованная.
	s, clk = newStore(t, nil)
	for n := range 9 {
		clk.Add(time.Second)
		served(s, Key{Net: fmt.Sprintf("net%d", n), IP: videoIP(1)}, 1)
	}
	if len(s.nets) != 8 || s.nets["net0"] != nil || s.nets["net8"] == nil {
		t.Fatalf("сети: %d", len(s.nets))
	}
}

func TestSweepIdle(t *testing.T) {
	s, clk := newStore(t, nil)
	for i := 1; i <= 5; i++ {
		served(s, keyOf(i), 1)
	}
	clk.Add(11 * time.Minute)
	served(s, keyOf(9), 1) // путь записи → чистка
	if len(s.m) != 1 {
		t.Fatalf("после чистки записей %d", len(s.m))
	}
}

func TestBoottimeSleep(t *testing.T) {
	s, clk := newStore(t, nil)
	quarantine(t, s, clk, 1)
	clk.Add(time.Hour) // сон: BOOTTIME идёт
	if d := admit(s, 1, 9); d.Action != Allow {
		t.Fatalf("после сна: %+v", d)
	}
	if s.refusing.Load() != 0 {
		t.Fatal("refusing после сна")
	}
}

func TestExempt(t *testing.T) {
	s, clk := newStore(t, nil)
	s.SetExempt([]string{videoIP(1).String(), videoHost(2)})
	for i := 1; i <= 2; i++ {
		served(s, keyOf(9), 1)
		clk.Add(10 * time.Second)
		if c := quarantine(t, s, clk, i); c.To == Quarantined || c.Veto != "в списке исключений" {
			t.Fatalf("исключение %d: %+v", i, c)
		}
	}
}

func TestForget(t *testing.T) {
	s, clk := newStore(t, nil)
	quarantine(t, s, clk, 1)
	s.Forget()
	if d := admit(s, 1, 9); d.Action != Allow || s.refusing.Load() != 0 || len(s.m) != 0 {
		t.Fatalf("после Forget: %+v", d)
	}
}

// TestConcurrent — дымовой тест конкурентности (под -race, если он доступен).
func TestConcurrent(t *testing.T) {
	s, clk := newStore(t, func(p *Params) { p.MaxEntries = 64 })
	var wg sync.WaitGroup
	var conn atomic.Uint64
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				n := (g*7 + i) % 20
				k := keyOf(n)
				c := conn.Add(1)
				switch i % 7 {
				case 0:
					s.Seen(k, videoHost(n), c)
				case 1, 2:
					hard(s, k, c)
				case 3:
					served(s, k, c)
				case 4:
					d := s.Admit(k, namesOf(n), c, On, On)
					if d.Action == Probe {
						s.ConnEnd(k, c)
					}
				case 5:
					s.Report(k, c, EvD2Hdr, i%2 == 0, Observe, On)
				case 6:
					clk.Add(time.Duration(i%5) * time.Second)
					s.Counts(tNet)
					s.Stats()
					if i%100 == 6 {
						_ = s.Dump("")
					}
				}
			}
		}()
	}
	wg.Wait()
	// Счётчики отказывающих согласованы с записями.
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.m {
		if refusingState(e) {
			n++
		}
	}
	if int(s.refusing.Load()) != n {
		t.Fatalf("refusing %d, записей %d", s.refusing.Load(), n)
	}
}

// TestSweepKeepsQuarantineHistory — ленивая чистка не забывает недавние
// карантины: иначе узел, к которому 10 мин не ходили, терял бы серию и
// подсчёт хронического (3 карантина за 60 мин).
func TestSweepKeepsQuarantineHistory(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	var c Change
	for range 3 {
		c = quarantine(t, s, clk, 1)
		clk.Add(20 * time.Minute)
		served(s, keyOf(9), 1) // путь записи → чистка
		if _, ok := state(s, k); !ok {
			t.Fatal("запись с недавним карантином вычищена")
		}
	}
	if c.To != Chronic || c.Level != 1 {
		t.Fatalf("третий карантин за 60 мин: %+v", c)
	}
	// Через ChronicWindow без карантинов здоровая запись вычищается.
	s2, clk2 := newStore(t, nil)
	quarantine(t, s2, clk2, 1)
	clk2.Add(61 * time.Minute)
	served(s2, keyOf(9), 1)
	if _, ok := state(s2, k); ok {
		t.Fatal("старая здоровая запись не вычищена")
	}
}

// TestOverCapCleared — «сверх лимита» снимается, когда запись перестаёт
// отказывать: следующий карантин снова отказывает.
func TestOverCapCleared(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	s.mu.Lock()
	e := s.m[k]
	s.account(e, -1)
	e.overCap = true // как при загрузке сверх лимита сети
	s.mu.Unlock()
	if d := admit(s, 1, 5); d.Action != Allow {
		t.Fatalf("сверх лимита: %+v", d)
	}
	if c := served(s, k, 5); c.To != Probation {
		t.Fatalf("данные: %+v", c)
	}
	clk.Add(10 * time.Second)
	if c := s.Report(k, 6, EvD2None, false, On, Off); c.To != Quarantined {
		t.Fatalf("жёсткое на испытании: %+v", c)
	}
	if d := admit(s, 1, 7); d.Action != Refuse {
		t.Fatalf("после снятия overCap: %+v", d)
	}
	if s.refusing.Load() != 1 {
		t.Fatalf("refusing %d", s.refusing.Load())
	}
}

// TestChronicOffAdmit — режим chronic=off: хроническая запись (например, из
// файла) больше не отказывает, переводится в испытание, быстрый путь Admit
// снова пустой; уровень остаётся в истории.
func TestChronicOffAdmit(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	clk.Add(time.Minute)
	d := s.Admit(k, namesOf(1), 10, On, Off)
	if d.Action != Allow || d.State != Probation || d.Reason != whyChronicOff {
		t.Fatalf("Admit при chronic=off: %+v", d)
	}
	s.mu.Lock()
	e := s.m[k]
	ns := e.ns
	s.mu.Unlock()
	if s.refusing.Load() != 0 || ns.refusing != 0 || ns.chronic != 0 || e.level != 1 {
		t.Fatalf("учёт: refusing %d/%d chronic %d level %d", s.refusing.Load(), ns.refusing, ns.chronic, e.level)
	}
	// Жёсткое на испытании — обычный карантин.
	clk.Add(10 * time.Second)
	if c := s.Report(k, 11, EvD2None, false, On, Off); c.From != Probation || c.To != Quarantined {
		t.Fatalf("жёсткое после выключения: %+v", c)
	}
	if d := s.Admit(k, namesOf(1), 12, On, Off); d.Action != Refuse || d.State != Quarantined {
		t.Fatalf("карантин отказывает: %+v", d)
	}
}

// TestChronicOffReport — Report при chronic=off с хронической записью: она
// сначала становится испытанием, жёсткое даёт карантин.
func TestChronicOffReport(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	clk.Add(time.Minute)
	c := s.Report(k, 20, EvD2None, false, On, Off)
	if c.From != Chronic || c.To != Quarantined || !strings.HasPrefix(c.Why, whyChronicOff+"; ") || c.Level != 1 {
		t.Fatalf("Report при chronic=off: %+v", c)
	}
	// Слабое событие: только причина выключения.
	s2, clk2 := newStore(t, nil)
	chronicChain(t, s2, clk2, 1)
	if c := s2.Report(k, 21, EvD2Hdr, false, On, Off); c.From != Chronic || c.To != Probation || c.Why != whyChronicOff {
		t.Fatalf("слабое при chronic=off: %+v", c)
	}
}

// TestChronicOffFreesLimit — хронические записи других узлов сети не держат
// лимит отказывающих, когда режим выключен; быстрый путь очищается и Admit
// к узлу без записи.
func TestChronicOffFreesLimit(t *testing.T) {
	s, clk := newStore(t, func(p *Params) {
		p.ChronicQuarantines = 1
		p.MaxRefusing = 2
	})
	helper := keyOf(50)
	for i := 1; i <= 2; i++ {
		served(s, helper, 1)
		clk.Add(10 * time.Second)
		if c := quarantine(t, s, clk, i); c.To != Chronic {
			t.Fatalf("узел %d: %+v", i, c)
		}
	}
	if s.refusing.Load() != 2 {
		t.Fatalf("refusing %d", s.refusing.Load())
	}
	// Admit к узлу без записи в той же сети — снимает хронических сети.
	if d := s.Admit(keyOf(9), namesOf(9), 1, On, Off); d.Action != Allow {
		t.Fatalf("Admit: %+v", d)
	}
	if s.refusing.Load() != 0 {
		t.Fatalf("быстрый путь не очищен: %d", s.refusing.Load())
	}
	// Снова хронические — и карантин третьего с chronic=off: лимит не мешает.
	s, clk = newStore(t, func(p *Params) {
		p.ChronicQuarantines = 1
		p.MaxRefusing = 2
	})
	for i := 1; i <= 2; i++ {
		served(s, helper, 1)
		clk.Add(10 * time.Second)
		quarantine(t, s, clk, i)
	}
	served(s, helper, 1)
	clk.Add(10 * time.Second)
	k := keyOf(3)
	s.Seen(k, videoHost(3), 3001)
	s.Report(k, 3001, EvD2None, false, On, Off)
	clk.Add(time.Second)
	c := s.Report(k, 3002, EvD2None, false, On, Off)
	if c.To != Quarantined || c.Veto != "" {
		t.Fatalf("карантин при chronic=off: %+v", c)
	}
	if _, q, ch := s.Counts(tNet); q != 1 || ch != 0 {
		t.Fatalf("Counts: q=%d chronic=%d", q, ch)
	}
}

// TestChronicProbeBreakerNeutral — провал пробы хронического при сработавшем
// предохранителе сети нейтрален: без повышения уровня, проба взводится заново.
func TestChronicProbeBreakerNeutral(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	expire(s, clk, k)
	if d := admit(s, 1, 500); d.Action != Probe {
		t.Fatalf("проба: %+v", d)
	}
	for i := 2; i <= 4; i++ {
		hard(s, keyOf(i), uint64(i))
	}
	c := hard(s, k, 500) // четвёртый IP — предохранитель
	if s.Stats().NodeBreaker != 1 {
		t.Fatal("предохранитель не сработал")
	}
	if c.From != ChronicProbe || c.To != ChronicProbe || c.Level != 1 || c.Persist || !strings.Contains(c.Why, "нейтрально") {
		t.Fatalf("проба при предохранителе: %+v", c)
	}
	if st := s.Stats(); st.NodeProbeFail != 0 || st.NodeChronic != 1 {
		t.Fatalf("Stats: %+v", st)
	}
	if d := admit(s, 1, 501); d.Action != Allow || d.Reason != "предохранитель сети" {
		t.Fatalf("при предохранителе: %+v", d)
	}
	clk.Add(2*time.Minute + time.Second)
	if d := admit(s, 1, 502); d.Action != Probe {
		t.Fatalf("после предохранителя новая проба: %+v", d)
	}
	if c := hard(s, k, 502); c.To != Chronic || c.Level != 2 {
		t.Fatalf("проба без предохранителя: %+v", c)
	}
}

// TestLimitRefreshesStale — лениво истёкшие карантины других узлов не дают
// вето «лимит»: перед вето записи сети продвигаются по времени.
func TestLimitRefreshesStale(t *testing.T) {
	s, clk := newStore(t, func(p *Params) { p.MaxRefusing = 2 })
	for i := 1; i <= 2; i++ {
		if c := quarantine(t, s, clk, i); c.To != Quarantined {
			t.Fatalf("узел %d: %+v", i, c)
		}
	}
	clk.Add(5 * time.Minute) // карантин 30 с + испытание 2 мин истекли, но не тронуты
	s.mu.Lock()
	stale := s.nets[tNet].refusing
	s.mu.Unlock()
	if stale != 2 {
		t.Fatalf("ожидался устаревший счётчик: %d", stale)
	}
	if c := quarantine(t, s, clk, 3); c.To != Quarantined || c.Veto != "" {
		t.Fatalf("третий: %+v", c)
	}
	s.mu.Lock()
	n := s.nets[tNet].refusing
	s.mu.Unlock()
	if n != 1 || s.refusing.Load() != 1 || s.Stats().NodeOverCap != 0 {
		t.Fatalf("refusing %d/%d, overCap %d", n, s.refusing.Load(), s.Stats().NodeOverCap)
	}
}

// TestOverCapNotPerSyn — NodeOverCap не растёт на каждый SYN к записи сверх лимита.
func TestOverCapNotPerSyn(t *testing.T) {
	s, clk := newStore(t, nil)
	k := keyOf(1)
	chronicChain(t, s, clk, 1)
	quarantine(t, s, clk, 2) // кто-то отказывает: Admit идёт медленным путём
	s.mu.Lock()
	e := s.m[k]
	s.account(e, -1)
	e.overCap = true
	s.mu.Unlock()
	for i := range 5 {
		if d := admit(s, 1, uint64(10+i)); d.Action != Allow || d.Reason != "сверх лимита сети" {
			t.Fatalf("сверх лимита: %+v", d)
		}
	}
	if n := s.Stats().NodeOverCap; n != 0 {
		t.Fatalf("NodeOverCap %d", n)
	}
}

func TestNextConn(t *testing.T) {
	s1, _ := newStore(t, nil)
	s2, _ := newStore(t, nil)
	seen := map[uint64]bool{}
	for range 100 {
		for _, s := range []*Store{s1, s2} {
			c := s.NextConn()
			if c == 0 || seen[c] {
				t.Fatalf("номер %d повторён или 0", c)
			}
			seen[c] = true
		}
	}
}

// Кластер кэш-узлов (одна /24): когда двое соседей в карантине, а сеть после
// их смерти отдавала данные (плеер ушёл на живые узлы), третьему хватает одной
// жёсткой смерти; узлу из другой подсети — по-прежнему двух. Пока сеть после
// смертей ничего не отдала (общий обрыв), правило не действует.
func TestClusterSickQuarantinesNeighbourFast(t *testing.T) {
	s, clk := newStore(t, func(p *Params) { p.QTTL[0] = time.Hour }) // соседи в карантине весь тест
	conn := uint64(1)
	kill := func(k Key, host string) {
		t.Helper()
		s.Seen(k, host, conn)
		hard(s, k, conn)
		conn++
		clk.Add(time.Second)
		if c := hard(s, k, conn); c.To != Quarantined {
			t.Fatalf("%v: %+v", k.IP, c)
		}
		conn++
	}
	first := func(k Key, host string) Change {
		t.Helper()
		s.Seen(k, host, conn)
		c := hard(s, k, conn)
		conn++
		return c
	}
	kill(keyOf(1), videoHost(1))
	kill(keyOf(2), videoHost(2))
	if c := first(keyOf(3), videoHost(3)); c.To != Suspect {
		t.Fatalf("nothing served since the deaths (network-wide stall) → ordinary rule: %+v", c)
	}
	live := Key{Net: tNet, IP: netip.MustParseAddr("142.250.1.1")}
	serve := func(s *Store, clk *fakeClock) {
		clk.Add(100 * time.Millisecond)
		s.Seen(live, "rr1---sn-live.googlevideo.com", conn)
		served(s, live, conn) // плеер ушёл на живой узел
		conn++
	}
	serve(s, clk)
	if c := first(keyOf(4), videoHost(4)); c.To != Quarantined || !strings.Contains(c.Why, "соседи по подсети") {
		t.Fatalf("neighbour in a sick cluster → quarantine on first death: %+v", c)
	}
	if c := first(Key{Net: tNet, IP: netip.MustParseAddr("142.250.2.1")}, "rr1---sn-other.googlevideo.com"); c.To != Suspect {
		t.Fatalf("other subnet keeps the 2-death rule: %+v", c)
	}
	// Сеть замолчала уже после карантина соседей (общий обрыв): правило
	// выключается — данных не было дольше SuspectWindow.
	serve(s, clk)             // после последней смерти соседей данные были…
	clk.Add(31 * time.Second) // …но уже давно
	if c := first(keyOf(5), videoHost(5)); c.To != Suspect {
		t.Fatalf("stall after the cluster died → ordinary rule: %+v", c)
	}

	// IPv6: кластер — /64; соседняя /64 той же /48 — другой кластер.
	v6 := func(s string) Key { return Key{Net: tNet, IP: netip.MustParseAddr(s)} }
	kill(v6("2a00:1450:4010:c05::a"), "rr1---sn-v6a.googlevideo.com")
	kill(v6("2a00:1450:4010:c05::b"), "rr2---sn-v6a.googlevideo.com")
	serve(s, clk)
	if c := first(v6("2a00:1450:4010:c06::c"), "rr3---sn-v6b.googlevideo.com"); c.To != Suspect {
		t.Fatalf("another /64 of the same /48 is not the cluster: %+v", c)
	}
	if c := first(v6("2a00:1450:4010:c05::d"), "rr4---sn-v6a.googlevideo.com"); c.To != Quarantined {
		t.Fatalf("same /64 → cluster rule: %+v", c)
	}

	// Выключено — правило не действует.
	s2, clk2 := newStore(t, func(p *Params) { p.ClusterSick = -1 })
	for i := 1; i <= 2; i++ {
		k := keyOf(i)
		s2.Seen(k, videoHost(i), uint64(10*i))
		hard(s2, k, uint64(10*i))
		hard(s2, k, uint64(10*i+1))
	}
	serve(s2, clk2)
	if c := hard(s2, keyOf(3), 99); c.To != Suspect {
		t.Fatalf("ClusterSick<0 (выкл.): %+v", c)
	}
}
