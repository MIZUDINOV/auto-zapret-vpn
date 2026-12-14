package nodehealth

import (
	"testing"
	"time"
)

// BenchmarkAdmitFast — горячий путь: ни одного отказывающего узла (план: <10 нс, 0 аллокаций).
func BenchmarkAdmitFast(b *testing.B) {
	s := New("", DefaultParams(), newFakeClock())
	k, names := keyOf(1), namesOf(1)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if d := s.Admit(k, names, uint64(i), On, On); d.Action != Allow {
			b.Fatal(d)
		}
	}
}

// BenchmarkAdmitSlowMiss — в сети есть карантин, но SYN к другому узлу.
func BenchmarkAdmitSlowMiss(b *testing.B) {
	p := DefaultParams()
	p.QTTL[0] = 1000 * time.Hour
	clk := newFakeClock()
	s := New("", p, clk)
	k1 := keyOf(1)
	s.Seen(k1, videoHost(1), 1)
	hard(s, k1, 1)
	hard(s, k1, 2)
	k, names := keyOf(2), namesOf(2)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s.Admit(k, names, uint64(i), On, On)
	}
}

func BenchmarkReportServed(b *testing.B) {
	s := New("", DefaultParams(), newFakeClock())
	k := keyOf(1)
	s.Seen(k, videoHost(1), 1)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s.Report(k, uint64(i), EvServed, false, On, On)
	}
}

func TestAdmitFastNoAlloc(t *testing.T) {
	s := New("", DefaultParams(), newFakeClock())
	k, names := keyOf(1), namesOf(1)
	if a := testing.AllocsPerRun(1000, func() { s.Admit(k, names, 1, On, On) }); a != 0 {
		t.Fatalf("Admit аллоцирует: %v", a)
	}
}
