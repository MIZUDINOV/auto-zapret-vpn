package nodehealth

import (
	"testing"
	"time"
)

// Peek — уровень узла без событий: ни отказов, ни счётчиков; срок и исключения видны.
func TestPeek(t *testing.T) {
	s, clk := newStore(t, nil)
	if v := s.Peek(keyOf(1)); v.Known || v.State != Healthy {
		t.Fatalf("нет записи: %+v", v)
	}
	k := keyOf(1)
	s.Seen(k, videoHost(1), 1)
	hard(s, k, 1)
	if v := s.Peek(k); !v.Known || v.State != Suspect || v.Left <= 0 {
		t.Fatalf("подозрение: %+v", v)
	}
	clk.Add(time.Second)
	hard(s, k, 2)
	before := s.Stats()
	v := s.Peek(k)
	if v.State != Quarantined || v.Left != 30*time.Second || v.Exempt || v.Active || v.OverCap {
		t.Fatalf("карантин: %+v", v)
	}
	if after := s.Stats(); after != before {
		t.Fatalf("Peek меняет счётчики: %+v → %+v", before, after)
	}
	s.SetExempt([]string{videoIP(1).String()})
	if v := s.Peek(k); !v.Exempt {
		t.Fatalf("исключение: %+v", v)
	}
	s.SetExempt(nil)
	expire(s, clk, k) // карантин истёк — испытание (лениво, при чтении)
	if v := s.Peek(k); v.State != Probation {
		t.Fatalf("испытание: %+v", v)
	}
	served(s, k, 3)
	if v := s.Peek(k); v.State != Healthy || !v.Active {
		t.Fatalf("после данных: %+v", v)
	}
}
