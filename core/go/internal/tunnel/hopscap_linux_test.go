//go:build linux

package tunnel

import (
	"net/netip"
	"testing"

	"dev.zvpn/core/internal/bypass"
)

// Утечка подделки задаёт потолок хопов подсети: догадка по соседу с более
// длинным путём больше не повторяет утечку.
func TestHopsCapAfterLeak(t *testing.T) {
	tn := &Tunnel{hs: NewHopStore()}
	dst := netip.MustParseAddrPort("57.144.244.192:443")
	near := netip.MustParseAddrPort("57.144.222.3:443")
	k, kn := hopsKey("wifi:a", dst), hopsKey("wifi:a", near)
	if k == kn || k != "wifi:a|57.144.244.0/24" {
		t.Fatalf("ключ: %q", k)
	}
	if h := tn.capHops(k, 17); h != 17 {
		t.Fatalf("без утечки потолка нет: %d", h)
	}
	tn.hs.cache[k] = &hopEntry{done: make(chan struct{}), hops: 15}
	tn.forgetHops("wifi:a", dst, 17)
	if _, ok := tn.hs.cache[k]; ok {
		t.Fatal("замер подсети после утечки не забыт")
	}
	if h := tn.capHops(k, 17); h != 16 {
		t.Fatalf("потолок после утечки с 17: %d", h)
	}
	if h := tn.capHops(k, 15); h != 15 {
		t.Fatalf("замер ниже потолка не трогаем: %d", h)
	}
	tn.forgetHops("wifi:a", dst, 16)
	if h := tn.capHops(k, 17); h != 15 {
		t.Fatalf("вторая утечка снижает потолок: %d", h)
	}
	tn.forgetHops("wifi:a", dst, 20) // утечка с бо́льшим числом потолок не поднимает
	if h := tn.capHops(k, 17); h != 15 {
		t.Fatalf("потолок поднялся: %d", h)
	}
	if h := tn.capHops(kn, 17); h != 17 {
		t.Fatalf("соседняя подсеть без утечки: %d", h)
	}
	tn.forgetHops("wifi:a", near, 0) // хопы не понадобились — потолка нет
	if h := tn.capHops(kn, 17); h != 17 {
		t.Fatalf("потолок без числа хопов: %d", h)
	}
}

func TestOnlyLeaks(t *testing.T) {
	a := func(o ...bypass.Outcome) []bypass.Attempt {
		var as []bypass.Attempt
		for _, x := range o {
			as = append(as, bypass.Attempt{Outcome: x})
		}
		return as
	}
	for _, c := range []struct {
		as   []bypass.Attempt
		want bool
	}{
		{a(bypass.FailFakeLeak), true},
		{a(bypass.NotApplicable, bypass.FailFakeLeak), true},
		{a(bypass.FailFakeLeak, bypass.OutOfBudget), false},
		{a(bypass.FailFakeLeak, bypass.FailUnacked), false},
		{a(bypass.NotApplicable), false},
		{nil, false},
	} {
		if got := onlyLeaks(c.as); got != c.want {
			t.Errorf("%v: %v, ожидалось %v", c.as, got, c.want)
		}
	}
}

// Догадка по соседней подсети /16 — с запасом в 2 хопа (не меньше 2).
func TestHopsFallbackSafe(t *testing.T) {
	tn := &Tunnel{hs: NewHopStore()}
	done := make(chan struct{})
	close(done)
	dst := netip.MustParseAddrPort("57.144.244.192:443")
	if h := tn.hopsFallbackSafe("cell:x", dst); h != 0 {
		t.Fatalf("без замеров догадки нет: %d", h)
	}
	tn.hs.cache["cell:x|57.144.222.0/24"] = &hopEntry{done: done, hops: 17}
	if h := tn.hopsFallbackSafe("cell:x", dst); h != 15 {
		t.Fatalf("сосед 17 → догадка %d, ожидалось 15", h)
	}
	tn.hs.cache["cell:x|57.144.222.0/24"].hops = 3
	if h := tn.hopsFallbackSafe("cell:x", dst); h != 2 {
		t.Fatalf("малый сосед → %d, ожидалось 2", h)
	}
	if h := tn.hopsFallbackSafe("wifi:y", dst); h != 0 {
		t.Fatalf("замер другой сети не годится: %d", h)
	}
}
