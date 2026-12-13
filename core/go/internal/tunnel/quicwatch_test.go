package tunnel

import (
	"testing"
	"time"
)

func TestQUICSilent(t *testing.T) {
	t0 := time.Unix(1000, 0)
	ms := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Millisecond) }
	cases := []struct {
		name string
		s    quicState
		now  time.Time
		want bool
	}{
		{"рано", quicState{Start: t0, QUICInitial: true, UpPkts: 5, LastUp: ms(300)}, ms(300), false},
		{"нет ответа", quicState{Start: t0, QUICInitial: true, UpPkts: 5, DownPkts: 1, DownBytes: 40, LastUp: ms(450), LastDown: ms(100)}, ms(600), true},
		{"ответ есть", quicState{Start: t0, QUICInitial: true, UpPkts: 5, DownPkts: 4, DownBytes: 5000, LastUp: ms(450), LastDown: ms(480)}, ms(600), false},
		{"встало после начала", quicState{Start: t0, QUICInitial: true, UpPkts: 3, DownPkts: 2, DownBytes: 1500, LastUp: ms(1900), LastDown: ms(200)}, ms(2000), true},
		{"тишина, но приложение тоже молчит", quicState{Start: t0, QUICInitial: true, UpPkts: 3, DownPkts: 2, DownBytes: 1500, LastUp: ms(100), LastDown: ms(200)}, ms(5000), false},
		{"много данных — не блок", quicState{Start: t0, QUICInitial: true, UpPkts: 3, DownPkts: 30, DownBytes: 40000, LastUp: ms(1900), LastDown: ms(200)}, ms(2000), false},
		{"одна датаграмма — не блок", quicState{Start: t0, QUICInitial: true, UpPkts: 1, LastUp: t0}, ms(1600), false},
		{"не QUIC (WebRTC на 443)", quicState{Start: t0, QUICInitial: false, UpPkts: 50, LastUp: ms(900)}, ms(1000), false},
		{"ещё ничего не слало", quicState{}, ms(5000), false},
	}
	for _, c := range cases {
		if got, why := quicSilent(c.s, c.now); got != c.want {
			t.Errorf("%s: got %v (%s)", c.name, got, why)
		}
	}
}

func TestQUICFrozen(t *testing.T) {
	t0 := time.Unix(1000, 0)
	s := quicState{Start: t0, QUICInitial: true, UpPkts: 10, DownPkts: 8, DownBytes: 10 << 10,
		LastDown: t0.Add(300 * time.Millisecond), LastUp: t0.Add(2 * time.Second)}
	if bad, _ := quicFrozen(s, t0.Add(2200*time.Millisecond)); !bad {
		t.Fatal("frozen not detected")
	}
	s.DownBytes = 2 << 20 // данные шли — не заморозка
	if bad, _ := quicFrozen(s, t0.Add(2200*time.Millisecond)); bad {
		t.Fatal("false positive on data")
	}
	s.DownBytes = 10 << 10
	s.LastUp = t0.Add(200 * time.Millisecond) // приложение замолчало само
	if bad, _ := quicFrozen(s, t0.Add(2200*time.Millisecond)); bad {
		t.Fatal("false positive on idle")
	}
}
