package tunnel

import (
	"strings"
	"testing"
	"time"
)

func tlsRec(n int) []byte {
	b := make([]byte, 5+n)
	b[0], b[1], b[2], b[3], b[4] = 0x17, 3, 3, byte(n>>8), byte(n)
	return b
}

func TestFlowTimeline(t *testing.T) {
	t0 := time.Unix(1000, 0)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	tl := newFlowTimeline(t0)
	tl.up(600, at(10))              // ClientHello — запрос №1 (рукопожатие)
	tl.down(tlsRec(4000), at(100))  // ServerHello и сертификаты
	tl.up(80, at(110))              // Finished — мелкий всплеск
	tl.up(5000, at(115))            // запрос (в том же всплеске)
	tl.down(tlsRec(250), at(200))   // билет
	tl.down(tlsRec(16000), at(900)) // данные
	tl.up(40, at(950))              // WINDOW_UPDATE — не запрос
	tl.down(tlsRec(16000), at(1000))
	tl.down(tlsRec(19), at(4500)) // close_notify
	s := tl.Summary(at(4600))
	for _, want := range []string{"↓ с +100 по +4500 мс", "тишина до конца 100 мс", "макс. пауза 3500 мс",
		"запросов 2:", "+10 ↑600 Б→данные 90 мс", "+110 ↑5.0 КБ→данные 790 мс", "записей TLS 5, последние 250,16000,16000,19"} {
		if !strings.Contains(s, want) {
			t.Errorf("нет %q в %q", want, s)
		}
	}
}

func TestFlowTimelineNoResponse(t *testing.T) {
	t0 := time.Unix(1000, 0)
	tl := newFlowTimeline(t0)
	tl.up(11000, t0.Add(300*time.Millisecond))
	s := tl.Summary(t0.Add(4500 * time.Millisecond))
	if !strings.Contains(s, "вниз ничего за 4500 мс") || !strings.Contains(s, "нет ответа") {
		t.Fatal(s)
	}
}

func TestFlowTimelineManyRequests(t *testing.T) {
	t0 := time.Unix(1000, 0)
	tl := newFlowTimeline(t0)
	for i := 0; i < 10; i++ {
		tl.up(500, t0.Add(time.Duration(i)*time.Second))
		tl.down(tlsRec(2000), t0.Add(time.Duration(i)*time.Second+50*time.Millisecond))
	}
	s := tl.Summary(t0.Add(11 * time.Second))
	if !strings.Contains(s, "запросов 10:") || !strings.Contains(s, " …") || !strings.Contains(s, "+9000 ") ||
		strings.Contains(s, "+5000 ") {
		t.Fatal(s)
	}
}

func TestRespStarted(t *testing.T) {
	if respStarted(true, 6<<10, 0, true) {
		t.Error("служебные записи узла видео — не ответ")
	}
	if !respStarted(true, 3<<10, 1, true) || !respStarted(true, 20<<10, 0, true) {
		t.Error("запись с данными или 16 КБ — ответ")
	}
	if !respStarted(false, 2<<10, 0, true) || !respStarted(true, 2<<10, 0, false) {
		t.Error("прочие узлы и не-TLS — по 1 КБ")
	}
}

func TestD2From(t *testing.T) {
	if d := d2From(nil, d2Min); d != d2Max {
		t.Fatalf("без замеров %v", d)
	}
	r := &ttfbRing{}
	for i := 0; i < 20; i++ {
		r.add(300 * time.Millisecond)
	}
	if d := d2From(r, d2Min); d != d2Min {
		t.Fatalf("быстрые ответы → нижний предел, а не %v", d)
	}
	_ = r
	for i := 0; i < 64; i++ {
		r.add(1300 * time.Millisecond)
	}
	if d := d2From(r, d2Min); d != 1725*time.Millisecond {
		t.Fatalf("1300 мс × 1,25 + 100 мс = 1725 мс, а не %v", d)
	}
	for i := 0; i < 64; i++ {
		r.add(1900 * time.Millisecond)
	}
	if d := d2From(r, d2Min); d != d2Max {
		t.Fatalf("очень медленные ответы → верхний предел, а не %v", d)
	}
	r = &ttfbRing{}
	for i := 0; i < 20; i++ {
		r.add(1000 * time.Millisecond)
	}
	if d := d2From(r, d2Min); d != 1350*time.Millisecond {
		t.Fatalf("1000 мс × 1,25 + 100 мс = 1350 мс, а не %v", d)
	}
}

func TestFlowTimelineControlOnly(t *testing.T) {
	t0 := time.Unix(1000, 0)
	tl := newFlowTimeline(t0)
	tl.up(5000, t0.Add(100*time.Millisecond))
	tl.down(tlsRec(250), t0.Add(160*time.Millisecond)) // билет — не данные
	tl.down(tlsRec(40), t0.Add(170*time.Millisecond))
	s := tl.Summary(t0.Add(4500 * time.Millisecond))
	if !strings.Contains(s, "байт 60 мс, данных нет") || !strings.Contains(s, "тишина до конца 4330 мс") {
		t.Fatal(s)
	}
}

func TestD2FromVideoFloor(t *testing.T) {
	r := &ttfbRing{}
	for i := 0; i < 20; i++ {
		r.add(200 * time.Millisecond)
	}
	if d := d2From(r, d2MinVideo); d != d2MinVideo {
		t.Fatalf("видео не ниже %v, а не %v", d2MinVideo, d)
	}
}
