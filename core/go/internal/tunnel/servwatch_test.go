package tunnel

import (
	"testing"
	"time"
)

func TestServerWatch(t *testing.T) {
	var w serverWatch
	t0 := time.Unix(1_800_000_000, 0)
	w.observeUp(1500, t0) // ClientHello — до рукопожатия не запрос
	w.observeDown(5000)   // ServerHello и сертификаты
	w.observeUp(80, t0)   // Finished — служебное
	if w.dead(t0.Add(time.Hour), time.Second) {
		t.Fatal("no request yet")
	}
	w.observeUp(3000, t0.Add(time.Second)) // запрос видео
	if w.dead(t0.Add(3*time.Second), 2500*time.Millisecond) {
		t.Fatal("2 s without answer is not dead yet")
	}
	if !w.dead(t0.Add(4*time.Second), 2500*time.Millisecond) {
		t.Fatal("3 s without answer → dead")
	}
	w.observeDown(100) // ответ пошёл
	if w.dead(t0.Add(time.Hour), time.Second) {
		t.Fatal("answered")
	}
}
