package tunnel

import (
	"slices"
	"testing"
	"time"
)

func TestBypassHealth(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	b := newBypassHealth()
	b.now = func() time.Time { return now }
	video := bhKey{Net: "wifi:a", Service: "youtube", Group: "video"}
	api := bhKey{Net: "wifi:a", Service: "youtube", Group: "api"}
	fail := func(k bhKey, n int) {
		for range n {
			b.fail(k, "YouTube", "x")
		}
	}

	// Две неудачи — ещё не вердикт.
	fail(video, 1)
	now = now.Add(10 * time.Second)
	fail(video, 1)
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("после 2 неудач: %v", d)
	}
	// Неудачи вне окна не копятся: третья через минуту — снова две в окне.
	now = now.Add(bhWindow)
	fail(video, 1)
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("старые неудачи вне окна: %v", d)
	}
	now = now.Add(5 * time.Second)
	fail(video, 1)
	now = now.Add(5 * time.Second)
	fail(video, 1)
	fail(api, 1)
	if d := b.Down("wifi:a"); !slices.Equal(d, []string{"YouTube·video"}) {
		t.Fatalf("3 неудачи за окно: %v", d)
	}
	// Другая сеть вердикт не видит.
	if d := b.Down("cell:b"); len(d) != 0 {
		t.Fatalf("другая сеть: %v", d)
	}
	// Подтверждение данными снимает вердикт.
	b.ok(video)
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("после подтверждения: %v", d)
	}
	// Частичная блокировка: при свежем подтверждении неудачи ошибку не дают.
	now = now.Add(time.Minute)
	fail(video, 5)
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("неудачи при свежем подтверждении: %v", d)
	}
	// Подтверждение устарело — вердикт.
	now = now.Add(bhOKGrace)
	fail(video, 3)
	if d := b.Down("wifi:a"); len(d) != 1 {
		t.Fatalf("подтверждение устарело, вердикта нет: %v", d)
	}
	// Без новых неудач вердикт устаревает.
	now = now.Add(bhStale + time.Second)
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("устаревший вердикт: %v", d)
	}
}
