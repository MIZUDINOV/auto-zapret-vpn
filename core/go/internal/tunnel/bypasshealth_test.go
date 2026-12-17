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

	// Две неудачи — ещё не вердикт.
	b.fail(video, "YouTube", "x")
	now = now.Add(10 * time.Second)
	b.fail(video, "YouTube", "x")
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("после 2 неудач: %v", d)
	}
	// Неудачи вне окна не копятся: третья через минуту — снова две в окне.
	now = now.Add(bhWindow)
	b.fail(video, "YouTube", "x")
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("старые неудачи вне окна: %v", d)
	}
	now = now.Add(5 * time.Second)
	b.fail(video, "YouTube", "x")
	now = now.Add(5 * time.Second)
	b.fail(video, "YouTube", "x")
	b.fail(api, "YouTube", "x")
	if d := b.Down("wifi:a"); !slices.Equal(d, []string{"YouTube·video"}) {
		t.Fatalf("3 неудачи за окно: %v", d)
	}
	// Другая сеть вердикт не видит.
	if d := b.Down("cell:b"); len(d) != 0 {
		t.Fatalf("другая сеть: %v", d)
	}
	// Подтверждение данными снимает вердикт и счёт неудач.
	b.ok(video)
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("после подтверждения: %v", d)
	}
	b.fail(video, "YouTube", "x")
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("счёт после подтверждения не сброшен: %v", d)
	}
	// Без новых неудач вердикт устаревает.
	for range 2 {
		b.fail(video, "YouTube", "x")
	}
	if d := b.Down("wifi:a"); len(d) != 1 {
		t.Fatalf("вердикт не восстановлен: %v", d)
	}
	now = now.Add(bhStale + time.Second)
	if d := b.Down("wifi:a"); len(d) != 0 {
		t.Fatalf("устаревший вердикт: %v", d)
	}
}
