package tunnel

import (
	"path/filepath"
	"testing"
	"time"
)

// Переход переживает перезапуск: группа и связанные с ней — снова через сервер.
func TestFallbackPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "autofallback.json")
	a := NewFallbackMemory(path)
	k := video("wifi:1")
	api := fbKey{Net: "wifi:1", Service: "youtube", Group: "api"}
	a.Fail(k, "1.1.1.0/24", "x", true)
	if !a.Fail(k, "2.2.2.0/24", "x", true).Activated {
		t.Fatal("activation")
	}
	a.Link(k, []fbKey{api})
	a.ServerDead(fbNodeKey{Net: "wifi:1", IP: "46.16.230.0/24"})
	a.ServerDead(fbNodeKey{Net: "wifi:1", IP: "46.16.230.0/24"})
	time.Sleep(fbSaveDelay + 300*time.Millisecond)

	b := NewFallbackMemory(path)
	if via, _ := b.Route(k); via == "" {
		t.Fatal("group via server after restart")
	}
	if via, _ := b.Route(api); via == "" {
		t.Fatal("linked group via server after restart")
	}
	if !b.IsServerDead(fbNodeKey{Net: "wifi:1", IP: "46.16.230.0/24"}) {
		t.Fatal("server-dead place restored")
	}
	// Возвращение в сеть: сразу проба обхода, ступень сохраняется.
	if n := b.Recheck("wifi:1"); n != 1 {
		t.Fatalf("recheck %d", n)
	}
	if via, probe := b.Route(k); via != "" || !probe {
		t.Fatalf("after recheck: probe at once, got %q %v", via, probe)
	}
	if ev := b.Fail(k, "3.3.3.0/24", "y", true); ev.TTL != 5*time.Minute {
		t.Fatalf("failed probe after recheck → next step, got %+v", ev)
	}
	if b.Recheck("cell:2") != 0 {
		t.Fatal("other network untouched")
	}
}

// Истёкший недавно переход после перезапуска: первое соединение — проба,
// остальные (и QUIC) пока через сервер; ступень сохранена.
func TestFallbackPersistExpired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "autofallback.json")
	clock := &fbClock{t: time.Now()}
	a := newFallbackMemory(clock.now)
	a.path = path
	k := video("wifi:1")
	a.Fail(k, "1.1.1.0/24", "x", true)
	a.Fail(k, "2.2.2.0/24", "x", true)
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	// «Перезапуск» через 10 минут: срок (2 мин) истёк.
	b := newFallbackMemory(func() time.Time { return clock.t.Add(10 * time.Minute) })
	b.path = path
	if n, err := b.load(); err != nil || n != 1 {
		t.Fatalf("expired entry must load: %d %v", n, err)
	}
	if via, probe := b.Route(k); via != "" || !probe {
		t.Fatalf("first connection probes: %q %v", via, probe)
	}
	if b.Peek(k) == "" {
		t.Fatal("while probing, SYN decisions and QUIC go via server")
	}
	if via, _ := b.Route(k); via == "" {
		t.Fatal("other connections via server during the probe")
	}
	if ev := b.Fail(k, "3.3.3.0/24", "y", true); ev.TTL != 5*time.Minute {
		t.Fatalf("level kept across restart: %+v", ev)
	}
	// Совсем старая запись (больше суток) не загружается.
	c := newFallbackMemory(func() time.Time { return clock.t.Add(fbKeepExpired + time.Hour) })
	c.path = path
	if n, _ := c.load(); n != 0 {
		t.Fatal("day-old memory is forgotten")
	}
}
