package tunnel

import (
	"strings"
	"testing"
	"time"
)

type fbClock struct{ t time.Time }

func (c *fbClock) now() time.Time      { return c.t }
func (c *fbClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newFB() (*autoFallback, *fbClock) {
	c := &fbClock{t: time.Unix(1_800_000_000, 0)}
	return newAutoFallback(c.now), c
}
func video(net string) fbKey { return fbKey{Net: net, Service: "youtube", Group: "video"} }

// Одна неудача — случайность (узел, DPI на миг): группа не переключается.
// Две с разных адресов за минуту — переключается; новые соединения через сервер.
func TestFallbackActivates(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	if ev := a.Fail(k, "1.1.1.1", "рукопожатие"); ev.Activated {
		t.Fatal("one failure must not switch the group")
	}
	if via, _ := a.Route(k); via != "" {
		t.Fatal("route after one failure must stay bypass")
	}
	if !a.Risky(k) {
		t.Fatal("after a failure new connections should pre-open the server path")
	}
	c.add(10 * time.Second)
	ev := a.Fail(k, "2.2.2.2", "зависание")
	if !ev.Activated || ev.TTL != 2*time.Minute || !strings.Contains(ev.Reason, "2 неудач") {
		t.Fatalf("event %+v", ev)
	}
	via, probe := a.Route(k)
	if via == "" || probe || !strings.Contains(via, "через сервер ещё 2m0s") {
		t.Fatalf("route %q probe=%v", via, probe)
	}
	if a.Active() != 1 {
		t.Fatal("active count")
	}
	// Другая сеть — своя история: там обход сначала.
	if via, _ := a.Route(video("cell:2")); via != "" {
		t.Fatal("other network must start with bypass")
	}
}

func TestFallbackSameNodeNeedsThree(t *testing.T) {
	a, _ := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "зависание")
	if a.Fail(k, "1.1.1.1", "зависание").Activated {
		t.Fatal("two failures of one node are nodehealth's job, not a group switch")
	}
	if !a.Fail(k, "1.1.1.1", "зависание").Activated {
		t.Fatal("three failures within the window switch the group")
	}
}

func TestFallbackWindow(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "рукопожатие")
	c.add(61 * time.Second)
	if a.Fail(k, "2.2.2.2", "рукопожатие").Activated {
		t.Fatal("failures more than a minute apart must not add up")
	}
}

// По сроку — одна проба обхода; пока она идёт, остальные — через сервер.
// Неудачная проба — снова сервер, срок дольше; удачная — прямой путь.
func TestFallbackProbeAndBackoff(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "рукопожатие")
	a.Fail(k, "2.2.2.2", "рукопожатие")
	c.add(2*time.Minute + time.Second)
	if via, probe := a.Route(k); via != "" || !probe {
		t.Fatalf("after TTL one connection probes bypass: via=%q probe=%v", via, probe)
	}
	if via, probe := a.Route(k); via == "" || probe {
		t.Fatal("while the probe runs, others go via server")
	}
	ev := a.Fail(k, "3.3.3.3", "зависание")
	if !ev.Activated || ev.TTL != 5*time.Minute {
		t.Fatalf("failed probe → next step 5m, got %+v", ev)
	}
	c.add(5*time.Minute + time.Second)
	a.Route(k) // проба
	if ev := a.Fail(k, "4.4.4.4", "рукопожатие"); ev.TTL != 10*time.Minute {
		t.Fatalf("third step 10m, got %+v", ev)
	}
	c.add(10*time.Minute + time.Second)
	a.Route(k) // проба
	if ev := a.Fail(k, "5.5.5.5", "рукопожатие"); ev.TTL != 10*time.Minute {
		t.Fatalf("capped at 10m, got %+v", ev)
	}
	c.add(10*time.Minute + time.Second)
	a.Route(k)
	if ev := a.Success(k); !ev.Restored {
		t.Fatal("confirmed probe restores bypass")
	}
	if via, probe := a.Route(k); via != "" || probe {
		t.Fatal("after restore: bypass, no probe")
	}
	// И история с нуля: снова нужно две неудачи, срок снова 2 минуты.
	a.Fail(k, "1.1.1.1", "рукопожатие")
	if ev := a.Fail(k, "2.2.2.2", "рукопожатие"); ev.TTL != 2*time.Minute {
		t.Fatalf("backoff must reset after success, got %+v", ev)
	}
}

// Проба, о которой никто не отчитался (приложение закрыло соединение рано),
// не блокирует перепроверку навсегда.
func TestFallbackProbeTimeout(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "x")
	a.Fail(k, "2.2.2.2", "x")
	c.add(2*time.Minute + time.Second)
	a.Route(k)
	c.add(31 * time.Second)
	if _, probe := a.Route(k); !probe {
		t.Fatal("stale probe → a new one")
	}
}

// Подтверждение от соединения, открытого до перехода, не отменяет переход в
// пределах срока; после срока QUIC/первое решение снова пробуют обход.
func TestFallbackHoldsDuringTTL(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "x")
	a.Fail(k, "2.2.2.2", "x")
	if ev := a.Success(k); ev.Restored {
		t.Fatal("confirm within TTL (pre-activation connection) must not restore")
	}
	if a.Peek(k) == "" {
		t.Fatal("within TTL Peek says via server")
	}
	c.add(2*time.Minute + time.Second)
	if a.Peek(k) != "" {
		t.Fatal("after TTL Peek must not keep the group on the server (QUIC would block the probe)")
	}
	a.Route(k) // проба
	if ev := a.Success(k); !ev.Restored {
		t.Fatal("probe confirm restores")
	}
}

func TestFallbackSuccessClearsFailures(t *testing.T) {
	a, _ := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "x")
	if ev := a.Success(k); ev.Restored {
		t.Fatal("not active — nothing to restore")
	}
	if a.Fail(k, "2.2.2.2", "x").Activated {
		t.Fatal("success must clear the earlier failure")
	}
	if a.Risky(video("wifi:1")) == false {
		t.Fatal("a fresh failure is risky")
	}
}

func TestFallbackForget(t *testing.T) {
	a, _ := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "x")
	a.Fail(k, "2.2.2.2", "x")
	if n := a.Forget(); n != 1 {
		t.Fatalf("forgot %d active", n)
	}
	if via, _ := a.Route(k); via != "" || a.Risky(k) {
		t.Fatal("after Forget everything starts with bypass")
	}
}
