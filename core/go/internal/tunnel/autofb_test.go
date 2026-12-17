package tunnel

import (
	"strings"
	"testing"
	"time"
)

type fbClock struct{ t time.Time }

func (c *fbClock) now() time.Time      { return c.t }
func (c *fbClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newFB() (*FallbackMemory, *fbClock) {
	c := &fbClock{t: time.Unix(1_800_000_000, 0)}
	return newFallbackMemory(c.now), c
}
func video(net string) fbKey { return fbKey{Net: net, Service: "youtube", Group: "video"} }

// Одна неудача — случайность (узел, DPI на миг): группа не переключается.
// Две с разных адресов за минуту — переключается; новые соединения через сервер.
func TestFallbackActivates(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	if ev := a.Fail(k, "1.1.1.1", "рукопожатие", false); ev.Activated {
		t.Fatal("one failure must not switch the group")
	}
	if via, _ := a.Route(k); via != "" {
		t.Fatal("route after one failure must stay bypass")
	}
	if !a.Risky(k) {
		t.Fatal("after a failure new connections should pre-open the server path")
	}
	c.add(10 * time.Second)
	ev := a.Fail(k, "2.2.2.2", "зависание", false)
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

// Группа с множеством узлов (видео): неудачи в одном месте (кластер кэш-узлов
// провайдера) группу не переключают — это дело карантина узлов.
func TestFallbackDistinctPlaces(t *testing.T) {
	a, _ := newFB()
	k := video("wifi:1")
	for range 5 {
		if a.Fail(k, "46.16.230.0/24", "D2", true).Activated {
			t.Fatal("one place must not switch a multi-node group")
		}
	}
	if !a.Fail(k, "142.250.1.0/24", "D2", true).Activated {
		t.Fatal("second place switches")
	}
}

func TestFallbackSameNodeNeedsThree(t *testing.T) {
	a, _ := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "зависание", false)
	if a.Fail(k, "1.1.1.1", "зависание", false).Activated {
		t.Fatal("two failures of one node are nodehealth's job, not a group switch")
	}
	if !a.Fail(k, "1.1.1.1", "зависание", false).Activated {
		t.Fatal("three failures within the window switch the group")
	}
}

func TestFallbackWindow(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "рукопожатие", false)
	c.add(61 * time.Second)
	if a.Fail(k, "2.2.2.2", "рукопожатие", false).Activated {
		t.Fatal("failures more than a minute apart must not add up")
	}
}

// По сроку — одна проба обхода; пока она идёт, остальные — через сервер.
// Неудачная проба — снова сервер, срок дольше; удачная — прямой путь.
func TestFallbackProbeAndBackoff(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "рукопожатие", false)
	a.Fail(k, "2.2.2.2", "рукопожатие", false)
	c.add(2*time.Minute + time.Second)
	if via, probe := a.Route(k); via != "" || !probe {
		t.Fatalf("after TTL one connection probes bypass: via=%q probe=%v", via, probe)
	}
	if via, probe := a.Route(k); via == "" || probe {
		t.Fatal("while the probe runs, others go via server")
	}
	ev := a.Fail(k, "3.3.3.3", "зависание", false)
	if !ev.Activated || ev.TTL != 5*time.Minute {
		t.Fatalf("failed probe → next step 5m, got %+v", ev)
	}
	c.add(5*time.Minute + time.Second)
	a.Route(k) // проба
	if ev := a.Fail(k, "4.4.4.4", "рукопожатие", false); ev.TTL != 10*time.Minute {
		t.Fatalf("third step 10m, got %+v", ev)
	}
	c.add(10*time.Minute + time.Second)
	a.Route(k) // проба
	if ev := a.Fail(k, "5.5.5.5", "рукопожатие", false); ev.TTL != 10*time.Minute {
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
	a.Fail(k, "1.1.1.1", "рукопожатие", false)
	if ev := a.Fail(k, "2.2.2.2", "рукопожатие", false); ev.TTL != 2*time.Minute {
		t.Fatalf("backoff must reset after success, got %+v", ev)
	}
}

// Пробу получает только подходящее соединение (для видео — узел раздачи):
// неподходящие после срока идут через сервер и пробу не занимают. Проба,
// закрывшаяся без итога, отпускается сразу (ProbeEnd) — и только своя.
func TestFallbackProbeChoiceAndEnd(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "рукопожатие", false)
	a.Fail(k, "2.2.2.2", "рукопожатие", false)
	c.add(2*time.Minute + time.Second)
	if via, at := a.RouteFor(k, false); via == "" || !at.IsZero() {
		t.Fatalf("unsuitable connection after TTL → via server, no probe: %q %v", via, at)
	}
	via, at := a.RouteFor(k, true)
	if via != "" || at.IsZero() {
		t.Fatalf("suitable connection gets the probe: %q %v", via, at)
	}
	if via, at2 := a.RouteFor(k, true); via == "" || !at2.IsZero() {
		t.Fatal("while the probe runs, others go via server")
	}
	if a.ProbeEnd(k, at.Add(-time.Second)) {
		t.Fatal("a foreign probe mark must not release the probe")
	}
	c.add(time.Second)
	if !a.ProbeEnd(k, at) {
		t.Fatal("inconclusive probe is released")
	}
	if a.ProbeEnd(k, at) {
		t.Fatal("released twice")
	}
	_, at3 := a.RouteFor(k, true)
	if at3.IsZero() || at3.Equal(at) {
		t.Fatal("next suitable connection probes at once, with a new mark")
	}
	// Итог пробы (неудача или успех) уже снял её — ProbeEnd ничего не делает.
	if ev := a.Fail(k, "3.3.3.3", "рукопожатие", false); !ev.Activated || ev.TTL != 5*time.Minute {
		t.Fatalf("failed probe → next step, got %+v", ev)
	}
	if a.ProbeEnd(k, at3) {
		t.Fatal("probe already concluded by Fail")
	}
	// Освобождённая проба ступень не повышает: срок прежний.
	c.add(5*time.Minute + time.Second)
	_, at4 := a.RouteFor(k, true)
	a.ProbeEnd(k, at4)
	_, at5 := a.RouteFor(k, true)
	if ev := a.Fail(k, "4.4.4.4", "рукопожатие", false); ev.TTL != 10*time.Minute || at5.IsZero() {
		t.Fatalf("release does not change the backoff step, got %+v", ev)
	}
}

// Проба, о которой никто не отчитался (приложение закрыло соединение рано),
// не блокирует перепроверку навсегда.
func TestFallbackProbeTimeout(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "x", false)
	a.Fail(k, "2.2.2.2", "x", false)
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
	a.Fail(k, "1.1.1.1", "x", false)
	a.Fail(k, "2.2.2.2", "x", false)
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

// Проба без признаков DPI, но без успеха (не хватило времени) — неудачна.
func TestFallbackWeakFailsProbe(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	if a.Weak(k, "x").Activated {
		t.Fatal("no entry — nothing")
	}
	a.Fail(k, "1.1.1.0/24", "x", true)
	a.Fail(k, "2.2.2.0/24", "x", true)
	if a.Weak(k, "x").Activated {
		t.Fatal("not probing — weak outcome ignored")
	}
	c.add(2*time.Minute + time.Second)
	a.Route(k) // проба
	if ev := a.Weak(k, "не хватило времени"); !ev.Activated || ev.TTL != 5*time.Minute {
		t.Fatalf("weak outcome of the probe fails it: %+v", ev)
	}
}

func TestFallbackSuccessClearsFailures(t *testing.T) {
	a, _ := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "x", false)
	if ev := a.Success(k); ev.Restored {
		t.Fatal("not active — nothing to restore")
	}
	if a.Fail(k, "2.2.2.2", "x", false).Activated {
		t.Fatal("success must clear the earlier failure")
	}
	if a.Risky(video("wifi:1")) == false {
		t.Fatal("a fresh failure is risky")
	}
}

// Узел — через сервер с первой неудачи; повтор вскоре после срока — дольше.
func TestFallbackNode(t *testing.T) {
	a, c := newFB()
	n := fbNodeKey{Net: "wifi:1", IP: "142.250.1.1"}
	ev := a.FailNode(n, "D2: нет ответа")
	if !ev.Activated || ev.TTL != 2*time.Minute || a.NodeVia(n) == "" || a.NodesActive() != 1 {
		t.Fatalf("first node failure → via server: %+v", ev)
	}
	if a.NodeVia(fbNodeKey{Net: "wifi:1", IP: "142.250.1.2"}) != "" {
		t.Fatal("other node stays direct")
	}
	if a.FailNode(n, "D2").Activated {
		t.Fatal("already via server")
	}
	c.add(2*time.Minute + time.Second)
	if a.NodeVia(n) != "" {
		t.Fatal("after TTL the node tries direct again")
	}
	if ev := a.FailNode(n, "D2"); ev.TTL != 5*time.Minute {
		t.Fatalf("repeat soon after → 5m, got %+v", ev)
	}
	c.add(5*time.Minute + fbNodeRepeat + time.Second)
	if ev := a.FailNode(n, "D2"); ev.TTL != 2*time.Minute {
		t.Fatalf("long after → back to 2m, got %+v", ev)
	}
	// Подтверждённый обход на узле после срока сбрасывает ступень.
	a.FailNode(n, "D2")
	c.add(2*time.Minute + time.Second)
	a.NodeOK(n)
	if ev := a.FailNode(n, "D2"); ev.TTL != 2*time.Minute {
		t.Fatalf("after NodeOK the level restarts, got %+v", ev)
	}
}

// Время восстановления: от первой неудачи эпизода до первых данных через
// сервер, один раз на эпизод.
func TestFallbackRecovery(t *testing.T) {
	a, c := newFB()
	k := video("wifi:1")
	if _, _, ok := a.Recovered(k); ok {
		t.Fatal("no episode → nothing to measure")
	}
	syn := c.now()
	c.add(500 * time.Millisecond)
	a.Episode(k, "подключение: timeout", syn) // неудача замечена через 500 мс после SYN
	c.add(300 * time.Millisecond)
	a.Episode(k, "рукопожатие", time.Time{}) // эпизод уже идёт — начало прежнее
	c.add(400 * time.Millisecond)
	d, kind, ok := a.Recovered(k)
	if !ok || d != 1200*time.Millisecond || kind != "подключение: timeout" {
		t.Fatalf("recovery from SYN %s %q %v", d, kind, ok)
	}
	if _, _, ok := a.Recovered(k); ok {
		t.Fatal("measured once per episode")
	}
	a.Episode(k, "зависание", time.Time{})
	c.add(fbEpisodeMax + time.Second)
	if _, _, ok := a.Recovered(k); ok {
		t.Fatal("stale episode is not measured")
	}
}

// Сервис целиком: API идёт через сервер, пока через сервер видео; свою
// пробу API не получает — возврат вслед за видео.
func TestFallbackLinkedGroups(t *testing.T) {
	a, c := newFB()
	v := video("wifi:1")
	api := fbKey{Net: "wifi:1", Service: "youtube", Group: "api"}
	a.Fail(v, "1.1.1.1", "x", false)
	a.Fail(v, "2.2.2.2", "x", false)
	a.Link(v, []fbKey{api, v})
	if via, _ := a.Route(api); via == "" || a.Peek(api) == "" {
		t.Fatal("api follows video via server")
	}
	c.add(2*time.Minute + time.Second)
	if _, probe := a.Route(v); !probe {
		t.Fatal("video probes")
	}
	if via, probe := a.Route(api); via == "" || probe {
		t.Fatal("while video probes, api stays via server and does not probe")
	}
	a.Success(v)
	if via, probe := a.Route(api); via != "" || probe {
		t.Fatalf("video restored → api direct: %q %v", via, probe)
	}
	// Своя активная запись группы важнее связи.
	a.Fail(api, "3.3.3.3", "x", false)
	a.Fail(api, "4.4.4.4", "x", false)
	if via, _ := a.Route(api); via == "" {
		t.Fatal("own fallback")
	}
}

func TestFallbackServerDead(t *testing.T) {
	a, c := newFB()
	p := fbNodeKey{Net: "wifi:1", IP: "46.16.230.0/24"}
	if a.IsServerDead(p) {
		t.Fatal("unknown place is fine")
	}
	if a.ServerDead(p) || !a.ServerDead(p) || a.ServerDead(p) { // засечка, отметка, уже отмечено
		t.Fatal("first mark is fresh, second is not")
	}
	if !a.IsServerDead(p) || a.IsServerDead(fbNodeKey{Net: "wifi:2", IP: p.IP}) {
		t.Fatal("per network")
	}
	c.add(fbServerDeadTTL + time.Second)
	if a.IsServerDead(p) {
		t.Fatal("expires")
	}
	// Одна случайная неудача — не отметка; удача между неудачами снимает засечку;
	// вторая неудача позже окна — снова только засечка.
	q := fbNodeKey{Net: "wifi:1", IP: "142.251.152.0/24"}
	if a.ServerDead(q) {
		t.Fatal("single failure is only a strike")
	}
	a.ServerReached(q)
	if a.ServerDead(q) || a.IsServerDead(q) {
		t.Fatal("success in between resets the strike")
	}
	c.add(fbServerDeadWindow + time.Second)
	if a.ServerDead(q) || a.IsServerDead(q) {
		t.Fatal("second failure outside the window is a new strike")
	}
}

func TestFallbackForget(t *testing.T) {
	a, _ := newFB()
	k := video("wifi:1")
	a.Fail(k, "1.1.1.1", "x", false)
	a.Fail(k, "2.2.2.2", "x", false)
	a.FailNode(fbNodeKey{Net: "wifi:1", IP: "1.1.1.1"}, "x")
	if g, n := a.Forget(); g != 1 || n != 1 {
		t.Fatalf("forgot groups %d nodes %d", g, n)
	}
	if via, _ := a.Route(k); via != "" || a.Risky(k) {
		t.Fatal("after Forget everything starts with bypass")
	}
}

// Включатель сервиса стирает только его память.
func TestFallbackForgetServices(t *testing.T) {
	a := newFallbackMemory(nil)
	yt := fbKey{Net: "n", Service: "youtube", Group: "video"}
	ig := fbKey{Net: "n", Service: "instagram", Group: "main"}
	for _, k := range []fbKey{yt, ig} {
		a.Fail(k, "1.1.1.0/24", "x", false)
		a.Fail(k, "2.2.2.0/24", "x", false)
	}
	if a.Active() != 2 {
		t.Fatalf("активных %d", a.Active())
	}
	if n := a.ForgetServices([]string{"instagram"}); n != 1 || a.Active() != 1 {
		t.Fatalf("забыто %d, активных %d", n, a.Active())
	}
	if v, _ := a.Route(yt); v == "" {
		t.Fatal("память YouTube стёрта")
	}
}
