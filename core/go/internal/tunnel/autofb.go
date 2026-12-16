package tunnel

// Память режима AUTO «обход этой группы в этой сети сейчас не работает →
// через сервер» (ТЗ: «если обход не работает или соединение зависает —
// используется WireGuard»; «рабочий вариант запоминать для сети, при ошибках
// и смене сети перепроверять»).
//
// Сам переход для отдельного соединения делает обработчик (по возможности —
// внутри того же соединения, незаметно для приложения). Здесь — решение для
// СЛЕДУЮЩИХ соединений: после повторных неудач группа на время идёт через
// сервер сразу, без затрат на обход; по истечении срока одно соединение
// пробует обход снова (с запасным путём через сервер), успех возвращает
// прямой путь, неудача продлевает срок с нарастанием.
//
// Чистая логика с подменяемыми часами — тесты без gVisor и Linux.

import (
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	fbWindow       = time.Minute      // окно, в котором считаются неудачи
	fbFails        = 2                // неудач с разных адресов для перехода
	fbFailsAny     = 3                // или столько с любых (один и тот же узел)
	fbProbeTimeout = 30 * time.Second // проба без итога — можно следующую
	fbMaxEntries   = 256
)

// fbTTL — сколько группа идёт через сервер: 2, 5, 10 минут по числу
// неудачных проб подряд.
var fbTTL = []time.Duration{2 * time.Minute, 5 * time.Minute, 10 * time.Minute}

// fbKey — сеть и группа сервиса (как bypass.Key).
type fbKey struct{ Net, Service, Group string }

func (k fbKey) String() string { return k.Service + "·" + k.Group + " @" + k.Net }

type fbFail struct {
	at   time.Time
	ip   string
	kind string
}

type fbEntry struct {
	fails   []fbFail
	until   time.Time // через сервер до; нулевое — не переключена
	level   int       // ступень fbTTL
	reason  string    // почему (для журнала и Note решения)
	probing bool      // пробное соединение с обходом идёт
	probeAt time.Time
}

func (e *fbEntry) active() bool { return !e.until.IsZero() }

// autoFallback — состояние по группам. Безопасно для одновременного вызова.
type autoFallback struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[fbKey]*fbEntry
}

func newAutoFallback(now func() time.Time) *autoFallback {
	if now == nil {
		now = time.Now
	}
	return &autoFallback{now: now, m: map[fbKey]*fbEntry{}}
}

// fbEvent — что изменилось (для журнала и счётчиков).
type fbEvent struct {
	Activated bool          // группа перешла на сервер
	TTL       time.Duration // на сколько
	Restored  bool          // обход снова работает
	Reason    string
}

// Fail — неудача обхода (рукопожатие, подключение, зависание после старта).
func (a *autoFallback) Fail(k fbKey, ip, kind string) fbEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	e := a.entry(k)
	if e.probing {
		// Проба обхода не удалась — снова через сервер, на ступень дольше.
		e.probing = false
		e.level = min(e.level+1, len(fbTTL)-1)
		return a.activate(e, now, "проба обхода: "+kind)
	}
	if e.active() && now.Before(e.until) {
		return fbEvent{} // уже через сервер (неудача соединения, начатого раньше)
	}
	e.fails = append(slices.DeleteFunc(e.fails, func(f fbFail) bool { return now.Sub(f.at) > fbWindow }),
		fbFail{now, ip, kind})
	ips := map[string]bool{}
	for _, f := range e.fails {
		ips[f.ip] = true
	}
	if len(ips) >= fbFails || len(e.fails) >= fbFailsAny {
		kinds := map[string]bool{}
		var list []string
		for _, f := range e.fails {
			if !kinds[f.kind] {
				kinds[f.kind] = true
				list = append(list, f.kind)
			}
		}
		return a.activate(e, now, fmt.Sprintf("%d неудач за %s: %v", len(e.fails), fbWindow, list))
	}
	return fbEvent{}
}

func (a *autoFallback) activate(e *fbEntry, now time.Time, reason string) fbEvent {
	ttl := fbTTL[e.level]
	e.until, e.reason, e.fails = now.Add(ttl), reason, nil
	return fbEvent{Activated: true, TTL: ttl, Reason: reason}
}

// Success — обход подтверждён реальными данными (не одним ServerHello).
func (a *autoFallback) Success(k fbKey) fbEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.m[k]
	if !ok {
		return fbEvent{}
	}
	if e.active() && !e.probing && a.now().Before(e.until) {
		// В пределах срока новые соединения группы идут через сервер, значит,
		// подтвердило соединение, открытое ещё до перехода: переход не
		// отменяем (иначе группа «мигает»), решит проба после срока.
		return fbEvent{}
	}
	restored := e.active() || e.probing
	delete(a.m, k) // и неудачи, и ступень — с чистого листа
	if restored {
		return fbEvent{Restored: true, Reason: e.reason}
	}
	return fbEvent{}
}

// Route — решение для нового соединения группы: через сервер (и почему) или
// обход. probe — это соединение пробует обход после срока: держать запасной
// путь через сервер.
func (a *autoFallback) Route(k fbKey) (viaServer string, probe bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.m[k]
	if !ok || !e.active() {
		return "", false
	}
	now := a.now()
	if now.Before(e.until) {
		return fmt.Sprintf("обход в этой сети не работает (%s) → через сервер ещё %s", e.reason, e.until.Sub(now).Round(time.Second)), false
	}
	if e.probing && now.Sub(e.probeAt) < fbProbeTimeout {
		return "идёт проба обхода → пока через сервер", false
	}
	e.probing, e.probeAt = true, now
	return "", true
}

// Peek — через сервер ли группа, без выдачи пробы: для QUIC и для первого
// решения TCP (по DNS — метка ещё может смениться по SNI). После срока —
// нет: QUIC снова получает обычное правило (отказ → приложение идёт по TCP,
// где проба), а TCP решит по SNI через Route.
func (a *autoFallback) Peek(k fbKey) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.m[k]
	if !ok || !e.active() {
		return ""
	}
	if now := a.now(); now.Before(e.until) {
		return fmt.Sprintf("обход в этой сети не работает (%s) → через сервер ещё %s", e.reason, e.until.Sub(now).Round(time.Second))
	}
	return ""
}

// Risky — у группы недавние неудачи или проба: новому соединению с обходом
// стоит заранее открыть запасной путь через сервер.
func (a *autoFallback) Risky(k fbKey) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.m[k]
	if !ok {
		return false
	}
	now := a.now()
	return e.probing || e.active() || slices.ContainsFunc(e.fails, func(f fbFail) bool { return now.Sub(f.at) <= fbWindow })
}

// Active — сколько групп сейчас идёт через сервер (для статистики).
func (a *autoFallback) Active() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, n := a.now(), 0
	for _, e := range a.m {
		if e.active() && now.Before(e.until) {
			n++
		}
	}
	return n
}

// Forget — смена сети, режима или сброс стратегий: всё заново с обхода.
func (a *autoFallback) Forget() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, e := range a.m {
		if e.active() {
			n++
		}
	}
	clear(a.m)
	return n
}

func (a *autoFallback) entry(k fbKey) *fbEntry {
	e, ok := a.m[k]
	if !ok {
		if len(a.m) >= fbMaxEntries {
			clear(a.m)
		}
		e = &fbEntry{}
		a.m[k] = e
	}
	return e
}
