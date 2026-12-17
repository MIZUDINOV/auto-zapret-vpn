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

	"dev.zvpn/core/internal/bypass"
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

// fbNodeKey — узел (адрес сервера) в сети.
type fbNodeKey struct{ Net, IP string }

func (k fbNodeKey) String() string { return k.IP + " @" + k.Net }

// fbNode — узел, который напрямую не отдал данные: соединения к нему — через
// сервер сразу, с первой неудачи (переподключение приложения к тому же узлу
// не ждёт второй). Группа целиком — только после неудач на разных узлах.
type fbNode struct {
	until  time.Time
	level  int
	reason string
}

// fbNodeRepeat — повтор неудачи узла в течение этого времени после прошлого
// срока — следующая ступень fbTTL.
const fbNodeRepeat = 10 * time.Minute

// fbEpisode — эпизод неудачи группы: с первой неудачи до первых данных через
// сервер (ТЗ: «время восстановления загрузки»).
type fbEpisode struct {
	at   time.Time
	kind string
	done bool
}

// fbEpisodeMax — эпизод без восстановления дольше — забываем (не мерим).
const fbEpisodeMax = 5 * time.Minute

// FallbackMemory — состояние по группам и узлам. Безопасно для одновременного
// вызова. Живёт дольше туннеля (в мосте) и сохраняется на диск: ТЗ — «рабочий
// вариант запоминать для сети».
type FallbackMemory struct {
	path     string        // файл памяти; "" — только в памяти
	save     chan struct{} // сигнал сохранить (с задержкой)
	writeMu  sync.Mutex    // запись файла: отложенная и Flush по очереди
	mu       sync.Mutex
	now      func() time.Time
	m        map[fbKey]*fbEntry
	follow   map[fbKey]fbKey // группа → группа сервиса, за которой она идёт через сервер
	nodes    map[fbNodeKey]*fbNode
	episodes map[fbKey]*fbEpisode
	srvDead  map[fbNodeKey]time.Time // место (подсеть), которое и через сервер не отдаёт данные → до
	srvFirst map[fbNodeKey]time.Time // первая неудача места через сервер (засечка, на диск не пишется)
}

// fbServerDeadTTL — сколько помнить, что место не отдаёт данные через сервер;
// fbServerDeadWindow — вторая неудача не позже этого после первой.
const (
	fbServerDeadTTL    = 10 * time.Minute
	fbServerDeadWindow = time.Minute
)

// ServerDead — место (подсеть узлов) через сервер не ответило: кэш-узлы
// провайдера обслуживают только его абонентов. Отметка — со второй неудачи за
// fbServerDeadWindow без удачи между ними: такие места не отвечают всегда, а
// одна случайная неудача (перегрузка, потеря) не должна на 10 минут закрывать
// подсеть, которая только что работала. Новый срок — с этого раза.
func (a *FallbackMemory) ServerDead(p fbNodeKey) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if now.Before(a.srvDead[p]) {
		return false // уже отмечено: срок не продлеваем без нового случая
	}
	if first, ok := a.srvFirst[p]; !ok || now.Sub(first) > fbServerDeadWindow {
		if len(a.srvFirst) >= fbMaxEntries {
			clear(a.srvFirst)
		}
		a.srvFirst[p] = now
		return false
	}
	delete(a.srvFirst, p)
	if len(a.srvDead) >= fbMaxEntries {
		clear(a.srvDead)
	}
	a.srvDead[p] = now.Add(fbServerDeadTTL)
	a.dirty()
	return true
}

// ServerReached — соединение через сервер к месту удалось: засечка неудачи
// (ServerDead) была случайной.
func (a *FallbackMemory) ServerReached(p fbNodeKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.srvFirst, p)
}

// IsServerDead — место сейчас не отдаёт данные через сервер.
func (a *FallbackMemory) IsServerDead(p fbNodeKey) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.now().Before(a.srvDead[p])
}

func newFallbackMemory(now func() time.Time) *FallbackMemory {
	if now == nil {
		now = time.Now
	}
	return &FallbackMemory{now: now, m: map[fbKey]*fbEntry{}, follow: map[fbKey]fbKey{},
		nodes: map[fbNodeKey]*fbNode{}, episodes: map[fbKey]*fbEpisode{}, srvDead: map[fbNodeKey]time.Time{},
		srvFirst: map[fbNodeKey]time.Time{}}
}

// Link — группы followers идут через сервер, пока через сервер группа leader
// (сервис целиком: адреса видео, выданные API через сервер, обслуживаются
// узлами, доступными через сервер; кэш-узлы провайдера через сервер не
// отдают ничего). Проба и возврат — по leader.
// Возвращает true, если связь новая.
func (a *FallbackMemory) Link(leader fbKey, followers []fbKey) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	fresh := false
	for _, f := range followers {
		if f != leader && a.follow[f] != leader {
			a.follow[f] = leader
			fresh = true
		}
	}
	if fresh {
		a.dirty()
	}
	return fresh
}

// followVia — причина «через сервер вслед за группой» или "" (под a.mu).
func (a *FallbackMemory) followVia(k fbKey, now time.Time) string {
	l, ok := a.follow[k]
	if !ok {
		return ""
	}
	// Пока у ведущей группы есть переход (в сроке, в пробе или ждёт пробы),
	// ведомая — через сервер: вернётся напрямую, когда обход ведущей
	// подтвердится данными (Success удалит запись).
	if le := a.m[l]; le != nil && le.active() {
		return fmt.Sprintf("вместе с группой %s (%s) → через сервер", l.Group, le.reason)
	}
	delete(a.follow, k)
	return ""
}

// FailNode — неудача на узле: узел сразу через сервер на ступень fbTTL.
func (a *FallbackMemory) FailNode(n fbNodeKey, kind string) fbEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	e := a.nodes[n]
	if e != nil && now.Before(e.until) {
		return fbEvent{} // уже через сервер
	}
	level := 0
	if e != nil && now.Sub(e.until) < fbNodeRepeat {
		level = min(e.level+1, len(fbTTL)-1)
	}
	if e == nil {
		if len(a.nodes) >= fbMaxEntries*4 {
			clear(a.nodes)
		}
		e = &fbNode{}
		a.nodes[n] = e
	}
	e.level, e.reason, e.until = level, kind, now.Add(fbTTL[level])
	return fbEvent{Activated: true, TTL: fbTTL[level], Reason: kind}
}

// NodeOK — обход на узле подтверждён данными: история узла сбрасывается
// (следующая неудача — снова с первой ступени).
func (a *FallbackMemory) NodeOK(n fbNodeKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.nodes[n]; e != nil && !a.now().Before(e.until) {
		delete(a.nodes, n)
	}
}

// NodeVia — узел сейчас через сервер (причина) или "".
func (a *FallbackMemory) NodeVia(n fbNodeKey) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.nodes[n]
	if e == nil {
		return ""
	}
	now := a.now()
	if !now.Before(e.until) {
		return ""
	}
	return fmt.Sprintf("узел напрямую не отдал данные (%s) → через сервер ещё %s", e.reason, e.until.Sub(now).Round(time.Second))
}

// Episode отмечает начало эпизода неудачи группы: at — когда началось
// ожидание пользователя (SYN соединения, на котором случилась неудача;
// нулевое — сейчас). Идущий эпизод сдвигается только на более раннее начало.
func (a *FallbackMemory) Episode(k fbKey, kind string, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if at.IsZero() || at.After(now) {
		at = now
	}
	if ep := a.episodes[k]; ep != nil && !ep.done && now.Sub(ep.at) < fbEpisodeMax {
		if at.Before(ep.at) {
			ep.at, ep.kind = at, kind
		}
		return
	}
	if len(a.episodes) >= fbMaxEntries {
		clear(a.episodes)
	}
	a.episodes[k] = &fbEpisode{at: at, kind: kind}
}

// Recovered — первые данные группы через сервер: время с начала эпизода
// (один раз на эпизод). ok == false — эпизода нет или уже измерен.
func (a *FallbackMemory) Recovered(k fbKey) (d time.Duration, kind string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ep := a.episodes[k]
	if ep == nil || ep.done {
		return 0, "", false
	}
	now := a.now()
	if now.Sub(ep.at) > fbEpisodeMax {
		delete(a.episodes, k)
		return 0, "", false
	}
	ep.done = true
	return now.Sub(ep.at), ep.kind, true
}

// NodesActive — сколько узлов сейчас через сервер (для статистики).
func (a *FallbackMemory) NodesActive() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, n := a.now(), 0
	for _, e := range a.nodes {
		if now.Before(e.until) {
			n++
		}
	}
	return n
}

// fbEvent — что изменилось (для журнала и счётчиков).
type fbEvent struct {
	Activated bool          // группа перешла на сервер
	TTL       time.Duration // на сколько
	Restored  bool          // обход снова работает
	Reason    string
}

// Fail — неудача обхода (рукопожатие, подключение, зависание после старта).
// place — где (подсеть узла: кластер кэш-узлов — одно место); distinct —
// у группы много узлов (видео): одно больное место — дело карантина узлов
// (приложение уйдёт на другой узел напрямую), группа — только при неудачах в
// разных местах.
func (a *FallbackMemory) Fail(k fbKey, place, kind string, distinct bool) fbEvent {
	ip := place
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
	if len(ips) >= fbFails || (!distinct && len(e.fails) >= fbFailsAny) {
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

func (a *FallbackMemory) activate(e *fbEntry, now time.Time, reason string) fbEvent {
	ttl := fbTTL[e.level]
	e.until, e.reason, e.fails = now.Add(ttl), reason, nil
	a.dirty()
	return fbEvent{Activated: true, TTL: ttl, Reason: reason}
}

// Weak — исход обхода без признаков DPI (не хватило времени, подделка дошла
// до сервера, стратегии неприменимы). Сам по себе группу не переключает, но
// если идёт проба — проба не удалась: её задача — показать, что обход
// успевает в сроки ТЗ, иначе проба висела бы до таймаута и повторялась.
func (a *FallbackMemory) Weak(k fbKey, kind string) fbEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.m[k]
	if !ok || !e.probing {
		return fbEvent{}
	}
	e.probing = false
	e.level = min(e.level+1, len(fbTTL)-1)
	return a.activate(e, a.now(), "проба обхода: "+kind)
}

// Success — обход подтверждён реальными данными (не одним ServerHello).
func (a *FallbackMemory) Success(k fbKey) fbEvent {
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
		a.dirty()
	}
	if restored {
		return fbEvent{Restored: true, Reason: e.reason}
	}
	return fbEvent{}
}

// Route — решение для нового соединения группы: через сервер (и почему) или
// обход. probe — это соединение пробует обход после срока: держать запасной
// путь через сервер.
func (a *FallbackMemory) Route(k fbKey) (viaServer string, probe bool) {
	via, at := a.RouteFor(k, true)
	return via, !at.IsZero()
}

// RouteFor — Route с выбором, кому выдать пробу. canProbe=false — соединение
// не годится в пробу (не доберёт порога подтверждения, или его ответ привязан к
// адресу клиента): после срока оно идёт через сервер, проба ждёт подходящее.
// probeAt — метка выданной пробы (нулевая — пробы нет), по ней ProbeEnd.
func (a *FallbackMemory) RouteFor(k fbKey, canProbe bool) (viaServer string, probeAt time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	e, ok := a.m[k]
	if !ok || !e.active() || !now.Before(e.until) {
		if v := a.followVia(k, now); v != "" {
			return v, time.Time{} // своя проба — когда отпустит ведущая группа
		}
	}
	if !ok || !e.active() {
		return "", time.Time{}
	}
	if now.Before(e.until) {
		return fmt.Sprintf("обход в этой сети не работает (%s) → через сервер ещё %s", e.reason, e.until.Sub(now).Round(time.Second)), time.Time{}
	}
	if e.probing && now.Sub(e.probeAt) < fbProbeTimeout {
		return "идёт проба обхода → пока через сервер", time.Time{}
	}
	if !canProbe {
		return "проба обхода — на соединении к узлу раздачи → пока через сервер", time.Time{}
	}
	e.probing, e.probeAt = true, now
	return "", now
}

// ProbeEnd — соединение-проба закрылось без итога (не подтвердило обход
// данными и не провалилось): пробу отпускаем сразу, следующее подходящее
// соединение пробует снова, а не ждёт fbProbeTimeout через сервер. at —
// метка из RouteFor: проба, выданная позже другому соединению, не трогается.
func (a *FallbackMemory) ProbeEnd(k fbKey, at time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.m[k]
	if !ok || !e.probing || !e.probeAt.Equal(at) {
		return false
	}
	e.probing = false
	return true
}

// Peek — через сервер ли группа, без выдачи пробы: для QUIC и для первого
// решения TCP (по DNS — метка ещё может смениться по SNI). После срока —
// нет: QUIC снова получает обычное правило (отказ → приложение идёт по TCP,
// где проба), а TCP решит по SNI через Route.
func (a *FallbackMemory) Peek(k fbKey) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	e, ok := a.m[k]
	if !ok || !e.active() || !now.Before(e.until) {
		if v := a.followVia(k, now); v != "" {
			return v
		}
	}
	if !ok || !e.active() {
		return ""
	}
	if now.Before(e.until) {
		return fmt.Sprintf("обход в этой сети не работает (%s) → через сервер ещё %s", e.reason, e.until.Sub(now).Round(time.Second))
	}
	if e.probing && now.Sub(e.probeAt) < fbProbeTimeout {
		return "идёт проба обхода → пока через сервер" // первое решение (по DNS) и QUIC
	}
	return ""
}

// Risky — у группы недавние неудачи или проба: новому соединению с обходом
// стоит заранее открыть запасной путь через сервер.
func (a *FallbackMemory) Risky(k fbKey) bool {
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
func (a *FallbackMemory) Active() int {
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
// Возвращает, сколько групп и узлов шло через сервер.
func (a *FallbackMemory) Forget() (groups, nodes int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for _, e := range a.m {
		if e.active() {
			groups++
		}
	}
	for _, e := range a.nodes {
		if now.Before(e.until) {
			nodes++
		}
	}
	defer a.dirty()
	clear(a.m)
	clear(a.follow)
	clear(a.srvDead)
	clear(a.srvFirst)
	clear(a.nodes)
	clear(a.episodes)
	return groups, nodes
}

// ForgetServices стирает группы и связи этих сервисов; число групп, что шли через сервер.
func (a *FallbackMemory) ForgetServices(ids []string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for k, e := range a.m {
		if slices.Contains(ids, k.Service) {
			if e.active() {
				n++
			}
			delete(a.m, k)
		}
	}
	for k := range a.follow {
		if slices.Contains(ids, k.Service) {
			delete(a.follow, k)
		}
	}
	if n > 0 {
		a.dirty()
	}
	return n
}

func (a *FallbackMemory) entry(k fbKey) *fbEntry {
	e, ok := a.m[k]
	if !ok {
		if len(a.m) >= fbMaxEntries {
			// Сначала вытесняем сайты самообучения: их может быть много, и
			// поток неудач на случайных сайтах не должен стирать память сервисов.
			for kk := range a.m {
				if kk.Service == bypass.LearnService {
					delete(a.m, kk)
				}
			}
			if len(a.m) >= fbMaxEntries {
				clear(a.m)
			}
		}
		e = &fbEntry{}
		a.m[k] = e
	}
	return e
}
