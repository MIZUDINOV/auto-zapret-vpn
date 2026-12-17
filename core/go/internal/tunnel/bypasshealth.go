package tunnel

import (
	"slices"
	"sort"
	"sync"
	"time"

	"dev.zvpn/core/internal/logx"
)

// bypassHealth — режим «Обход»: работает ли обход групп сервисов в текущей
// сети. ТЗ: «если обход не получился, приложение показывает ошибку и не
// переключается на сервер скрытно». На сервер режим «Обход» не уходит никогда;
// здесь — только вердикт для экрана и журнала.
//
// Группа «не работает», когда за bhWindow набралось bhFails неудач соединений
// (все стратегии не прошли или узел не подключается — признак блокировки) и ни
// одного подтверждения данными после первой из них. Первое подтверждение
// данными снимает вердикт. Без новых неудач дольше bhStale вердикт тоже
// снимается: сервисом не пользуются, судить не по чему.
type bypassHealth struct {
	mu  sync.Mutex
	m   map[bhKey]*bhEntry
	now func() time.Time
}

type bhKey struct{ Net, Service, Group string }

type bhEntry struct {
	name  string      // имя сервиса для экрана («YouTube»)
	fails []time.Time // неудачи за bhWindow после последнего подтверждения
	last  time.Time   // последняя неудача
	down  bool
}

const (
	bhWindow = time.Minute
	bhFails  = 3
	bhStale  = 3 * time.Minute
)

func newBypassHealth() *bypassHealth {
	return &bypassHealth{m: map[bhKey]*bhEntry{}, now: time.Now}
}

// fail — соединение группы с обходом не состоялось; why — для журнала.
func (b *bypassHealth) fail(k bhKey, name, why string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	e := b.m[k]
	if e == nil {
		e = &bhEntry{}
		b.m[k] = e
	}
	e.name, e.last = name, now
	e.fails = append(slices.DeleteFunc(e.fails, func(t time.Time) bool { return now.Sub(t) > bhWindow }), now)
	if !e.down && len(e.fails) >= bhFails {
		e.down = true
		logx.Warnf("обход [%s·%s @ %s] в этой сети не работает: неудач %d за %s, данных нет (последняя: %s) → ошибка на экране; режим «Обход» на сервер не переключается",
			name, k.Group, k.Net, len(e.fails), bhWindow, why)
	}
}

// ok — данные по обходу группы подтвердились.
func (b *bypassHealth) ok(k bhKey) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.m[k]
	if e == nil {
		return
	}
	if e.down {
		logx.Infof("обход [%s·%s @ %s] снова работает: данные подтвердились", e.name, k.Group, k.Net)
	}
	delete(b.m, k)
}

// Down — группы текущей сети, у которых обход сейчас не работает:
// «сервис·группа», по порядку.
func (b *bypassHealth) Down(net string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	var out []string
	for k, e := range b.m {
		if now.Sub(e.last) > bhStale {
			delete(b.m, k)
			continue
		}
		if e.down && k.Net == net {
			out = append(out, e.name+"·"+k.Group)
		}
	}
	sort.Strings(out)
	return out
}
