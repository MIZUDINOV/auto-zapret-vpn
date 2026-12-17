package tunnel

import (
	"sync/atomic"
	"time"
)

// serverWatch — сторож соединения через сервер к узлу видео (AUTO): запрос
// приложения ушёл, а ответа нет дольше срока — узел через сервер не
// обслуживает (кэш-узлы провайдера отдают только его абонентам). Соединение
// рвём, место запоминаем: следующие соединения к нему получат отказ, и плеер
// сразу уйдёт на запасной узел, а не будет ждать свой таймаут.
//
// Запрос без ответа — это:
//   - ClientHello, на который сервер не ответил ничем (armHello; замер
//     2026-12-17: кэш-узел провайдера через сервер — ↓0 Б за 2 минуты);
//   - запрос приложения: ≥ swReqMin байт вверх после того, как сервер уже
//     отвечал (раньше — только после ≥ 1 КБ рукопожатия, а при возобновлении
//     сессии TLS сервер отвечает меньше).
//
// Ответом считаются любые байты вниз. Строже («ответ на запрос — ≥ 1 КБ»)
// нельзя: соединения, открытые плеером заранее, шлют после рукопожатия
// только служебное (пролог и SETTINGS HTTP/2, ~560 Б — по размеру не отличить
// от запроса) и получают в ответ столько же служебного; такое правило рвало
// здоровые соединения к узлам Google (проверено на телефоне 2026-12-17).
type serverWatch struct {
	down      atomic.Int64 // получено приложением
	pendingAt atomic.Int64 // unix-нано запроса без ответа; 0 — нет
}

const (
	swReqMin = 300 // меньше — служебные кадры (Finished, SETTINGS, PING)
	// serverDeadAfter — ответа на запрос через сервер нет столько — узел мёртв
	// через сервер (узлы Google через сервер отвечают за доли секунды).
	serverDeadAfter = 2500 * time.Millisecond
)

// armHello — ClientHello ушёл через сервер: ждём ответа сервера.
func (w *serverWatch) armHello(now time.Time) {
	w.pendingAt.CompareAndSwap(0, now.UnixNano())
}

func (w *serverWatch) observeUp(n int, now time.Time) {
	// down > 0: сервер уже отвечал — байты вверх такого размера уже не
	// ClientHello.
	if n >= swReqMin && w.down.Load() > 0 {
		w.pendingAt.CompareAndSwap(0, now.UnixNano())
	}
}

func (w *serverWatch) observeDown(n int) {
	if n > 0 {
		w.down.Add(int64(n))
		w.pendingAt.Store(0)
	}
}

// dead — запрос висит без ответа дольше limit.
func (w *serverWatch) dead(now time.Time, limit time.Duration) bool {
	p := w.pendingAt.Load()
	return p != 0 && now.UnixNano()-p > int64(limit)
}
