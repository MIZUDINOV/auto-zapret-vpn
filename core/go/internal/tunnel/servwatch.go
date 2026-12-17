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
type serverWatch struct {
	down      atomic.Int64 // получено приложением
	pendingAt atomic.Int64 // unix-нано запроса без ответа; 0 — нет
}

const (
	swHandshake = 1 << 10 // до стольких байт вниз — ещё рукопожатие TLS
	swReqMin    = 300     // меньше — служебные кадры (Finished, SETTINGS, PING)
	// serverDeadAfter — ответа на запрос через сервер нет столько — узел мёртв
	// через сервер (узлы Google через сервер отвечают за доли секунды).
	serverDeadAfter = 2500 * time.Millisecond
)

func (w *serverWatch) observeUp(n int, now time.Time) {
	if n >= swReqMin && w.down.Load() >= swHandshake {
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
