package tunnel

// Чистая логика без gVisor: тесты идут и на Windows.

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// flowTimeline — хронология одного TCP-соединения для журнала (диагностика
// старта видео): когда шли байты вниз, самая длинная пауза, тишина перед
// концом, запросы приложения с их TTFB и последние TLS-записи сервера.
// Содержимое трафика не сохраняется — только времена, размеры и длины записей.
type flowTimeline struct {
	mu    sync.Mutex
	start time.Time

	downN               int64
	firstDown, lastDown time.Duration // от начала; -1 — байтов вниз не было
	maxGap              time.Duration // самая длинная пауза между байтами вниз
	gapAfter            int64         // после скольких байт вниз она случилась
	gapEnd              time.Duration // когда она кончилась

	// Запросы: всплеск байт вверх ≥ flowReqMin после байт вниз или паузы ≥
	// flowBurstGap. Мелкие всплески (WINDOW_UPDATE, PING, ACK-кадры) не считаются.
	burstAt, burstLast time.Duration
	burstUp            int64
	burstOpen          bool
	downSinceUp        bool
	reqs               []flowReq // первые flowReqHead и последние flowReqTail
	nReq               int
	cur                int // индекс текущего запроса в reqs; -1 — нет

	rec tlsTail
}

type flowReq struct {
	at   time.Duration
	up   int64
	ttfb time.Duration // до первого байта вниз (любого, включая служебные записи); -1 — не было
	data time.Duration // до первой TLS-записи с данными (≥ tlsBigRecord); -1 — не было
	down int64
}

const (
	flowReqMin   = 300
	flowBurstGap = 300 * time.Millisecond
	flowReqHead  = 4
	flowReqTail  = 3
)

func newFlowTimeline(start time.Time) *flowTimeline {
	return &flowTimeline{start: start, firstDown: -1, lastDown: -1, cur: -1}
}

// Up — байты приложения серверу (relay.Opts.ObserveUp).
func (t *flowTimeline) Up(b []byte) { t.up(len(b), time.Now()) }

// Down — байты сервера приложению (relay.Opts.ObserveDown).
func (t *flowTimeline) Down(b []byte) { t.down(b, time.Now()) }

func (t *flowTimeline) up(n int, now time.Time) {
	if n <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	at := now.Sub(t.start)
	if !t.burstOpen || t.downSinceUp || at-t.burstLast >= flowBurstGap {
		t.burstOpen, t.burstAt, t.burstUp, t.downSinceUp = true, at, 0, false
	}
	wasReq := t.burstUp >= flowReqMin
	t.burstUp += int64(n)
	t.burstLast = at
	switch {
	case !wasReq && t.burstUp >= flowReqMin: // всплеск стал запросом
		t.addReq(flowReq{at: t.burstAt, up: t.burstUp, ttfb: -1, data: -1})
	case wasReq && t.cur >= 0:
		t.reqs[t.cur].up = t.burstUp
	}
}

func (t *flowTimeline) addReq(r flowReq) {
	t.nReq++
	if len(t.reqs) < flowReqHead+flowReqTail {
		t.reqs = append(t.reqs, r)
		t.cur = len(t.reqs) - 1
		return
	}
	// Голова сохраняется, хвост сдвигается.
	copy(t.reqs[flowReqHead:], t.reqs[flowReqHead+1:])
	t.reqs[len(t.reqs)-1] = r
	t.cur = len(t.reqs) - 1
}

func (t *flowTimeline) down(b []byte, now time.Time) {
	if len(b) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	at := now.Sub(t.start)
	if t.firstDown < 0 {
		t.firstDown = at
	} else if gap := at - t.lastDown; gap > t.maxGap {
		t.maxGap, t.gapAfter, t.gapEnd = gap, t.downN, at
	}
	t.lastDown = at
	t.downN += int64(len(b))
	t.downSinceUp = true
	big := t.rec.feed(b)
	if t.cur >= 0 {
		r := &t.reqs[t.cur]
		if r.ttfb < 0 {
			r.ttfb = at - r.at
		}
		if r.data < 0 && (big > 0 || t.rec.broken) {
			r.data = at - r.at
		}
		r.down += int64(len(b))
	}
}

// Summary — строка для журнала на момент end (конец соединения).
func (t *flowTimeline) Summary(end time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var b strings.Builder
	total := end.Sub(t.start)
	if t.firstDown < 0 {
		fmt.Fprintf(&b, "поток: вниз ничего за %d мс", total.Milliseconds())
	} else {
		fmt.Fprintf(&b, "поток: ↓ с +%d по +%d мс, тишина до конца %d мс", t.firstDown.Milliseconds(),
			t.lastDown.Milliseconds(), (total - t.lastDown).Milliseconds())
		if t.maxGap > 0 {
			fmt.Fprintf(&b, ", макс. пауза %d мс после %s (до +%d мс)", t.maxGap.Milliseconds(), flowSize(t.gapAfter),
				t.gapEnd.Milliseconds())
		}
	}
	if t.nReq > 0 {
		fmt.Fprintf(&b, "; запросов %d:", t.nReq)
		for i, r := range t.reqs {
			if i == flowReqHead && t.nReq > len(t.reqs) {
				b.WriteString(" …")
			}
			fmt.Fprintf(&b, " +%d ↑%s→", r.at.Milliseconds(), flowSize(r.up))
			switch {
			case r.ttfb < 0:
				b.WriteString("нет ответа")
			case r.data < 0:
				fmt.Fprintf(&b, "байт %d мс, данных нет, ↓%s", r.ttfb.Milliseconds(), flowSize(r.down))
			default:
				fmt.Fprintf(&b, "данные %d мс, ↓%s", r.data.Milliseconds(), flowSize(r.down))
			}
		}
	}
	if s := t.rec.String(); s != "" {
		b.WriteString("; " + s)
	}
	return b.String()
}

// tlsTail — длины TLS-записей сервера за всё соединение: счёт и последние
// tlsTailN. По длине последних записей видно, закрыл ли сервер TLS сам
// (close_notify в TLS 1.3 — запись длиной 19, GOAWAY HTTP/2 — около 34) или
// соединение оборвано без них.
type tlsTail struct {
	hdr    [5]byte
	hdrN   int
	remain int
	n      int
	last   [tlsTailN]int
	broken bool
}

const tlsTailN = 4

// feed возвращает, сколько записей с данными (≥ tlsBigRecord) начато в b.
func (r *tlsTail) feed(b []byte) (big int) {
	for len(b) > 0 && !r.broken {
		if r.remain > 0 {
			k := min(r.remain, len(b))
			r.remain -= k
			b = b[k:]
			continue
		}
		r.hdr[r.hdrN] = b[0]
		r.hdrN++
		b = b[1:]
		if r.hdrN < 5 {
			continue
		}
		r.hdrN = 0
		if r.hdr[0] < 0x14 || r.hdr[0] > 0x18 || r.hdr[1] != 3 {
			r.broken = true
			return big
		}
		r.remain = int(r.hdr[3])<<8 | int(r.hdr[4])
		if r.remain >= tlsBigRecord {
			big++
		}
		copy(r.last[:], r.last[1:])
		r.last[tlsTailN-1] = r.remain
		r.n++
	}
	return big
}

func (r *tlsTail) String() string {
	if r.n == 0 {
		return ""
	}
	if r.broken {
		return "не TLS"
	}
	var l []string
	for _, v := range r.last[max(0, tlsTailN-r.n):] {
		l = append(l, fmt.Sprint(v))
	}
	s := fmt.Sprintf("записей TLS %d, последние %s", r.n, strings.Join(l, ","))
	if r.remain > 0 || r.hdrN > 0 {
		s += ", конец посреди записи"
	}
	return s
}

// flowSize — как size() (tunnel.go, только linux), для тестов на Windows.
func flowSize(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f МБ", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f КБ", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d Б", b)
}
