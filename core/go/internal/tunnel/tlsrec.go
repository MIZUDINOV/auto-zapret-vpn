package tunnel

// Чистая логика без gVisor: тесты идут и на Windows.

import "sync"

// tlsTracker следит за границами TLS-записей в ответе сервера (первые
// tlsTrackMax байт): заморозка ТСПУ посреди записи (запись начата, не
// дочитана, тишина) — надёжный признак смерти соединения (как byedpi -W).
type tlsTracker struct {
	mu     sync.Mutex
	seen   int64
	hdr    [5]byte
	hdrN   int
	remain int  // байт до конца текущей записи
	broken bool // поток не похож на TLS — следить бессмысленно
	big    int  // записей длиной ≥ tlsBigRecord (данные ответа, а не служебные)
	recs   int  // всего заголовков записей
}

// tlsBigRecord — запись такой длины уже несёт данные ответа: служебные записи
// после рукопожатия (NewSessionTicket, SETTINGS/WINDOW_UPDATE HTTP/2) короче.
const tlsBigRecord = 1 << 10

const tlsTrackMax = 64 << 10

// Feed — байты сервера по порядку.
func (t *tlsTracker) Feed(b []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for len(b) > 0 && !t.broken && t.seen < tlsTrackMax {
		if t.remain > 0 {
			n := min(t.remain, len(b))
			t.remain -= n
			t.seen += int64(n)
			b = b[n:]
			continue
		}
		t.hdr[t.hdrN] = b[0]
		t.hdrN++
		t.seen++
		b = b[1:]
		if t.hdrN < 5 {
			continue
		}
		t.hdrN = 0
		if t.hdr[0] < 0x14 || t.hdr[0] > 0x18 || t.hdr[1] != 3 {
			t.broken = true
			return
		}
		t.remain = int(t.hdr[3])<<8 | int(t.hdr[4])
		t.recs++
		if t.remain >= tlsBigRecord {
			t.big++
		}
	}
}

// Big — сколько записей с данными ответа (≥ tlsBigRecord) начато; Records — всего.
func (t *tlsTracker) Big() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.big
}

func (t *tlsTracker) Records() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.recs
}

// Broken — поток не похож на TLS.
func (t *tlsTracker) Broken() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.broken
}

// Incomplete: в пределах отслеживания запись начата и не дочитана.
func (t *tlsTracker) Incomplete() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.broken && t.seen < tlsTrackMax && (t.remain > 0 || t.hdrN > 0)
}

// Seen — сколько байт ответа просмотрено (до tlsTrackMax).
func (t *tlsTracker) Seen() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.seen
}
