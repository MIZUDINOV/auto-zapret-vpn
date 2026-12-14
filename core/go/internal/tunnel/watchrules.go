package tunnel

// Чистая логика сторожа без gVisor: тесты идут и на Windows.

import (
	"slices"
	"time"
)

const (
	watchTick = 50 * time.Millisecond
	d2Max     = 2 * time.Second
	d2Min     = 1000 * time.Millisecond
	// d2MinVideo — для узлов видео ниже не опускаться: холодный кэш GGC отвечает
	// и за 1,3 с, а ложный обрыв видео дороже лишних долей секунды.
	d2MinVideo = 1500 * time.Millisecond
	// d2Samples — сколько замеров TTFB нужно, чтобы сократить срок D2.
	d2Samples = 16
	// respStartedMin — для невидео: столько байт после запроса — начало ответа
	// (служебные записи NewSessionTicket/SETTINGS обычно короче).
	respStartedMin = 1 << 10
	// respBigVideo — для видео ответ начался, если пришла запись с данными
	// (tlsBigRecord) или столько байт: служебные записи TLS/HTTP2 после запроса
	// (билеты, SETTINGS, ответные HEADERS) бывают в сумме до ~5–6 КБ.
	respBigVideo = 16 << 10
)

// respStarted — начался ли ответ: resp байт после запроса, big — записей с
// данными после запроса. Для узлов видео (strict) служебные записи ответом не считаются.
func respStarted(strict bool, resp int64, big int, tlsOK bool) bool {
	if !strict || !tlsOK {
		return resp > respStartedMin
	}
	return big > 0 || resp >= respBigVideo
}

// ttfbRing — последние замеры TTFB (от запроса до начала ответа) одной сети и
// группы: по ним срок D2 = RTT + p95, вместо общих 2 с. p95 пересчитывается в
// add() и хранится: d2From (под hopsMu на каждом запросе) читает его за O(1).
type ttfbRing struct {
	v    [64]time.Duration
	n, i int
	p    time.Duration // p95 по v[:n]
	p99  time.Duration // p99 по v[:n] (срок поздних запросов)
}

func (r *ttfbRing) add(d time.Duration) {
	r.v[r.i] = d
	r.i = (r.i + 1) % len(r.v)
	r.n = min(r.n+1, len(r.v))
	r.p = r.calcP95()
	r.p99 = r.calcQ(99)
}

// calcP95 — сортировкой копии на стеке, без аллокаций.
func (r *ttfbRing) calcP95() time.Duration { return r.calcQ(95) }

// calcQ — q-й процентиль по v[:n] (сортировка копии на стеке, без выделений).
func (r *ttfbRing) calcQ(q int) time.Duration {
	var buf [len(r.v)]time.Duration
	s := buf[:r.n]
	copy(s, r.v[:r.n])
	slices.Sort(s)
	return s[min(len(s)-1, len(s)*q/100)]
}

func (r *ttfbRing) p95() time.Duration { return r.p }

// d2From — срок D2 по замерам TTFB (TTFB уже включает RTT): p95 с запасом
// 25 % и два тика сторожа, в пределах [floor, d2Max]; мало замеров — d2Max.
func d2From(r *ttfbRing, floor time.Duration) time.Duration {
	if r == nil || r.n < d2Samples {
		return d2Max
	}
	return min(max(r.p95()*5/4+2*watchTick, floor), d2Max)
}

const (
	// d2LaterMin — срок D2 для поздних запросов (№≥2) не короче: по журналу Tele2
	// поздние ответы приходили не позже 974 мс, ответа позже 2 с не было ни разу.
	// Не ниже порога первого запроса видео: холодный кэш GGC отвечает и за 1,3 с
	// (перемотка на незагруженное место по старому соединению — тот же случай).
	d2LaterMin = d2MinVideo
)

// d2LaterFrom — срок D2 поздних запросов по замерам их TTFB (только настоящие
// ответы, без цензурированных): p99 × 1,5 в пределах [d2LaterMin, d2Max];
// мало замеров — d2Max.
func d2LaterFrom(r *ttfbRing) time.Duration {
	if r == nil || r.n < d2Samples {
		return d2Max
	}
	return min(max(r.p99*3/2, d2LaterMin), d2Max)
}
