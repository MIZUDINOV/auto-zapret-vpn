package tunnel

// Сторож эпизодов — чистая логика без gVisor, таймеров и горутин: тесты идут
// и на Windows (план docs/plan-node-health-2026-12-14.md, разделы 1 и 7).
//
// Эпизод — запрос приложения: всплеск байт вверх ≥ epReqMin (burstDetector,
// то же правило, что у flowTimeline) и ответ на него. episodeTracker получает
// байты relay (Up/Down — горячий путь: один мьютекс, без аллокаций и системных
// вызовов) и судит эпизоды. Горутина сторожа владеет таймером и сокетом:
//
//	на каждое пробуждение (Wake, таймер):
//	    TakeConfirm() → Selector.Confirm + markNodeGood (без Lifetime — и выход);
//	    TakeServed()  → noteTTFB (№1) / laterRing (№≥2);
//	    NeedBase()    → SetBase(TCP_INFO) — снимок TCP на начало эпизода (для D1);
//	    WantTCP()     → снимок TCP для Check (иначе tcpView{});
//	    Check(now, tcp) → вердикт (actKill — RST, actShadow — «убил бы») и срок
//	                      следующего пробуждения (ноль — таймер не нужен);
//	    Done()        → сторожу пора выйти.
//	в конце соединения: End(serverRST, serverFIN, now) вместо afterBypass.
//
// Wake() — канал ёмкости 1; Up/Down шлют в него неблокирующе только при
// событиях, на которые сторож должен ответить: открыт судимый эпизод; первый
// байт вниз после неотвеченного запроса; ответ начался (Served); перейдён порог
// подтверждения; ответ пошёл, а взведённый срок тишины (D3 / поздний D3)
// позже нужного. На каждый кусок вниз — не будим.
//
// Lifetime=false — ровно прежний сторож (этап 0, эквивалентность с
// bypassWatch + tlsTracker + respStarted): судится только первый всплеск ≥
// reqMin; не судится, если вверх всего ≥ reqMax; окно суда — confirmWindow от
// запроса; после подтверждения сторож выходит. Отличия от прежнего (сознательные):
// TTFB — по времени куска вниз, а не по тику 50 мс; D1 перепроверяется раз в
// d1Recheck, а не каждый тик; счёт записей (big/recs) — без предела 64 КиБ
// (предел 64 КиБ остался только у D3: recParser.incomplete64).
//
// Lifetime=true (строгие видеосоединения, этап 1): после ответа на эпизод
// следующий всплеск ≥ epReqMin открывает новый; пока старший без ответа —
// судится он (перекрытие H2); срок D2 у №≥2 — D2Later; после подтверждения
// сторож не выходит. Режимы: Episodes — действия по поздним (№≥2) D1/D2-пусто;
// HeadersKill — быстрый D2-заголовки; LateStall — поздний D3. observe → actShadow.
//
// Константы tlsBigRecord и tlsTrackMax — в tlsrec.go (перенести сюда вместе
// с удалением tlsTracker).

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// Правила сторожа (прежние значения из bypass.go): epWindow = confirmWindow.
	epReqMax  = 64 << 10               // всего вверх (для №1) — выгрузка, не судится
	epWindow  = 20 * time.Second       // окно суда №1 и итога (End) от запроса
	epD3Quiet = 500 * time.Millisecond // D3: тишина посреди записи
	epD1Min   = 300 * time.Millisecond // D1: не раньше
	// epIdleMax — №1 позже этого после создания (заранее открытое соединение)
	// судится как поздний (прежний сторож ждал первый запрос не дольше).
	epIdleMax = 2 * time.Minute
	// shadowScoreWindow — сколько ждать ответа на запрос с тенью, прежде чем
	// считать тень верной.
	shadowScoreWindow = 5 * time.Second
	// epReqMin — всплеск вверх от этого размера — запрос (эпизод судится);
	// мельче — служебные кадры (WINDOW_UPDATE, PING, SETTINGS).
	epReqMin = 1 << 10
	// epSmallMin — всплески epSmallMin…epReqMin-1 — «малые»: не судятся, только счёт.
	epSmallMin = 300
	// Быстрый D2-заголовки: запрос не меньше hdrReqMin, с запроса не меньше
	// hdrMinAge и тишина вниз не меньше hdrQuiet.
	hdrReqMin = 6 << 10
	hdrMinAge = 1200 * time.Millisecond
	hdrQuiet  = 1000 * time.Millisecond
	// lateStallQuiet — поздний D3: тишина посреди записи на №≥2 или после подтверждения.
	lateStallQuiet = 1500 * time.Millisecond
	// d1Recheck — как часто перепроверять D1 (и TCP для быстрого D2-заголовки).
	d1Recheck = 200 * time.Millisecond
	// recLastN — сколько последних длин записей помнить (для журнала потока).
	recLastN = 4
	// servedQ — очередь событий Served до TakeServed.
	servedQ = 8
)

// Mode — режим функции сторожа: выключена, только наблюдение («убил бы»), включена.
type Mode uint8

const (
	ModeOff Mode = iota
	ModeObserve
	ModeOn
)

func (m Mode) String() string {
	switch m {
	case ModeObserve:
		return "observe"
	case ModeOn:
		return "on"
	}
	return "off"
}

// ParseMode — режим из настроек: "off", "observe", "on"; пустая строка —
// умолчание def. Неизвестное значение — (def, false).
func ParseMode(s string, def Mode) (Mode, bool) {
	switch s {
	case "":
		return def, true
	case "off":
		return ModeOff, true
	case "observe":
		return ModeObserve, true
	case "on":
		return ModeOn, true
	}
	return def, false
}

// modeAct — действие по вердикту в режиме m.
func modeAct(m Mode) act {
	switch m {
	case ModeOn:
		return actKill
	case ModeObserve:
		return actShadow
	}
	return actNone
}

// epParams — параметры сторожа, снимаются при создании соединения.
type epParams struct {
	Lifetime bool // судить каждый запрос всё время жизни (строгое видео)
	Strict   bool // узел видео: служебные записи — не ответ (respStarted)
	// D2First — срок D2 для эпизода №1 (d2For), D2Later — для №≥2. Ноль — d2Max.
	D2First, D2Later time.Duration
	Episodes         Mode  // поздние (№≥2) D1 и D2-пусто
	HeadersKill      Mode  // быстрый D2-заголовки
	LateStall        Mode  // поздний D3
	ConfirmNeed      int64 // байт вниз для подтверждения стратегии (confirmVideo/confirmOther)
}

// recParser — границы TLS-записей сервера за всё соединение (без предела):
// счёт записей, записей с данными (≥ tlsBigRecord), последние длины. По длине
// последних записей видно, закрыл ли сервер TLS сам (close_notify в TLS 1.3 —
// запись длиной 19, GOAWAY HTTP/2 — около 34) или соединение оборвано без них.
// Не потокобезопасен — под мьютексом владельца.
type recParser struct {
	hdr    [5]byte
	hdrN   int
	remain int  // байт до конца текущей записи
	broken bool // поток не похож на TLS — дальше не разбираем
	recs   int64
	big    int64
	seen   int64 // всего байт
	last   [recLastN]int
}

// feed — байты сервера по порядку. O(заголовков в b), без аллокаций.
func (p *recParser) feed(b []byte) {
	p.seen += int64(len(b))
	for len(b) > 0 && !p.broken {
		if p.remain > 0 {
			k := min(p.remain, len(b))
			p.remain -= k
			b = b[k:]
			continue
		}
		p.hdr[p.hdrN] = b[0]
		p.hdrN++
		b = b[1:]
		if p.hdrN < 5 {
			continue
		}
		p.hdrN = 0
		if p.hdr[0] < 0x14 || p.hdr[0] > 0x18 || p.hdr[1] != 3 {
			p.broken = true
			return
		}
		p.remain = int(p.hdr[3])<<8 | int(p.hdr[4])
		p.recs++
		if p.remain >= tlsBigRecord {
			p.big++
		}
		copy(p.last[:], p.last[1:])
		p.last[recLastN-1] = p.remain
	}
}

// incomplete — запись (или её заголовок) начата и не дочитана.
func (p *recParser) incomplete() bool { return !p.broken && (p.remain > 0 || p.hdrN > 0) }

// complete — поток TLS и стоит на границе записи.
func (p *recParser) complete() bool { return !p.broken && p.remain == 0 && p.hdrN == 0 }

// incomplete64 — как прежний tlsTracker.Incomplete: только в первых
// tlsTrackMax байтах соединения (дальше — false), и не для не-TLS.
func (p *recParser) incomplete64() bool { return p.seen < tlsTrackMax && p.incomplete() }

// String — для журнала потока (как прежний tlsTail): «записей TLS 5,
// последние 250,16000,16000,19[, конец посреди записи]», «не TLS» или "".
func (p *recParser) String() string {
	if p.recs == 0 {
		return ""
	}
	if p.broken {
		return "не TLS"
	}
	var l []string
	for _, v := range p.last[max(0, recLastN-int(min(p.recs, recLastN))):] {
		l = append(l, fmt.Sprint(v))
	}
	s := fmt.Sprintf("записей TLS %d, последние %s", p.recs, strings.Join(l, ","))
	if p.remain > 0 || p.hdrN > 0 {
		s += ", конец посреди записи"
	}
	return s
}

// burstDetector — всплеск байт вверх: новый начинается после любого байта
// вниз с начала всплеска или паузы вверх ≥ flowBurstGap (как bypassWatch.observeUp
// и flowTimeline.up).
type burstDetector struct {
	at, last time.Time
	up       int64
	downMark int64
}

// add — n байт вверх в now, всего вниз down. Возвращает размер текущего
// всплеска (с n) и его начало.
func (b *burstDetector) add(n int, now time.Time, down int64) (int64, time.Time) {
	if b.at.IsZero() || down != b.downMark || now.Sub(b.last) >= flowBurstGap {
		b.at, b.up, b.downMark = now, 0, down
	}
	b.up += int64(n)
	b.last = now
	return b.up, b.at
}

// tcpView — снимок TCP_INFO исходящего сокета (без desync: тесты на Windows).
type tcpView struct {
	OK                             bool
	Unacked, NotSent, TotalRetrans uint32
	BytesAcked                     uint64
	RTO, RTT                       time.Duration
}

type verdictKind uint8

const (
	vNone verdictKind = iota
	vServed
	vD1
	vD2None
	vD2Hdr
	vD3
	vLateStall
)

func (k verdictKind) String() string {
	switch k {
	case vServed:
		return "данные"
	case vD1:
		return "D1 запрос не доставлен"
	case vD2None:
		return "D2-пусто"
	case vD2Hdr:
		return "D2-заголовки"
	case vD3:
		return "D3 встал посреди записи"
	case vLateStall:
		return "поздний D3"
	}
	return "нет"
}

// act — что делать по вердикту. Порядок важен: сильнее — больше.
type act uint8

const (
	actNone   act = iota // только журнал
	actShadow            // «убил бы» (observe)
	actKill              // RST (в End — учесть смерть)
)

func (a act) String() string {
	switch a {
	case actShadow:
		return "тень"
	case actKill:
		return "RST"
	}
	return "журнал"
}

// verdict — суд над эпизодом. Pos — номер эпизода (1 — первый); Up — байт
// запроса (всплеска); Resp — байт вниз после запроса; Recs — записей TLS после
// запроса; Since — от запроса до вердикта; TTFB — до начала ответа (Served).
type verdict struct {
	Kind   verdictKind
	Act    act
	Pos    int
	Late   bool // судился как поздний (№≥2 или №1 после подтверждения/простоя)
	Ambig  bool // Served при ожидающей тени: ответ мог быть на прежний запрос — не замер
	Up     int64
	Resp   int64
	Recs   int64
	Since  time.Duration
	TTFB   time.Duration
	Detail string
}

type episode struct {
	n                     int
	at                    time.Time // начало всплеска-запроса
	up                    int64     // байт всплеска
	downAt, recsAt, bigAt int64     // база на начало всплеска
	base                  tcpView
	haveBase              bool
	served                bool
	servedAt              time.Time
	noD1                  bool      // подтверждение сдвинулось (или нет базы) — D1 уже невозможен
	judged                bool      // D1/D2 выдан как тень или журнал — дальше только Served
	shadowed, scored      bool      // «убил бы» (тень D1/D2); точность тени уже учтена
	shadowAt              time.Time // когда выдана тень
	late                  bool      // №1, открытый после подтверждения или долгого простоя: судится как поздний
	hdrDone, lateDone     bool
}

// episodeTracker — см. заголовок файла. Все методы потокобезопасны.
type episodeTracker struct {
	mu    sync.Mutex
	p     epParams
	rec   recParser
	burst burstDetector

	up, down int64
	lastDown time.Time

	cur  episode
	open bool // cur — действующий эпизод
	n    int  // судимых эпизодов
	reqs int  // всплесков ≥ epReqMin (с несудимыми)
	smal int  // малых всплесков

	// Эпизод №1 — для End (прежний afterBypass судит по первому запросу).
	firstAt                  time.Time
	firstDownAt, firstBigAt  int64
	firstServed              bool
	firstLate                bool
	confirmed, confirmPend   bool
	killed, done             bool
	kill, final              verdict
	shadows                  int
	shadowRight, shadowWrong int // точность тени D1/D2: данных так и не было / потом пришли
	// Эпизод с тенью, заменённый следующим: ответ на него может прийти позже
	// (мультиплексирование H2) — ждём до pendUntil, прежде чем считать тень верной.
	pendActive          bool
	pendDownAt, pendBg  int64
	pendUntil           time.Time
	start               time.Time // создание трекера (простой до первого запроса)
	servedQ             [servedQ]verdict
	nServed, servedLost int
	next                time.Time // срок, взведённый сторожем по последнему Check
	wakePend            bool
	wake                chan struct{}
}

func newEpisodeTracker(p epParams, now time.Time) *episodeTracker {
	if p.D2First <= 0 {
		p.D2First = d2Max
	}
	if p.D2Later <= 0 {
		p.D2Later = d2Max
	}
	return &episodeTracker{p: p, wake: make(chan struct{}, 1), start: now}
}

// Wake — канал пробуждения сторожа (см. заголовок файла).
func (t *episodeTracker) Wake() <-chan struct{} { return t.wake }

// SetD2 — обновить сроки D2 (например, d2For на момент запроса, как прежде).
func (t *episodeTracker) SetD2(first, later time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if first > 0 {
		t.p.D2First = first
	}
	if later > 0 {
		t.p.D2Later = later
	}
}

// signal — под мьютексом: разбудить сторожа, если он ещё не разбужен.
func (t *episodeTracker) signal() bool {
	if t.wakePend {
		return false
	}
	t.wakePend = true
	return true
}

func (t *episodeTracker) send() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// Up — n байт приложения серверу (без ClientHello).
func (t *episodeTracker) Up(n int, now time.Time) {
	if n <= 0 {
		return
	}
	t.mu.Lock()
	t.up += int64(n)
	bu, bat := t.burst.add(n, now, t.down)
	prev := bu - int64(n)
	wake := false
	if prev < epSmallMin && bu >= epSmallMin {
		t.smal++
	}
	if prev < epReqMin && bu >= epReqMin {
		t.smal--
		t.reqs++
		if t.canOpen(bat) {
			t.openEpisode(bat, bu)
			wake = t.signal()
		}
	} else if t.open && bat.Equal(t.cur.at) {
		t.cur.up = bu // всплеск-запрос продолжается
	}
	t.mu.Unlock()
	if wake {
		t.send()
	}
}

// canOpen — открыть ли новый эпизод на всплеске ≥ epReqMin.
func (t *episodeTracker) canOpen(now time.Time) bool {
	if t.killed || t.done {
		return false
	}
	if !t.p.Lifetime {
		return t.n == 0
	}
	// Пока действует окно прежнего сторожа для №1 (D3 первых 64 КиБ до
	// подтверждения) — новых эпизодов нет: поведение №1 не меняется.
	if t.n >= 1 && !t.firstLate && !t.confirmed && now.Before(t.firstAt.Add(epWindow)) {
		return false
	}
	// Пока старший без ответа (и не осуждён), судится он: тишина всего соединения.
	return !t.open || t.cur.served || t.cur.judged || t.isUpload(&t.cur)
}

func (t *episodeTracker) openEpisode(at time.Time, up int64) {
	if c := &t.cur; c.shadowed && !c.scored && !c.served {
		// Заменяется эпизод с тенью: ответ на него может прийти позже — в ожидание.
		if t.pendActive {
			t.shadowRight++ // прежнее ожидание вытеснено без данных
		}
		c.scored = true
		t.pendActive, t.pendDownAt, t.pendBg, t.pendUntil = true, c.downAt, c.bigAt, c.shadowAt.Add(shadowScoreWindow)
	}
	t.n++
	t.cur = episode{n: t.n, at: at, up: up, downAt: t.down, recsAt: t.rec.recs, bigAt: t.rec.big}
	t.open = true
	if t.n == 1 {
		t.firstAt, t.firstDownAt, t.firstBigAt = at, t.down, t.rec.big
		// После подтверждения или долгого простоя №1 судится как поздний (Episodes,
		// D2Later, без D1): прежний сторож к этому времени уже вышел.
		t.firstLate = t.p.Lifetime && (t.confirmed || at.Sub(t.start) > epIdleMax)
		t.cur.late = t.firstLate
	}
}

// later — эпизод судится как поздний.
func (e *episode) later() bool { return e.n > 1 || e.late }

// scorePend — ожидание по заменённому эпизоду с тенью: ответ пришёл — тень
// ошиблась; срок вышел без ответа — права. Под t.mu.
func (t *episodeTracker) scorePend(now time.Time, final bool) {
	if !t.pendActive {
		return
	}
	switch {
	case respStarted(t.p.Strict, t.down-t.pendDownAt, int(t.rec.big-t.pendBg), !t.rec.broken):
		t.shadowWrong++
	case final || !now.Before(t.pendUntil):
		t.shadowRight++
	default:
		return
	}
	t.pendActive = false
}

// isUpload — запрос-выгрузка не судится: для №1 — как прежде, всего вверх ≥ epReqMax.
func (t *episodeTracker) isUpload(e *episode) bool {
	if e.n == 1 {
		return t.up >= epReqMax
	}
	return e.up >= epReqMax
}

// legacyStall — для эпизода действует прежний D3 (первые 64 КиБ, тишина epD3Quiet).
func (t *episodeTracker) legacyStall(e *episode, now time.Time) bool {
	return e.n == 1 && !e.late && (!t.p.Lifetime || (!t.confirmed && now.Before(e.at.Add(epWindow))))
}

// stallQuiet — какой срок тишины нужен обслуженному эпизоду сейчас (0 — никакой).
func (t *episodeTracker) stallQuiet(e *episode, now time.Time) time.Duration {
	if t.legacyStall(e, now) {
		if t.rec.incomplete64() {
			return epD3Quiet
		}
		return 0
	}
	if t.p.LateStall != ModeOff && !e.lateDone && t.rec.incomplete() {
		return lateStallQuiet
	}
	return 0
}

// Down — байты сервера приложению (включая PrefixDown).
func (t *episodeTracker) Down(b []byte, now time.Time) {
	if len(b) == 0 {
		return
	}
	t.mu.Lock()
	t.rec.feed(b)
	prev := t.down
	t.down += int64(len(b))
	t.lastDown = now
	t.scorePend(now, false)
	wake := false
	if !t.confirmed && t.p.ConfirmNeed > 0 && t.down >= t.p.ConfirmNeed {
		t.confirmed, t.confirmPend = true, true
		wake = true
	}
	if t.open && !t.killed && !t.done {
		e := &t.cur
		if !e.served {
			if prev == e.downAt {
				wake = true // первый байт после запроса
			}
			if respStarted(t.p.Strict, t.down-e.downAt, int(t.rec.big-e.bigAt), !t.rec.broken) {
				e.served, e.servedAt = true, now
				if e.shadowed && !e.scored { // «убил бы», а данные пришли — тень ошиблась
					e.scored = true
					t.shadowWrong++
				}
				if e.n == 1 {
					t.firstServed = true
				}
				if !t.isUpload(e) {
					t.pushServed(e)
				}
				wake = true
			}
		} else if !t.isUpload(e) {
			// Ответ идёт: будим, только если взведённый срок тишины позже нужного.
			if q := t.stallQuiet(e, now); q > 0 {
				if want := now.Add(q); t.next.IsZero() || t.next.After(want) {
					wake = true
				}
			}
		}
	}
	wake = wake && t.signal()
	t.mu.Unlock()
	if wake {
		t.send()
	}
}

func (t *episodeTracker) pushServed(e *episode) {
	if t.nServed == len(t.servedQ) {
		t.servedLost++
		return
	}
	ttfb := e.servedAt.Sub(e.at)
	t.servedQ[t.nServed] = verdict{Kind: vServed, Pos: e.n, Late: e.later(), Ambig: t.pendActive, Up: e.up, Resp: t.down - e.downAt,
		Recs: t.rec.recs - e.recsAt, Since: ttfb, TTFB: ttfb}
	t.nServed++
}

// TakeServed — события Served с TTFB с прошлого вызова (для noteTTFB/laterRing).
func (t *episodeTracker) TakeServed() []verdict {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.nServed == 0 {
		return nil
	}
	out := append([]verdict(nil), t.servedQ[:t.nServed]...)
	t.nServed = 0
	return out
}

// TakeConfirm — перейдён порог подтверждения (true — один раз).
func (t *episodeTracker) TakeConfirm() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.confirmPend
	t.confirmPend = false
	return c
}

// Confirmed — вниз пришло не меньше ConfirmNeed.
func (t *episodeTracker) Confirmed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.confirmed
}

// NeedBase — открытому эпизоду нужен снимок TCP на начало (SetBase).
func (t *episodeTracker) NeedBase() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.open && !t.cur.haveBase && !t.cur.served && !t.killed && !t.done
}

// SetBase — снимок TCP на начало эпизода (для D1); повторный вызов не меняет базу.
func (t *episodeTracker) SetBase(v tcpView) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open && !t.cur.haveBase {
		t.cur.base, t.cur.haveBase = v, true
	}
}

// WantTCP — нужен ли Check снимок TCP (эпизод без ответа).
// Pending — есть неотвеченный судимый эпизод (для защиты от подпора).
func (t *episodeTracker) Pending() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.open && !t.cur.served && !t.cur.judged && !t.killed && !t.done && !t.isUpload(&t.cur)
}

func (t *episodeTracker) WantTCP() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.open && !t.cur.served && !t.killed && !t.done
}

// Done — сторожу больше нечего судить: обрыв выдан, или (без Lifetime) окно
// суда кончилось либо стратегия подтверждена. Пока подтверждение или Served
// не забраны (TakeConfirm/TakeServed), выходить рано — кроме обрыва.
func (t *episodeTracker) Done() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.killed {
		return true
	}
	return (t.done || (!t.p.Lifetime && t.confirmed)) && !t.confirmPend && t.nServed == 0
}

// Episodes — судимых эпизодов.
func (t *episodeTracker) Episodes() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n
}

// FirstReqAt — начало первого запроса (ноль — запроса не было).
func (t *episodeTracker) FirstReqAt() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.firstAt
}

// Check судит открытый эпизод на момент now (tcp — снимок TCP, если WantTCP).
// Возвращает не больше одного вердикта и срок следующего пробуждения (ноль —
// таймер не нужен). После actKill трекер больше ничего не выдаёт.
func (t *episodeTracker) Check(now time.Time, tcp tcpView) (verdict, time.Time) {
	t.mu.Lock()
	t.wakePend = false
	v, next := t.check(now, tcp)
	t.next = next
	// События между TakeConfirm/TakeServed/NeedBase и этим вызовом (relay
	// работает параллельно) не будили сторожа: их сигнал поглотил wakePend,
	// снятый только сейчас. Будим ещё раз, чтобы они не потерялись.
	resend := !t.killed && (t.confirmPend || t.nServed > 0 ||
		(t.open && !t.cur.haveBase && !t.cur.served && !t.done)) && t.signal()
	t.mu.Unlock()
	if resend {
		t.send()
	}
	return v, next
}

func (t *episodeTracker) check(now time.Time, tcp tcpView) (verdict, time.Time) {
	if t.killed || t.done || !t.open {
		return verdict{}, time.Time{}
	}
	if !t.p.Lifetime && t.confirmed { // прежний сторож выходил при подтверждении
		t.done = true
		return verdict{}, time.Time{}
	}
	e := &t.cur
	var next time.Time
	soon := func(at time.Time) {
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	var best verdict
	var bestFlag *bool
	have := false
	offer := func(v verdict, flag *bool) {
		if have && v.Act <= best.Act {
			soon(now) // сработало, но слабее выбранного — на следующей проверке
			return
		}
		if have {
			soon(now)
		}
		best, bestFlag, have = v, flag, true
	}

	since := now.Sub(e.at)
	resp := t.down - e.downAt
	recs := t.rec.recs - e.recsAt
	reqUp := e.up
	if e.n == 1 {
		reqUp = t.up // прежний журнал: всего вверх после ClientHello
	}
	base := verdict{Pos: e.n, Late: e.later(), Up: e.up, Resp: resp, Recs: recs, Since: since}
	t.scorePend(now, false)
	if t.pendActive {
		soon(t.pendUntil)
	}
	if !t.isUpload(e) {
		quiet := now.Sub(t.lastDown)
		if e.served {
			switch {
			case t.legacyStall(e, now):
				if t.rec.incomplete64() {
					if quiet >= epD3Quiet {
						v := base
						v.Kind, v.Act = vD3, actKill
						v.Detail = fmt.Sprintf("ответ %s и встал на %d мс посреди TLS-записи", flowSize(resp), quiet.Milliseconds())
						offer(v, nil)
					} else {
						soon(t.lastDown.Add(epD3Quiet))
					}
				}
			case t.p.LateStall != ModeOff && !e.lateDone && t.rec.incomplete():
				if quiet >= lateStallQuiet {
					v := base
					v.Kind, v.Act = vLateStall, modeAct(t.p.LateStall)
					v.Detail = fmt.Sprintf("запрос №%d: ответ %s и встал на %d мс посреди TLS-записи",
						e.n, flowSize(resp), quiet.Milliseconds())
					offer(v, &e.lateDone)
				} else {
					soon(t.lastDown.Add(lateStallQuiet))
				}
			}
		} else {
			// D1: после запроса подтверждение не сдвинулось, был повтор, данные
			// не подтверждены — дольше RTO + 50 мс.
			// Для поздних D1 нет: после простоя радио (DRX/RRC) пробный повтор и
			// задержка подтверждения — норма; поздние судит D2 по d2Later.
			if !e.judged && !e.noD1 && e.haveBase && !e.later() {
				switch {
				case !e.base.OK:
					e.noD1 = true
				case tcp.OK && tcp.BytesAcked != e.base.BytesAcked:
					e.noD1 = true // подтверждение сдвинулось — D1 для эпизода уже невозможен
				default:
					thr := epD1Min
					if tcp.OK {
						thr = max(tcp.RTO+50*time.Millisecond, epD1Min)
					}
					if tcp.OK && tcp.Unacked > 0 && tcp.TotalRetrans > e.base.TotalRetrans && since >= thr {
						v := base
						v.Kind, v.Act = vD1, actKill
						if e.later() {
							v.Act = modeAct(t.p.Episodes)
						}
						v.Detail = fmt.Sprintf("запрос %s не подтверждён, повторов +%d, rto %d мс, через %d мс", flowSize(reqUp),
							tcp.TotalRetrans-e.base.TotalRetrans, tcp.RTO.Milliseconds(), since.Milliseconds())
						if e.n > 1 {
							v.Detail = fmt.Sprintf("запрос №%d: %s", e.n, v.Detail)
						}
						offer(v, &e.judged)
					} else if since < thr {
						soon(e.at.Add(thr))
					} else {
						soon(now.Add(d1Recheck))
					}
				}
			}
			// D2: срок вышел без ответа (с заголовками — метка D2-заголовки).
			if !e.judged {
				d2 := t.p.D2First
				if e.later() {
					d2 = t.p.D2Later
				}
				if dl := e.at.Add(d2); !now.Before(dl) {
					v := base
					v.Kind, v.Act = vD2None, actKill
					if resp > 0 {
						v.Kind = vD2Hdr
					}
					if e.later() {
						v.Act = modeAct(t.p.Episodes)
						if resp > 0 {
							v.Act = actNone // поздние короткие ответы бывают законны (SABR) — только журнал
						}
					}
					v.Detail = fmt.Sprintf("запрос %s, ответа нет %d мс (срок %d мс), после запроса ↓%s в %d записях", flowSize(reqUp),
						since.Milliseconds(), d2.Milliseconds(), flowSize(resp), recs)
					if tcp.OK && e.haveBase && e.base.OK {
						v.Detail += fmt.Sprintf(", неподтв. %d, повторов +%d", tcp.Unacked, tcp.TotalRetrans-e.base.TotalRetrans)
					}
					if e.n > 1 {
						v.Detail = fmt.Sprintf("запрос №%d: %s", e.n, v.Detail)
					}
					offer(v, &e.judged)
				} else {
					soon(dl)
				}
			}
			// Быстрый D2-заголовки: служебные записи дочитаны, сокет пуст, тишина.
			if t.p.HeadersKill != ModeOff && !e.hdrDone && resp > 0 && e.up >= hdrReqMin && recs >= 1 && !t.rec.broken &&
				!t.rec.complete() {
				// Кусок кончился посреди записи: следующие куски не будят сторожа —
				// проверить ещё раз после положенной тишины.
				soon(t.lastDown.Add(hdrQuiet))
			}
			if t.p.HeadersKill != ModeOff && !e.hdrDone && resp > 0 && e.up >= hdrReqMin && recs >= 1 && t.rec.complete() {
				due := e.at.Add(hdrMinAge)
				if q := t.lastDown.Add(hdrQuiet); q.After(due) {
					due = q
				}
				switch {
				case now.Before(due):
					soon(due)
				case tcp.OK && tcp.Unacked == 0 && tcp.NotSent == 0:
					v := base
					v.Kind, v.Act = vD2Hdr, modeAct(t.p.HeadersKill)
					v.Detail = fmt.Sprintf("запрос №%d %s: заголовки ↓%s в %d записях, тишина %d мс через %d мс",
						e.n, flowSize(e.up), flowSize(resp), recs, quiet.Milliseconds(), since.Milliseconds())
					offer(v, &e.hdrDone)
				default:
					soon(now.Add(d1Recheck))
				}
			}
		}
	}
	if have {
		if best.Act == actKill {
			t.killed, t.kill = true, best
			return best, time.Time{}
		}
		*bestFlag = true
		if best.Act == actShadow {
			t.shadows++
			if bestFlag == &e.judged {
				e.shadowed, e.shadowAt = true, now
			}
		}
	}
	if !t.p.Lifetime {
		// Окно суда прежнего сторожа — epWindow от запроса.
		if end := e.at.Add(epWindow); !now.Before(end) {
			t.done = true
			next = time.Time{}
		} else {
			soon(end)
		}
	}
	return best, next
}

// scoreShadow — эпизод с тенью D1/D2 закончился (заменён следующим или конец
// соединения) без данных: тень была права. Под t.mu.
func (t *episodeTracker) scoreShadow(e *episode, serverClosed bool, now time.Time) {
	if e.shadowed && !e.scored && !e.served {
		e.scored = true
		// Закрыло само приложение вскоре после тени (ушёл, перемотал) — не знаем.
		if serverClosed || !now.Before(e.shadowAt.Add(shadowScoreWindow)) {
			t.shadowRight++
		}
	}
}

// TakeShadow — точность тени D1/D2 с прошлого вызова: верных и ошибочных «убил бы».
func (t *episodeTracker) TakeShadow() (right, wrong int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	right, wrong = t.shadowRight, t.shadowWrong
	t.shadowRight, t.shadowWrong = 0, 0
	return
}

// End — итог соединения (вместо afterBypass): сервер оборвал (serverRST) или
// закрыл первым (serverFIN) соединение после запроса раньше, чем отдал
// ConfirmNeed. Смерти нет: без запроса, позже epWindow от первого запроса,
// после подтверждения или обрыва сторожем. Ответ начался: штатное закрытие на
// границе записи — не смерть, сброс или посреди записи — D3; иначе D2.
// Act: actKill — учесть смерть; для позднего эпизода (Lifetime) — по Episodes.
// Detail — «(после запроса …): запрос …, ответ …»: вызывающий дописывает спереди
// «сервер оборвал через <длительность соединения> » (как прежний afterBypass).
func (t *episodeTracker) End(serverRST, serverFIN bool, now time.Time) verdict {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.scoreShadow(&t.cur, serverRST || serverFIN, now)
	t.scorePend(now, serverRST || serverFIN || !now.Before(t.pendUntil))
	t.pendActive = false
	if t.killed || t.n == 0 || !(serverRST || serverFIN) {
		t.done = true
		return verdict{}
	}
	t.done = true
	resp := t.down - t.firstDownAt
	since := now.Sub(t.firstAt)
	if since <= epWindow && t.down < t.p.ConfirmNeed {
		started := t.firstServed || respStarted(t.p.Strict, resp, int(t.rec.big-t.firstBigAt), !t.rec.broken)
		act := actKill
		if t.firstLate {
			act = modeAct(t.p.Episodes)
		}
		v := verdict{Act: act, Pos: 1, Late: t.firstLate, Up: t.up, Resp: resp, Since: since,
			Detail: fmt.Sprintf("(после запроса %s): запрос %s, ответ %s", since.Round(100*time.Millisecond),
				flowSize(t.up), flowSize(t.down))}
		switch {
		case started:
			if !serverRST && !t.rec.incomplete64() {
				return verdict{} // ответ дочитан, сервер закрыл штатно
			}
			v.Kind = vD3
		case resp > 0:
			v.Kind = vD2Hdr
		default:
			v.Kind = vD2None
		}
		t.final = v
		return v
	}
	// Lifetime: «сервер молча оборвал» неотвеченный поздний запрос.
	e := &t.cur
	// Тень (observe) уже судила его — но итог «сервер молча оборвал» всё равно
	// нужен для здоровья узла (этап 2); убит сторожем — сюда не дойдём (killed).
	if t.p.Lifetime && t.open && e.n > 1 && !e.served && !t.isUpload(e) {
		resp := t.down - e.downAt
		since := now.Sub(e.at)
		if resp == 0 && since >= t.p.D2Later {
			v := verdict{Kind: vD2None, Act: modeAct(t.p.Episodes), Pos: e.n, Up: e.up, Since: since,
				Detail: fmt.Sprintf("запрос №%d %s, ответа нет %d мс, сервер оборвал", e.n, flowSize(e.up), since.Milliseconds())}
			t.final = v
			return v
		}
	}
	return verdict{}
}

// Summary — для строки потока: «эпизодов 7 (малых 2), убит на №5 D2-пусто».
func (t *episodeTracker) Summary() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n == 0 && t.smal == 0 && t.reqs == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "эпизодов %d", t.n)
	if t.smal > 0 {
		fmt.Fprintf(&b, " (малых %d)", t.smal)
	}
	if t.reqs > t.n {
		fmt.Fprintf(&b, ", несудимых запросов %d", t.reqs-t.n)
	}
	if t.shadows > 0 {
		fmt.Fprintf(&b, ", тень %d", t.shadows)
	}
	switch {
	case t.killed:
		fmt.Fprintf(&b, ", убит на №%d %s", t.kill.Pos, t.kill.Kind)
	case t.final.Kind != vNone:
		fmt.Fprintf(&b, ", итог на №%d: %s", t.final.Pos, t.final.Kind)
	}
	return b.String()
}
