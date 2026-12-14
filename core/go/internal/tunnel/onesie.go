package tunnel

// Onesie по сроку (F2) — чистая логика без gVisor: тесты идут и на Windows.
//
// На старте видео первый запрос приложения уходит на стартовый узел сети
// (redirector выдаёт один и тот же rr*---sn-*): POST /initplayback (Onesie),
// ~8,5–9,5 КБ вверх, первым запросом свежего TLS-соединения. Сервер отдаёт ответ
// медленно и закрывает его сам (close_notify, затем FIN) через ~4,15 с после
// запроса; воспроизведение начинается ~1,1 с после закрытия. Гипотеза F2: обрыв
// ответа (RST приложению) через T после запроса, когда часть ответа уже пришла,
// заставит приложение идти дальше раньше. Сначала — тень (профиль каждого
// кандидата), потом ABBA on/off.
//
// Кандидат — строгое видеосоединение (узел rr*---sn-*), эпизод №1 — первый
// запрос свежего соединения (до него ни одного малого всплеска, не позже
// epIdleMax и не после подтверждения), всплеск запроса onesieUpMin…onesieUpMax.
// Профиль (episodeTracker.os, под t.mu): байты ответа к отметкам onesieMarks,
// первый байт вниз, начало данных, конец сервером (close_notify — запись длиной
// 19; FIN — время чтения EOF сервера, relay.Opts.ObserveEOF; RST — по итогу
// соединения), всего байт ответа, закрыло ли приложение первым, был ли второй
// запрос по соединению (всплеск ≥ epSmallMin после начала данных или ≥ epReqMin).
// Отметки считаются без таймеров: кусок вниз позже отметки фиксирует байты до
// него, остальное — в итоге (End).
//
// Режим on: в request+T ответ идёт с данными (Served), сервер его не закончил
// (ни close_notify последней записью, ни FIN), второго запроса не было — RST
// приложению (вердикт vOnesieCut). Это не смерть: ни здоровья узла, ни
// откладывания стратегии, ни замеров TTFB. Без данных к сроку — не режем (это
// дело правил D2). Режим on по умолчанию режет только «известные» стартовые
// узлы сети (onesieHosts) — остальные судятся в тени; Watch.OnesieCutAll —
// резать и новые.
//
// Режется только старт, а не узел (onesieHosts.cand — с первым байтом ответа):
// не режем кандидата, если к узлу в сети был другой кандидат ближе
// onesieStartGap (запросы после Onesie — уже не старт; два соединения разом —
// режется одно), был обрыв ближе onesieRetryWin (повтор приложения после
// обрыва — второй раз не режем) или запрос вне onesieCutUpMin…onesieCutUpMax.
// Тень применяет те же запреты: «обрезал бы» — ровно то, что обрезал бы on.

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	onesieUpMin = 6 << 10  // запрос кандидата не меньше
	onesieUpMax = 16 << 10 // и не больше
	// Режется только запрос onesieCutUpMin…onesieCutUpMax (замер: 8,5–9,5 КиБ);
	// прочие кандидаты — только профиль.
	onesieCutUpMin = 8 << 10
	onesieCutUpMax = 11 << 10
	// onesieStartGap — другой кандидат к тому же узлу сети ближе этого — не старт.
	onesieStartGap = 10 * time.Second
	// onesieRetryWin — кандидат к узлу ближе этого после обрыва на нём — повтор
	// приложения: не режем.
	onesieRetryWin = 30 * time.Second
	// onesieSaveMax — сервер закончил позже этого после запроса — экономию не
	// считаем (не похоже на Onesie, исказило бы среднее).
	onesieSaveMax = 10 * time.Second
	// onesieCloseRec — длина записи close_notify в TLS 1.3 (alert 2 Б + тип 1 Б + тег 16 Б).
	onesieCloseRec = 19
	// onesieCutDef — срок по умолчанию (Watch.OnesieCutMs = 0).
	onesieCutDef = 2000 * time.Millisecond
	// onesieCutLate — сторож проснулся позже срока больше чем на столько — не режем
	// (ответ мог вот-вот кончиться сам).
	onesieCutLate = 500 * time.Millisecond
	// Узел запоминается как стартовый (Onesie), если сервер сам закончил ответ
	// кандидата через onesieLearnMin…onesieLearnMax после запроса, ответ ≥ onesieLearnBytes.
	onesieLearnMin   = 3000 * time.Millisecond
	onesieLearnMax   = 5500 * time.Millisecond
	onesieLearnBytes = 1 << 10
	// Пределы памяти стартовых узлов: на сеть и сетей всего.
	onesieHostsPerNet = 16
	onesieNetsMax     = 32
	// onesieRecentMax — предел недавних кандидатов/обрывов (узел × сеть).
	onesieRecentMax = 256
)

// onesieMarks — отметки профиля от запроса (подписи — onesieMarkName).
var onesieMarks = [...]time.Duration{1000 * time.Millisecond, 1500 * time.Millisecond, 2000 * time.Millisecond,
	2500 * time.Millisecond, 3000 * time.Millisecond}

var onesieMarkName = [len(onesieMarks)]string{"к1с", "к1.5с", "к2с", "к2.5с", "к3с"}

// Состояние профиля.
const (
	osIdle    uint8 = iota // запроса ещё не было
	osPending              // эпизод №1 открыт, всплеск запроса ещё идёт
	osCand                 // кандидат
	osNo                   // не кандидат
)

// Почему кандидата не режем (не по сроку).
const (
	skipNone     uint8 = iota
	skipSize           // запрос вне onesieCutUpMin…onesieCutUpMax
	skipRepeat         // не первый кандидат к узлу (ближе onesieStartGap)
	skipAfterCut       // повтор после обрыва на узле (ближе onesieRetryWin)
)

// onesieEnd — чем кончился ответ кандидата.
type onesieEnd uint8

const (
	oeNone  onesieEnd = iota
	oeClose           // сервер: close_notify
	oeFIN             // сервер: FIN без close_notify (время — чтение EOF сервера)
	oeRST             // сервер: RST
	oeApp             // закрыло приложение
	oeCut             // обрезан по сроку (режим on)
	oeKill            // оборван сторожем по другому правилу
)

// byServer — конец ответа выдал сервер.
func (e onesieEnd) byServer() bool { return e == oeClose || e == oeFIN || e == oeRST }

func (e onesieEnd) String() string {
	switch e {
	case oeClose:
		return "close_notify"
	case oeFIN:
		return "FIN"
	case oeRST:
		return "RST"
	}
	return ""
}

// onesieProf — профиль кандидата (поле episodeTracker, под его мьютексом).
type onesieProf struct {
	state          uint8
	at             time.Time // начало всплеска-запроса
	up             int64
	downAt, bigAt  int64 // база на начало запроса
	firstAt        time.Time
	dataAt         time.Time
	marks          [len(onesieMarks)]int64 // -1 — нет
	resp           int64                   // байт ответа (до второго запроса)
	secondAt       time.Time               // второй запрос по соединению
	closeAt        time.Time               // запись close_notify (последняя запись — длины 19)
	finAt, appAt   time.Time               // EOF сервера (FIN) / приложения — когда прочитан
	cutAt          time.Time               // обрезан (режим on)
	cutSkip        bool                    // срок прошёл без обрыва — больше не судим
	gated          bool                    // узел опрошен (onesieHosts.cand)
	skip           uint8                   // skip*: почему не режем
	prevGap        time.Duration           // до прошлого кандидата к узлу; -1 — не было
	cutGap         time.Duration           // от обрыва на узле; -1 — не было
	end            onesieEnd
	endAt          time.Time
	final          bool
	wouldCut, self bool
	spared         bool          // по сроку обрезал бы, но skip запрещает
	save           time.Duration // конец сервером − срок у «обрезал бы»; -1 — неизвестно
}

// OnesieResult — итог профиля для счётчиков и памяти стартовых узлов.
type OnesieResult struct {
	Cand     bool // соединение — кандидат
	Known    bool // узел известен как стартовый (на момент соединения)
	WouldCut bool // в срок ответ шёл с данными и резать можно (включая обрезанные)
	Cut      bool // обрезан (режим on)
	SelfEnd  bool // сервер закончил ответ до срока
	Spared   bool // по сроку обрезал бы, но нельзя: не старт, повтор после обрыва, размер
	Repeat   bool // к узлу был другой кандидат ближе onesieStartGap
	AfterCut bool // кандидат к узлу ближе onesieRetryWin после обрыва на нём
	SaveMs   int64
	Learn    bool // узел годится в стартовые: сервер сам закончил через 3,0–5,5 с
}

// onesieOpen — открыт эпизод №1 (под t.mu).
func (t *episodeTracker) onesieOpen(at time.Time) {
	if t.p.OnesieCut == ModeOff || t.os.state != osIdle {
		return
	}
	o := &t.os
	// Только первый запрос свежего соединения: до него — ни одного малого
	// всплеска; №1 после подтверждения или долгого простоя — не старт.
	if t.smal > 0 || t.confirmed || at.Sub(t.start) > epIdleMax {
		o.state = osNo
		return
	}
	o.state, o.at, o.downAt, o.bigAt, o.save, o.prevGap, o.cutGap = osPending, at, t.down, t.rec.big, -1, -1, -1
	for i := range o.marks {
		o.marks[i] = -1
	}
}

// onesieDecide — всплеск запроса кончился: кандидат ли (под t.mu).
func (t *episodeTracker) onesieDecide() {
	o := &t.os
	if o.state != osPending {
		return
	}
	o.up = t.firstUp()
	if o.up >= onesieUpMin && o.up <= onesieUpMax {
		o.state = osCand
		if o.up < onesieCutUpMin || o.up > onesieCutUpMax {
			o.skip = skipSize
		}
	} else {
		o.state = osNo
	}
}

// onesieGate — первый байт ответа кандидата: отметиться на узле и узнать, был
// ли к нему недавно другой кандидат или обрыв (под t.mu; onesieHosts.mu —
// внутренний замок, в трекер не возвращается).
func (t *episodeTracker) onesieGate() {
	o := &t.os
	o.gated = true
	if t.p.OnesieGate == nil {
		return
	}
	prevCand, prevCut := t.p.OnesieGate(o.at)
	if !prevCand.IsZero() {
		if d := absDur(o.at.Sub(prevCand)); d < onesieStartGap {
			o.prevGap = d
			o.skip = max(o.skip, skipRepeat)
		}
	}
	if !prevCut.IsZero() {
		if d := absDur(o.at.Sub(prevCut)); d < onesieRetryWin {
			o.cutGap = d
			o.skip = skipAfterCut
		}
	}
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// firstUp — байт всплеска эпизода №1.
func (t *episodeTracker) firstUp() int64 {
	if t.cur.n == 1 {
		return t.cur.up
	}
	return t.os.up
}

// onesieUp — новый запрос (всплеск ≥ epReqMin) с началом bat (под t.mu).
func (t *episodeTracker) onesieUp(bat time.Time) {
	o := &t.os
	if o.state == osPending && !bat.Equal(o.at) {
		t.onesieDecide()
	}
	if o.state == osCand && !bat.Equal(o.at) && o.secondAt.IsZero() && !o.final {
		o.secondAt = bat
	}
}

// onesieSmall — всплеск вверх дорос до epSmallMin (под t.mu): после начала
// данных это второй запрос (HPACK сжимает его до 100–800 Б; WINDOW_UPDATE,
// PING и SETTINGS-ACK много меньше). Всплеск начинается только после байта
// вниз (burstDetector), так что продолжение самого запроса сюда не попадёт.
func (t *episodeTracker) onesieSmall(bat time.Time) {
	o := &t.os
	if o.state == osCand && !o.dataAt.IsZero() && !bat.Before(o.dataAt) && o.secondAt.IsZero() && !o.final {
		o.secondAt = bat
	}
}

// onesieEOF — сторона штатно закончила передачу (под t.mu).
func (t *episodeTracker) onesieEOF(server bool, now time.Time) {
	o := &t.os
	if server {
		if o.finAt.IsZero() {
			o.finAt = now
		}
	} else if o.appAt.IsZero() {
		o.appAt = now
	}
}

// onesieDown — кусок вниз в now; prevDown/prevRecs — до него (под t.mu).
func (t *episodeTracker) onesieDown(now time.Time, prevDown, prevRecs int64) {
	o := &t.os
	if o.state == osPending {
		t.onesieDecide() // первый байт вниз закрывает всплеск запроса
	}
	if o.state == osCand && !o.gated {
		t.onesieGate()
	}
	if o.state != osCand || !o.secondAt.IsZero() || !o.cutAt.IsZero() || o.final {
		return
	}
	for i, m := range onesieMarks {
		if o.marks[i] < 0 && now.After(o.at.Add(m)) {
			o.marks[i] = prevDown - o.downAt
		}
	}
	if o.firstAt.IsZero() {
		o.firstAt = now
	}
	o.resp = t.down - o.downAt
	if o.dataAt.IsZero() && respStarted(true, o.resp, int(t.rec.big-o.bigAt), !t.rec.broken) {
		o.dataAt = now
	}
	if t.rec.recs > prevRecs && !t.rec.broken {
		if t.rec.last[recLastN-1] == onesieCloseRec {
			if o.closeAt.IsZero() {
				o.closeAt = now
			}
		} else {
			o.closeAt = time.Time{} // после «закрытия» пошли записи — это было не оно
		}
	}
}

// onesieArmed — режим on ждёт срока по кандидату (сторожу рано выходить).
// Мнимое «закрытие» (запись длины 19 в конце куска) не снимает срок: решает
// сам срок; настоящее закрытие сразу дополняет FIN сервера.
func (t *episodeTracker) onesieArmed() bool {
	o := &t.os
	return t.p.OnesieCut == ModeOn && !t.killed && !o.final && o.state == osCand && o.skip == skipNone &&
		o.cutAt.IsZero() && o.finAt.IsZero() && o.secondAt.IsZero() && !o.cutSkip
}

// onesieCheck — режим on: срок вышел, ответ идёт с данными — обрыв (под t.mu).
// Возвращает вердикт (Kind != vNone — RST) и срок следующей проверки.
func (t *episodeTracker) onesieCheck(now time.Time) (verdict, time.Time) {
	if !t.onesieArmed() {
		return verdict{}, time.Time{}
	}
	o := &t.os
	T := t.p.OnesieCutAt
	dl := o.at.Add(T)
	if now.Before(dl) {
		return verdict{}, dl
	}
	o.cutSkip = true // судим один раз
	if o.dataAt.IsZero() || o.dataAt.After(dl) || now.Sub(dl) > onesieCutLate || !o.closeAt.IsZero() {
		return verdict{}, time.Time{}
	}
	o.cutAt = now
	resp := t.down - o.downAt
	v := verdict{Kind: vOnesieCut, Act: actKill, Pos: 1, Up: o.up, Resp: resp, Recs: t.rec.recs, Since: now.Sub(o.at),
		TTFB: o.dataAt.Sub(o.at)}
	v.Detail = fmt.Sprintf("Onesie: запрос %s, ответ ↓%s за %d мс (данные с %d мс), сервер не закончил — обрыв по сроку %d мс",
		flowSize(o.up), flowSize(resp), v.Since.Milliseconds(), v.TTFB.Milliseconds(), T.Milliseconds())
	return v, time.Time{}
}

// onesieFinal — итог профиля в конце соединения (под t.mu, из End).
func (t *episodeTracker) onesieFinal(serverRST, serverFIN bool, now time.Time) {
	o := &t.os
	if o.state == osPending {
		t.onesieDecide()
	}
	if o.state != osCand || o.final {
		return
	}
	o.final = true
	switch {
	case !o.cutAt.IsZero():
		o.end, o.endAt = oeCut, o.cutAt
	case !o.closeAt.IsZero():
		o.end, o.endAt = oeClose, o.closeAt
	case t.killed:
		o.end, o.endAt = oeKill, now
	case serverRST:
		o.end, o.endAt = oeRST, now
	case serverFIN:
		// После FIN сервера relay ждёт приложение (до halfCloseIdle): время
		// конца — чтение EOF, а не итог соединения.
		o.end, o.endAt = oeFIN, orTime(o.finAt, now)
	default:
		o.end, o.endAt = oeApp, orTime(o.appAt, now)
	}
	stop := o.endAt
	if !o.secondAt.IsZero() && o.secondAt.Before(stop) {
		stop = o.secondAt
	}
	for i, m := range onesieMarks {
		if o.marks[i] < 0 && !o.at.Add(m).After(stop) {
			o.marks[i] = o.resp // после отметки кусков не было: всё пришло к ней
		}
	}
	dl := o.at.Add(t.p.OnesieCutAt)
	second := !o.secondAt.IsZero() && !o.secondAt.After(dl)
	switch {
	case o.end == oeCut:
		o.wouldCut = true
	case o.end.byServer() && !o.endAt.After(dl) && !second:
		o.self = true
	case second, !o.endAt.After(dl):
	case o.dataAt.IsZero() || o.dataAt.After(dl):
	case o.skip != skipNone:
		o.spared = true
	default:
		o.wouldCut = true
		if o.end.byServer() && o.secondAt.IsZero() && o.endAt.Sub(o.at) <= onesieSaveMax {
			o.save = o.endAt.Sub(dl)
		}
	}
}

func orTime(at, def time.Time) time.Time {
	if at.IsZero() {
		return def
	}
	return at
}

// skipText — почему кандидата не режем (для журнала).
func (o *onesieProf) skipText() string {
	switch o.skip {
	case skipSize:
		return fmt.Sprintf("запрос вне %d–%d КиБ", onesieCutUpMin>>10, onesieCutUpMax>>10)
	case skipRepeat:
		return "не первый на узле"
	case skipAfterCut:
		return "повтор после обрыва"
	}
	return ""
}

// OnesieResult — итог профиля (после End).
func (t *episodeTracker) OnesieResult() OnesieResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	o := &t.os
	if o.state != osCand {
		return OnesieResult{}
	}
	r := OnesieResult{Cand: true, Known: t.p.OnesieKnown, WouldCut: o.wouldCut, Cut: o.end == oeCut, SelfEnd: o.self,
		Spared: o.spared, Repeat: o.prevGap >= 0, AfterCut: o.cutGap >= 0, SaveMs: -1}
	if o.save >= 0 {
		r.SaveMs = o.save.Milliseconds()
	}
	if since := o.endAt.Sub(o.at); (o.end == oeClose || o.end == oeFIN) && o.secondAt.IsZero() &&
		since >= onesieLearnMin && since <= onesieLearnMax && o.resp >= onesieLearnBytes {
		r.Learn = true
	}
	return r
}

// OnesieSummary — для строки потока (после End), например:
//
//	onesie: ↑8.5 КБ, первый байт 180 мс, данные 230 мс, к1с 40.0 КБ, к1.5с 120.0 КБ,
//	к2с 210.0 КБ, к2.5с 300.0 КБ, к3с 380.0 КБ, ↓620.0 КБ, конец сервером 4150 мс
//	(close_notify), известный, срок 2000 мс: обрезал бы, экономия 2150 мс
//
// «Первый байт» — любой байт вниз (в TLS 1.3 это часто билет сессии через RTT),
// «данные» — начало ответа (respStarted). Конец: «конец сервером N мс
// (close_notify|FIN|RST)», «закрыло приложение N мс», «обрезан N мс», «оборван
// сторожем N мс». Затем, если были: «второй запрос N мс», «прошлый кандидат к
// узлу N мс назад», «обрыв на узле N мс назад». Итог по сроку: обрезан | обрезал
// бы [, экономия N мс] | обрезал бы, но не режем: <не первый на узле | повтор
// после обрыва | запрос вне 8–11 КиБ> | сам до срока | данных к сроку нет |
// закрыт до срока | второй запрос до срока. "" — не кандидат.
func (t *episodeTracker) OnesieSummary() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	o := &t.os
	if o.state != osCand {
		return ""
	}
	since := func(at time.Time) int64 { return at.Sub(o.at).Milliseconds() }
	var b strings.Builder
	fmt.Fprintf(&b, "onesie: ↑%s", flowSize(o.up))
	if o.firstAt.IsZero() {
		b.WriteString(", первого байта нет")
	} else {
		fmt.Fprintf(&b, ", первый байт %d мс", since(o.firstAt))
	}
	if o.dataAt.IsZero() {
		b.WriteString(", данных нет")
	} else {
		fmt.Fprintf(&b, ", данные %d мс", since(o.dataAt))
	}
	for i, m := range o.marks {
		if m >= 0 {
			fmt.Fprintf(&b, ", %s %s", onesieMarkName[i], flowSize(m))
		}
	}
	fmt.Fprintf(&b, ", ↓%s", flowSize(o.resp))
	switch o.end {
	case oeClose, oeFIN, oeRST:
		fmt.Fprintf(&b, ", конец сервером %d мс (%s)", since(o.endAt), o.end)
	case oeApp:
		fmt.Fprintf(&b, ", закрыло приложение %d мс", since(o.endAt))
	case oeCut:
		fmt.Fprintf(&b, ", обрезан %d мс", since(o.endAt))
	case oeKill:
		fmt.Fprintf(&b, ", оборван сторожем %d мс", since(o.endAt))
	}
	if !o.secondAt.IsZero() {
		fmt.Fprintf(&b, ", второй запрос %d мс", since(o.secondAt))
	}
	if o.prevGap >= 0 {
		fmt.Fprintf(&b, ", прошлый кандидат к узлу %d мс назад", o.prevGap.Milliseconds())
	}
	if o.cutGap >= 0 {
		fmt.Fprintf(&b, ", обрыв на узле %d мс назад", o.cutGap.Milliseconds())
	}
	if t.p.OnesieKnown {
		b.WriteString(", известный")
	} else {
		b.WriteString(", новый")
	}
	dl := o.at.Add(t.p.OnesieCutAt)
	fmt.Fprintf(&b, ", срок %d мс: ", t.p.OnesieCutAt.Milliseconds())
	switch {
	case !o.final:
		b.WriteString("нет итога")
	case o.end == oeCut:
		b.WriteString("обрезан")
	case o.wouldCut:
		b.WriteString("обрезал бы")
		if o.save >= 0 {
			fmt.Fprintf(&b, ", экономия %d мс", o.save.Milliseconds())
		}
	case o.spared:
		b.WriteString("обрезал бы, но не режем: " + o.skipText())
	case o.self:
		b.WriteString("сам до срока")
	case !o.secondAt.IsZero() && !o.secondAt.After(dl):
		b.WriteString("второй запрос до срока")
	case !o.endAt.After(dl):
		b.WriteString("закрыт до срока")
	default:
		b.WriteString("данных к сроку нет")
	}
	return b.String()
}

// onesieHosts — стартовые (Onesie) узлы по сетям: имя из SNI, не больше
// onesieHostsPerNet на сеть (вытесняется давно не встречавшийся), не больше
// onesieNetsMax сетей (сверх — память очищается). Только в памяти туннеля.
//
// recent — недавние кандидаты и обрывы по (сеть, узел): режется только старт
// (onesieStartGap) и не повтор после обрыва (onesieRetryWin). Не больше
// onesieRecentMax записей; сверх — выбрасываются старше onesieRetryWin, затем всё.
type onesieHosts struct {
	mu     sync.Mutex
	m      map[string]map[string]time.Time // сеть → имя → когда последний раз встречен
	recent map[onesieKey]onesieRecent
}

type onesieKey struct{ net, host string }

type onesieRecent struct{ cand, cut time.Time }

// cand — кандидат к узлу с запросом в at: прошлые кандидат и обрыв на узле
// (ноль — не было); at запоминается.
func (h *onesieHosts) cand(nk, host string, at time.Time) (prevCand, prevCut time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.recentOf(nk, host, at)
	prevCand, prevCut = r.cand, r.cut
	if at.After(r.cand) {
		r.cand = at
	}
	h.recent[onesieKey{nk, host}] = r
	return prevCand, prevCut
}

// cutNote — обрыв Onesie на узле в at.
func (h *onesieHosts) cutNote(nk, host string, at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.recentOf(nk, host, at)
	if at.After(r.cut) {
		r.cut = at
	}
	h.recent[onesieKey{nk, host}] = r
}

// recentOf — запись узла; для новой освобождает место (под h.mu).
func (h *onesieHosts) recentOf(nk, host string, at time.Time) onesieRecent {
	k := onesieKey{nk, host}
	if r, ok := h.recent[k]; ok {
		return r
	}
	if h.recent == nil {
		h.recent = map[onesieKey]onesieRecent{}
	}
	if len(h.recent) >= onesieRecentMax {
		for k, r := range h.recent {
			if at.Sub(r.cand) >= onesieRetryWin && at.Sub(r.cut) >= onesieRetryWin {
				delete(h.recent, k)
			}
		}
		if len(h.recent) >= onesieRecentMax {
			clear(h.recent)
		}
	}
	return onesieRecent{}
}

// known — узел запомнен в сети; известный узел отмечается как встреченный в now.
func (h *onesieHosts) known(nk, host string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.m[nk][host]; ok {
		h.m[nk][host] = now
		return true
	}
	return false
}

// learn — запомнить узел; true — узел новый.
func (h *onesieHosts) learn(nk, host string, now time.Time) bool {
	if host == "" {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]map[string]time.Time{}
	}
	hosts := h.m[nk]
	if hosts == nil {
		if len(h.m) >= onesieNetsMax {
			clear(h.m)
		}
		hosts = map[string]time.Time{}
		h.m[nk] = hosts
	}
	_, had := hosts[host]
	if !had && len(hosts) >= onesieHostsPerNet {
		var old string
		var oldAt time.Time
		for k, at := range hosts {
			if old == "" || at.Before(oldAt) {
				old, oldAt = k, at
			}
		}
		delete(hosts, old)
	}
	hosts[host] = now
	return !had
}

// count — узлов в сети (для тестов и журнала).
func (h *onesieHosts) count(nk string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.m[nk])
}
