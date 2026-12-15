package tunnel

// Карантин открытого соединения (watch.liveQuarantine) — чистая логика без
// gVisor и таймеров: тесты идут и на Windows.
//
// Карантин узла (nodes.go, admitNode) отказывает только НОВЫМ соединениям (RST
// на SYN). Но плеер часто шлёт новый запрос по соединению, открытому к узлу
// раньше, — когда узел уже молчал и попал в карантин; тогда он ждёт до вердикта
// D2 сторожа (1,5–2 с). Здесь — суд над таким запросом в момент его открытия:
//
//	кандидат — эпизод строгого видеосоединения, начатый, когда соединению
//	(трекеру — он создаётся после рукопожатия) больше lqMinAge: №≥2 или №1
//	заранее открытого и простоявшего соединения. Свежий первый запрос — нет;
//	выгрузка (isUpload) — нет;
//	уровень узла — liveNodes.State (снимок кэша здоровья, вне мьютекса трекера):
//	карантин/хронический — «карантин», подозрение — «подозрение» (отдельно, чтобы
//	порог выбрать по журналу), испытание/здоров — не кандидат (только счёт
//	запросов для знаменателя), исключение — не судится вовсе; ответ начался до
//	снимка — не судится (RST опоздал бы);
//	observe — строка «карантин-тень» и точность: ВЕРНО, если ни байта на запрос
//	не было до вердикта D1/D2 по нему / RST сторожа / закрытия сервером / нового
//	запроса или закрытия приложением после срока D2 / 10 с (ожидание — от
//	запроса до этого момента: столько сберёг бы RST); ОШИБКА, если ответ
//	начался (ожидание — до его начала); НЕЯСНО — короткий ответ (данные были, но
//	не ответ: законный короткий SABR или заголовки — сторож сам их не рвёт),
//	приложение закрыло соединение или послало новый запрос раньше срока D2,
//	запрос оказался выгрузкой;
//	on — «карантин» получает RST сразу (vLiveQuar: не смерть, не событие узла, не
//	замер TTFB), не чаще раза в liveKillGap на узел (TakeKill) и не при защите
//	узла (Hold: соединение — проба узла, режим уровня узла не on (карантин в
//	тени при watch.quarantine=observe, хронический — при chronic=observe),
//	сверх лимита, предохранитель сети, живой поток) — тогда тень.
//	«Подозрение» в режиме on — только тень; с watch.liveQuarSuspect (опыт ABBA)
//	— RST, как «карантин»: те же Hold (проба узла, карантин узла не on, сверх
//	лимита, предохранитель, живой поток), тот же предел на узел; строка RST —
//	«(узел подозрение…) …; подозрение (liveQuarSuspect)», в строке потока —
//	«№N подозрение RST». Ни смерти, ни события здоровья узла.

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"dev.zvpn/core/internal/nodehealth"
)

const (
	// lqMinAge — эпизод, начатый позже этого после создания соединения, —
	// запрос по уже открытому соединению.
	lqMinAge = time.Second
	// lqScoreWindow — дольше ждать данных не будем: тишина была.
	lqScoreWindow = 10 * time.Second
	// lqResN — сколько исходов помнить для строки потока.
	lqResN = 8
	// liveKillGap — не чаще одного RST карантина открытого соединения на узел.
	liveKillGap = 2 * time.Second
)

// liveClass — уровень узла для карантина открытого соединения.
type liveClass uint8

const (
	lqSkip      liveClass = iota // не судится: исключение (watch.nodeExempt)
	lqHealthy                    // здоров или записи нет
	lqProbation                  // испытание (и хронический при chronic=off)
	lqSuspect                    // подозрение — кандидат тени (RST — при LiveQuarSuspect)
	lqQuar                       // карантин или хронический — кандидат RST
)

func (c liveClass) String() string {
	switch c {
	case lqHealthy:
		return "здоров"
	case lqProbation:
		return "испытание"
	case lqSuspect:
		return "подозрение"
	case lqQuar:
		return "карантин"
	}
	return "исключение"
}

// liveNode — уровень узла соединения сейчас.
type liveNode struct {
	Class liveClass
	Desc  string // для журнала: «карантин, осталось 25 с, L1»
	Hold  string // режим on не рвёт (защита узла как у отказа на SYN): причина
}

// liveNodes — узел соединения в кэше здоровья (туннель: liveNodeLookup; тесты — подделка).
type liveNodes interface {
	State() liveNode
	// TakeKill — можно ли дать RST сейчас (предел на узел); true — место занято.
	TakeKill(now time.Time) bool
}

// classifyLive — класс узла по снимку кэша здоровья. q, chronic — режимы
// карантина и хронического уровня соединения (nodeCtx): при chronic=off
// хронические записи переводятся в испытание (Admit не отказывает им) — здесь
// так же; режим уровня не on (Admit только в тени) — Hold. probe — соединение
// заняло слот пробы узла (Admit: проба хронического, «приложение настаивает»):
// его запросы не рвём — Hold. У подозрения Hold — как у карантина (нужен только
// при watch.liveQuarSuspect): режим уровня — режим карантина q.
func classifyLive(v nodehealth.NodeView, q, chronic nodehealth.Mode, probe bool) liveNode {
	if v.Exempt {
		return liveNode{Class: lqSkip, Desc: "в списке исключений"}
	}
	if !v.Known {
		return liveNode{Class: lqHealthy, Desc: "здоров"}
	}
	st := v.State
	chron := st == nodehealth.Chronic || st == nodehealth.ChronicProbe
	if chron && chronic == nodehealth.Off {
		st, chron = nodehealth.Probation, false
	}
	desc := st.String()
	if v.Left > 0 {
		desc += ", осталось " + v.Left.Round(time.Second).String()
	}
	if chron && v.Level > 0 {
		desc += fmt.Sprintf(", L%d", v.Level)
	}
	hold := func() string {
		switch {
		case probe:
			return "проба узла"
		case !chron && q != nodehealth.On:
			return "карантин узла в тени"
		case chron && chronic != nodehealth.On:
			return "хронический в тени"
		case v.OverCap:
			return "сверх лимита сети"
		case v.Breaker:
			return "предохранитель сети"
		case v.Active:
			return "живой поток"
		}
		return ""
	}
	switch st {
	case nodehealth.Quarantined, nodehealth.Chronic, nodehealth.ChronicProbe:
		return liveNode{Class: lqQuar, Desc: desc, Hold: hold()}
	case nodehealth.Suspect:
		return liveNode{Class: lqSuspect, Desc: desc, Hold: hold()}
	case nodehealth.Probation:
		return liveNode{Class: lqProbation, Desc: desc}
	}
	return liveNode{Class: lqHealthy, Desc: desc}
}

// liveKillLimiter — не чаще одного RST на узел за gap. Потокобезопасен.
type liveKillLimiter struct {
	mu   sync.Mutex
	last map[nodehealth.Key]time.Time
}

func (l *liveKillLimiter) take(k nodehealth.Key, now time.Time, gap time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if at, ok := l.last[k]; ok && now.Sub(at) < gap && !now.Before(at) {
		return false
	}
	if l.last == nil || len(l.last) > 1024 {
		l.last = map[nodehealth.Key]time.Time{}
	}
	l.last[k] = now
	return true
}

// lqOut — исход кандидата.
type lqOut uint8

const (
	lqRight   lqOut = iota // ни байта на запрос до решения: RST был бы верен
	lqWrong                // ответ начался: RST был бы ошибкой
	lqUnknown              // не знаем: короткий ответ, закрыло приложение / новый запрос до срока D2, выгрузка
)

// lqResult — исход кандидата для строки потока.
type lqResult struct {
	pos    int
	class  liveClass
	killed bool
	out    lqOut
	wait   time.Duration // запрос → начало ответа (ошибка) или → решение (верно, неясно)
	why    string        // чем решено: данные, D1, D2, RST, конец, 10 с, новый запрос; неясно — причина
	late   time.Duration // верно, а ответ всё же начался позже: через столько после запроса (0 — нет)
}

// liveCounts — счётчики с прошлого TakeLive (имена — как у stats.LiveQr*).
// Seen = Quar{Right,Wrong,Unknown} + Susp{Right,Wrong,Unknown} + Killed (+ ещё
// не решённые); KilledSusp — из Killed: RST подозрения (watch.liveQuarSuspect).
type liveCounts struct {
	Seen, QuarRight, QuarWrong, QuarUnknown, SuspRight, SuspWrong, SuspUnknown, SaveMsSum, SaveN, LateData,
	ReqHealthy, ReqProbation, Killed, KilledSusp, Limited int64
}

// liveState — состояние трекера для карантина открытого соединения (под t.mu).
type liveState struct {
	pend bool // открыт эпизод-кандидат по возрасту: нужен уровень узла (LiveQuar)
	c    liveCounts
	res  [lqResN]lqResult
	nRes int
	more int // исходов сверх lqResN
}

// lqEligible — эпизод, начатый в at, судится по уровню узла. Под t.mu.
func (t *episodeTracker) lqEligible(at time.Time) bool {
	return t.p.LiveQuar != ModeOff && t.p.Nodes != nil && t.p.Strict && at.Sub(t.start) > lqMinAge
}

// lqAdd — запомнить исход для строки потока; индекс или -1 (сверх lqResN). Под t.mu.
func (t *episodeTracker) lqAdd(r lqResult) int {
	if t.lq.nRes == lqResN {
		t.lq.more++
		return -1
	}
	t.lq.res[t.lq.nRes] = r
	t.lq.nRes++
	return t.lq.nRes - 1
}

// lqScore — исход кандидата e в at (why — чем решено): lqRight — ответа не
// было, lqWrong — ответ начался в at, lqUnknown — не знаем (why — почему).
// «Верно» без RST сторожа при байтах после запроса — «неясно: короткий ответ»
// (законный короткий SABR или заголовки: поздний D2-заголовки сторож сам не
// рвёт); выгрузка — «неясно». Один раз на эпизод. Под t.mu.
func (t *episodeTracker) lqScore(e *episode, out lqOut, at time.Time, why string) {
	if e.lq <= lqProbation || e.lqDone {
		return
	}
	e.lqDone = true
	if t.isUpload(e) {
		out, why = lqUnknown, "выгрузка"
	} else if resp := t.down - e.downAt; out == lqRight && why != "RST" && resp > 0 {
		out, why = lqUnknown, "короткий ответ "+flowSize(resp)
	}
	e.lqRight = out == lqRight
	wait := min(max(at.Sub(e.at), 0), lqScoreWindow)
	quar := e.lq == lqQuar
	c := &t.lq.c
	switch {
	case out == lqRight && quar:
		c.QuarRight++
		c.SaveMsSum += wait.Milliseconds()
		c.SaveN++
	case out == lqRight:
		c.SuspRight++
	case out == lqWrong && quar:
		c.QuarWrong++
	case out == lqWrong:
		c.SuspWrong++
	case quar:
		c.QuarUnknown++
	default:
		c.SuspUnknown++
	}
	e.lqIdx = t.lqAdd(lqResult{pos: e.n, class: e.lq, out: out, wait: wait, why: why})
}

// lqQuiet — неотвеченный кандидат e кончился в at без вердикта сторожа
// (новый запрос по соединению, конец соединения): верно, если закрыл сервер
// или срок D2 по запросу уже вышел; иначе приложение не стало ждать —
// исход неясен (как у тени D1/D2, scoreShadow). Под t.mu.
func (t *episodeTracker) lqQuiet(e *episode, serverClosed bool, at time.Time, why, unknown string) {
	d2 := t.p.D2First
	if e.later() {
		d2 = t.p.D2Later
	}
	if serverClosed || !at.Before(e.at.Add(d2)) {
		t.lqScore(e, lqRight, at, why)
	} else {
		t.lqScore(e, lqUnknown, at, unknown)
	}
}

// lqServed — на запрос e пришли данные (Down). Под t.mu.
func (t *episodeTracker) lqServed(e *episode, now time.Time) {
	if e.lq <= lqProbation {
		return
	}
	if !e.lqDone {
		t.lqScore(e, lqWrong, now, "данные")
		return
	}
	if e.lqRight && !e.lqLate {
		// Верно по вердикту/сроку, а данные всё же пошли позже: для разбора.
		e.lqLate = true
		t.lq.c.LateData++
		if e.lqIdx >= 0 {
			t.lq.res[e.lqIdx].late = max(now.Sub(e.at), time.Millisecond)
		}
	}
}

// LiveQuar — уровень узла для только что открытого эпизода-кандидата (по
// возрасту соединения). Вызывается горутиной сторожа на каждом пробуждении (до
// Check и до отсрочки по подпору): без кандидата — ничего. Уровень берётся вне
// мьютекса трекера. Вердикт vLiveQuar: actShadow — строка «карантин-тень»
// (observe, подозрение без LiveQuarSuspect, предел или защита в on), actKill —
// RST (on): после него трекер больше ничего не выдаёт.
func (t *episodeTracker) LiveQuar(now time.Time) verdict {
	t.mu.Lock()
	if !t.lq.pend {
		t.mu.Unlock()
		return verdict{}
	}
	t.lq.pend = false
	n := t.cur.n
	t.mu.Unlock()
	ln := t.p.Nodes.State()
	t.mu.Lock()
	defer t.mu.Unlock()
	e := &t.cur
	if e.n != n || !t.open || t.killed || t.done || t.isUpload(e) || ln.Class == lqSkip {
		return verdict{}
	}
	switch ln.Class {
	case lqHealthy:
		t.lq.c.ReqHealthy++
		return verdict{}
	case lqProbation:
		t.lq.c.ReqProbation++
		return verdict{}
	}
	if e.served {
		// Ответ начался до снимка уровня: RST и в режиме on опоздал бы — не судим.
		return verdict{}
	}
	e.lq = ln.Class
	t.lq.c.Seen++
	v := verdict{Kind: vLiveQuar, Act: actShadow, Pos: e.n, Late: e.later(), Up: e.up, Resp: t.down - e.downAt,
		Recs: t.rec.recs - e.recsAt, Since: now.Sub(e.at)}
	v.Detail = fmt.Sprintf("(узел %s): запрос %s, соединению %.1f с", ln.Desc, flowSize(e.up), e.at.Sub(t.start).Seconds())
	if t.p.LiveQuar == ModeOn && (ln.Class == lqQuar || ln.Class == lqSuspect && t.p.LiveQuarSuspect) {
		switch {
		case ln.Hold != "":
			t.lq.c.Limited++
			v.Detail += "; не рвём: " + ln.Hold
		case !t.p.Nodes.TakeKill(now):
			t.lq.c.Limited++
			v.Detail += "; не рвём: предел RST узла"
		default:
			v.Act = actKill
			e.lqDone = true
			t.lq.c.Killed++
			if ln.Class == lqSuspect {
				t.lq.c.KilledSusp++
				v.Detail += "; подозрение (liveQuarSuspect)"
			}
			t.lqAdd(lqResult{pos: e.n, class: e.lq, killed: true})
			t.killed, t.kill = true, v
		}
	}
	return v
}

// TakeLive — счётчики карантина открытого соединения с прошлого вызова.
func (t *episodeTracker) TakeLive() liveCounts {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.lq.c
	t.lq.c = liveCounts{}
	return c
}

// LiveSummary — для строки потока: «карантин-тень: №2 подозрение верно 1800 мс,
// №3 карантин ошибка данные 240 мс, №4 карантин неясно 80 мс (закрыло
// приложение)»; RST режима on — «№3 карантин RST»; "" — кандидатов не было.
func (t *episodeTracker) LiveSummary() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lq.nRes == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("карантин-тень: ")
	for i, r := range t.lq.res[:t.lq.nRes] {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "№%d %s ", r.pos, r.class)
		switch {
		case r.killed:
			b.WriteString("RST")
		case r.out == lqUnknown:
			fmt.Fprintf(&b, "неясно %d мс (%s)", r.wait.Milliseconds(), r.why)
		case r.out == lqRight:
			fmt.Fprintf(&b, "верно %d мс", r.wait.Milliseconds())
			if r.why != "D2" {
				fmt.Fprintf(&b, " (%s)", r.why)
			}
			if r.late > 0 {
				fmt.Fprintf(&b, " (данные позже, %d мс)", r.late.Milliseconds())
			}
		default:
			fmt.Fprintf(&b, "ошибка данные %d мс", r.wait.Milliseconds())
		}
	}
	if t.lq.more > 0 {
		fmt.Fprintf(&b, ", ещё %d", t.lq.more)
	}
	return b.String()
}
