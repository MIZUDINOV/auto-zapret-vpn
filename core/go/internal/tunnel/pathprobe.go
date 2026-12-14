package tunnel

// Проба пути при тишине узла видео (watch.pathProbe, тень — на исход
// соединения не влияет). Вопрос: тишина после запроса — DPI режет путь (B)
// или сервер не отвечает (C)? Ответ — по настоящему сокету ядра к серверу:
//
//  1. На вердикте сторожа о тишине (D1, D2-пусто, D2-заголовки, D3, поздний D3;
//     тень, журнал или обрыв) — снимок TCP_INFO (до обрыва, если сторож рвёт).
//  2. Сторож рвёт соединение — только вывод по снимку: наши байты висят, ядро
//     повторяет, ACK давно не было — «мёртв», иначе «нет данных: убит».
//  3. Наши данные все подтверждены (unacked 0) — keepalive: SO_KEEPALIVE=1,
//     TCP_KEEPINTVL=1, TCP_KEEPCNT=8, TCP_KEEPIDLE=1 (последним: при тишине
//     дольше 1 с ядро шлёт пробу сразу). Проба keepalive — пустой сегмент с
//     seq = snd_una−1; живой сервер отвечает дубликатом ACK, и last_ack_recv
//     падает почти до нуля, а tcpi_probes сбрасывается. Без ответа probes растёт.
//     При KEEPINTVL=1 ядро шлёт пробу каждую секунду тишины, и last_ack_recv
//     в конце пробы — от последнего ответа: поэтому, пока проба идёт, снимок
//     каждые pathProbePoll до первого ACK; время ответа — от включения
//     keepalive до первого ACK (first = At − last_ack_recv этого снимка).
//     Через pathProbeWait — второй снимок и возврат прежних настроек keepalive.
//     KEEPCNT 8, а не 2: ядро само обрывает соединение после KEEPCNT проб без
//     ответа (tcp_keepalive_timer), а проба не должна менять исход — с 8
//     до обрыва ≥ 9 с, настройки возвращаются через 2 с.
//  4. unacked > 0 — keepalive ядро всё равно не шлёт (есть данные в полёте):
//     вывод по ACK и повторам за то же время.
//
// Вердикты: «мёртв» — наши байты висят дольше RTO (или ядро их повторяет),
// ACK за пробу нет; «жив, сервер молчит» — ACK пришёл (на keepalive или наши
// данные), данных нет (C); «путь встал, keepalive без ответа» — всё
// подтверждено раньше, на keepalive ответа нет — входящий путь встал после
// рукопожатия (типичная заморозка DPI, B) или узла нет; «жив, данные пошли» —
// сервер прислал данные за время пробы; «нет данных: …» — убит, закрыт, нет
// TCP_INFO, мало времени.
//
// Оговорка к «сервер молчит»: ядро сервера ответило на пустой сегмент вне
// окна — малые входящие пакеты проходят. Что приложение сервера само решило
// не слать, это не доказывает: DPI, режущий только данные (большие пакеты,
// после N байт), тоже даст «сервер молчит».
//
// Пределы: проба на эпизод (запрос №N), не больше одной идущей на соединение
// (вердикт другого эпизода, пока идёт прежняя, — пропуск, PathProbeBusy);
// быстрый D2-заголовки в тени не пробуется (часто ошибается; если тишина
// останется, D2 по сроку того же запроса даст свой вердикт). Не больше
// pathProbeMax за pathProbeWin на весь туннель. Горутина пробы живёт не
// дольше pathProbeWait и кончается с концом соединения (relay.Opts.BeforeClose
// — последний снимок, пока сокет открыт).

import (
	"fmt"
	"sync"
	"time"

	"dev.zvpn/core/internal/desync"
)

const (
	pathProbeWait = 2 * time.Second
	// pathProbeJudgeMin — проба короче (соединение кончилось раньше) не делает
	// отрицательных выводов («мёртв», «без ответа»): ответ мог не успеть.
	pathProbeJudgeMin = time.Second
	// pathProbeTol — точность last_* (jiffies: 4–10 мс) и двух снимков.
	pathProbeTol = 30 * time.Millisecond
	// pathProbePoll — шаг снимков до первого ACK на keepalive (следующая проба
	// ядра — через 1 с, её ответ не должен затереть первый; ≤ 20 getsockopt).
	pathProbePoll = 100 * time.Millisecond
	pathProbeMax  = 20
	pathProbeWin  = 10 * time.Second
	// pathProbeSummaryWait — сколько строка потока ждёт вывода пробы (после
	// конца relay проба кончается сразу: BeforeClose или закрытый done).
	pathProbeSummaryWait = 300 * time.Millisecond
)

// pathProbeKA — keepalive на время пробы (секунды; см. заголовок файла).
var pathProbeKA = desync.Keepalive{On: true, Idle: 1, Intvl: 1, Cnt: 8}

type pathVerdict uint8

const (
	pvNoData pathVerdict = iota
	pvDead
	pvAliveSilent
	pvNoKAAck
	pvAliveData
)

func (v pathVerdict) String() string {
	switch v {
	case pvDead:
		return "мёртв"
	case pvAliveSilent:
		return "жив, сервер молчит"
	case pvNoKAAck:
		return "путь встал, keepalive без ответа"
	case pvAliveData:
		return "жив, данные пошли"
	}
	return "нет данных"
}

// pathProbeMode — режим пробы из watch.pathProbe: только узлы видео (strict);
// "" — observe; on не бывает (проверка настроек его отклоняет), а если пришёл —
// как observe: действия у пробы нет.
func pathProbeMode(s string, strict bool) Mode {
	if !strict {
		return ModeOff
	}
	m, _ := ParseMode(s, ModeObserve)
	if m == ModeOn {
		m = ModeObserve
	}
	return m
}

// silenceKind — вердикт сторожа о тишине, по которому нужна проба пути.
func silenceKind(k verdictKind) bool {
	switch k {
	case vD1, vD2None, vD2Hdr, vD3, vLateStall:
		return true
	}
	return false
}

// pathSnap — снимок TCP_INFO исходящего сокета в At.
type pathSnap struct {
	OK bool
	At time.Time
	desync.TCPInfo
}

// kaProbe — что сделали с keepalive.
type kaProbe struct {
	Tried    bool      // пытались включить
	Set      bool      // включили
	At       time.Time // когда включили
	FirstAck time.Time // первый ACK после включения (по снимкам run); ноль — не видели
}

// ackSince — с снимка a до снимка s пришёл ACK: last_ack_recv отстал меньше,
// чем прошло времени, или выросло bytes_acked.
func ackSince(a, s pathSnap) bool {
	return s.LastAckRecv+pathProbeTol < a.LastAckRecv+s.At.Sub(a.At) || (a.HasAcked && s.HasAcked && s.BytesAcked > a.BytesAcked)
}

// kaAnswer — «keepalive ответ через N мс» (или «ACK на новые данные …»).
func kaAnswer(d time.Duration, sent bool) string {
	d = max(0, d)
	if sent {
		return fmt.Sprintf("ACK на новые данные через %d мс", d.Milliseconds())
	}
	return fmt.Sprintf("keepalive ответ через %d мс", d.Milliseconds())
}

// pathResult — вывод пробы.
type pathResult struct {
	V       pathVerdict
	Note    string        // уточнение («убит», «соединение закрыто», «по снимку, убит»)
	Snap    pathSnap      // снимок для чисел журнала: последний удавшийся
	Retrans uint32        // прирост total_retrans за пробу
	KA      string        // «keepalive ответ через N мс» | «keepalive нет» | «keepalive не проверен» | «keepalive не слали» ...
	Wait    time.Duration // от первого снимка до последнего (0 — один снимок)
}

// classifyPath — вывод по снимкам a (на вердикте) и b (в конце пробы).
// killed — сторож рвёт соединение: b нет, только снимок a.
func classifyPath(a, b pathSnap, ka kaProbe, killed bool) pathResult {
	r := pathResult{Snap: a, KA: "keepalive не слали"}
	if !a.OK {
		r.Note = "нет TCP_INFO"
		return r
	}
	if killed {
		// Наши байты висят, ядро повторяет по RTO, ACK не было дольше RTO.
		if a.Unacked > 0 && (a.Retransmits > 0 || a.Backoff > 0) && a.LastAckRecv >= a.RTO {
			r.V, r.Note = pvDead, "по снимку, убит"
		} else {
			r.Note = "убит"
		}
		return r
	}
	if ka.Set {
		// Соединение кончилось раньше вывода: ответа на keepalive не ждали до конца.
		r.KA = "keepalive не проверен"
		if !ka.FirstAck.IsZero() {
			r.KA = kaAnswer(ka.FirstAck.Sub(ka.At), false)
		}
	}
	if !b.OK {
		r.Note = "соединение закрыто"
		return r
	}
	r.Snap = b
	w := b.At.Sub(a.At)
	r.Wait = w
	if b.TotalRetrans > a.TotalRetrans {
		r.Retrans = b.TotalRetrans - a.TotalRetrans
	}
	ackDuring := !ka.FirstAck.IsZero() || ackSince(a, b)
	var dataDuring bool
	if a.HasReceived && b.HasReceived {
		dataDuring = b.BytesReceived > a.BytesReceived
	} else {
		dataDuring = b.LastDataRecv+pathProbeTol < a.LastDataRecv+w
	}
	sentDuring := b.LastDataSent+pathProbeTol < a.LastDataSent+w
	if ka.Set {
		switch {
		case ackDuring:
			// Время ответа — от включения keepalive до первого ACK (снимки run);
			// без них — до последнего ACK (конец пробы раньше первого снимка).
			first := ka.FirstAck
			if first.IsZero() {
				first = b.At.Add(-b.LastAckRecv)
			}
			r.KA = kaAnswer(first.Sub(ka.At), sentDuring)
		case b.State != desync.TCPEstablished:
			// keepalive не в ESTABLISHED ядро не шлёт: «не проверен» (выше).
		case b.Probes > 0:
			r.KA = fmt.Sprintf("keepalive нет (проб %d)", b.Probes)
		default:
			r.KA = "keepalive нет"
		}
	}
	if b.State != desync.TCPEstablished {
		r.Note = "состояние " + desync.TCPStateName(b.State)
		switch {
		case dataDuring:
			r.Note += ", данные были"
		case ackDuring:
			r.Note += ", ACK был"
		default:
			r.Note += ", ACK не было"
		}
		return r
	}
	// Наши байты висят достаточно долго, чтобы ждать ACK: ядро повторяет,
	// последние ушли дольше RTO (и 2·RTT) назад, или прежние (со снимка a)
	// висят столько же. Иначе запрос мог уйти перед концом пробы.
	ackDue := max(b.RTO, 2*b.RTT)
	hang := b.Retransmits > 0 || r.Retrans > 0 || b.LastDataSent >= ackDue ||
		(a.Unacked > 0 && w+a.LastDataSent >= ackDue)
	switch {
	case dataDuring:
		r.V = pvAliveData
	case ackDuring:
		r.V = pvAliveSilent
	case w < pathProbeJudgeMin:
		r.Note = "мало времени"
	case b.Unacked > 0 && hang:
		r.V = pvDead // наши байты (прежние или новые) без ACK
	case ka.Set && b.Probes > 0:
		r.V = pvNoKAAck
	case b.Unacked > 0:
		r.Note = "мало времени" // новые байты ушли перед концом пробы
	case a.Unacked > 0:
		r.Note = "неясно" // висевшее подтверждено без ACK? не бывает — не судим
	case !ka.Set:
		if ka.Tried {
			r.Note = "keepalive не включился"
		} else {
			r.Note = "keepalive недоступен"
		}
	default:
		r.Note = "keepalive не ушёл"
	}
	return r
}

// String — «<вердикт>[: уточнение] (unacked N, retrans N[ +M за пробу], rto N мс,
// ack назад N мс, данные назад N мс, <keepalive>[, проба N мс])».
func (r pathResult) String() string {
	v := r.V.String()
	switch {
	case r.V == pvNoData && r.Note != "":
		v += ": " + r.Note
	case r.Note != "":
		v += " (" + r.Note + ")"
	}
	if !r.Snap.OK {
		return v
	}
	s := r.Snap
	retr := fmt.Sprint(s.TotalRetrans)
	if r.Retrans > 0 {
		retr += fmt.Sprintf(" +%d за пробу", r.Retrans)
	}
	out := fmt.Sprintf("%s (unacked %d, retrans %s, rto %d мс, ack назад %d мс, данные назад %d мс, %s",
		v, s.Unacked, retr, s.RTO.Milliseconds(), s.LastAckRecv.Milliseconds(), s.LastDataRecv.Milliseconds(), r.KA)
	if r.Wait > 0 {
		out += fmt.Sprintf(", проба %d мс", r.Wait.Milliseconds())
	}
	return out + ")"
}

// pathLimiter — не больше pathProbeMax проб за pathProbeWin на туннель.
type pathLimiter struct {
	mu sync.Mutex
	at [pathProbeMax]time.Time
	i  int
}

func (l *pathLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if old := l.at[l.i]; !old.IsZero() && now.Sub(old) < pathProbeWin {
		return false
	}
	l.at[l.i] = now
	l.i = (l.i + 1) % len(l.at)
	return true
}

// pathProbe — одна проба пути на соединении.
type pathProbe struct {
	cause  verdict
	sock   desync.Sock // nil — нет сокета (не Linux)
	ks     desync.KeepaliveSock
	orig   desync.Keepalive
	kp     kaProbe
	a      pathSnap
	report func(*pathProbe, pathResult) // журнал и счётчики (вне мьютекса)
	prev   *pathProbe                   // прежняя проба соединения (законченная); до Store

	mu    sync.Mutex // kp.FirstAck, taken, ended, res
	taken bool       // finish/end начат: второй снимок и возврат keepalive — один раз
	ended bool       // вывод готов (res)
	res   pathResult
	fin   chan struct{} // закрыт с выводом
}

func probeSnap(s desync.Sock, now time.Time) pathSnap {
	if s == nil {
		return pathSnap{At: now}
	}
	info, err := s.Info()
	return pathSnap{OK: err == nil, At: now, TCPInfo: info}
}

// startPathProbe — снимок на вердикте; killed — сторож сейчас оборвёт
// соединение (вывод только по снимку, сразу). Иначе при unacked 0 включает
// keepalive; ждать — run. Возвращает пробу (у законченной закрыт fin).
func startPathProbe(sock desync.Sock, cause verdict, killed bool, now time.Time, report func(*pathProbe, pathResult)) *pathProbe {
	p := &pathProbe{cause: cause, sock: sock, report: report, fin: make(chan struct{})}
	p.a = probeSnap(sock, now)
	if killed || !p.a.OK {
		p.end(classifyPath(p.a, pathSnap{}, kaProbe{}, killed))
		return p
	}
	if ks, ok := sock.(desync.KeepaliveSock); ok && p.a.Unacked == 0 && p.a.State == desync.TCPEstablished {
		p.kp.Tried = true
		if orig, err := ks.Keepalive(); err == nil {
			p.ks, p.orig = ks, orig
			if err := ks.SetKeepalive(pathProbeKA); err == nil {
				p.kp.Set, p.kp.At = true, time.Now()
			} else {
				ks.SetKeepalive(orig) // частично поставилось — вернуть
			}
		}
	}
	return p
}

// run ждёт срока пробы или конца соединения (stop) и заканчивает её; с
// keepalive — снимки каждые pathProbePoll до первого ACK (pollAck).
// Горутина живёт не дольше wait.
func (p *pathProbe) run(wait time.Duration, stop ...<-chan struct{}) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var s0, s1 <-chan struct{}
	if len(stop) > 0 {
		s0 = stop[0]
	}
	if len(stop) > 1 {
		s1 = stop[1]
	}
	var poll <-chan time.Time
	if p.kp.Set {
		tk := time.NewTicker(pathProbePoll)
		defer tk.Stop()
		poll = tk.C
	}
	for waiting := true; waiting; {
		select {
		case <-p.fin:
			return
		case <-timer.C:
			waiting = false
		case <-s0:
			waiting = false
		case <-s1:
			waiting = false
		case <-poll:
			if p.pollAck(time.Now()) {
				poll = nil
			}
		}
	}
	p.finish(time.Now())
}

// pollAck — снимок посреди пробы: первый ACK после включения keepalive.
// true — больше не нужно (ACK найден, проба кончается, сокет закрыт).
func (p *pathProbe) pollAck(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.taken {
		return true
	}
	s := probeSnap(p.sock, now)
	if !s.OK {
		return true
	}
	if ackSince(p.a, s) {
		p.kp.FirstAck = s.At.Add(-s.LastAckRecv)
		return true
	}
	return false
}

// finish — один раз: последний снимок, возврат keepalive, вывод. Безопасен из
// любой горутины (relay.BeforeClose, run).
func (p *pathProbe) finish(now time.Time) {
	p.mu.Lock()
	if p.taken {
		p.mu.Unlock()
		return
	}
	p.taken = true
	b := probeSnap(p.sock, now)
	kp := p.kp
	if kp.Set {
		p.ks.SetKeepalive(p.orig) // сокет закрыт — ошибка не важна
	}
	p.mu.Unlock()
	p.publish(classifyPath(p.a, b, kp, false))
}

// end — вывод без второго снимка (на старте пробы).
func (p *pathProbe) end(r pathResult) {
	p.mu.Lock()
	taken := p.taken
	p.taken = true
	p.mu.Unlock()
	if !taken {
		p.publish(r)
	}
}

// publish — вызывается ровно один раз (после taken).
func (p *pathProbe) publish(r pathResult) {
	p.mu.Lock()
	p.res, p.ended = r, true
	p.mu.Unlock()
	close(p.fin)
	if p.report != nil {
		p.report(p, r)
	}
}

// result — вывод (ok=false — проба ещё идёт).
func (p *pathProbe) result() (pathResult, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.res, p.ended
}

// summary — для строки потока: пробы соединения по порядку, «проба пути №3
// D2-пусто: жив, сервер молчит; проба пути №5 D3: …». Ждёт (wait) только
// последнюю: прежние закончены до начала следующей.
func (p *pathProbe) summary(wait time.Duration) string {
	var out string
	for q := p; q != nil; q = q.prev {
		s := q.summaryOne(wait)
		if out != "" {
			s += "; " + out
		}
		out, wait = s, 0
	}
	return out
}

func (p *pathProbe) summaryOne(wait time.Duration) string {
	if wait > 0 {
		select {
		case <-p.fin:
		case <-time.After(wait):
		}
	}
	r, ok := p.result()
	head := fmt.Sprintf("проба пути №%d %s: ", p.cause.Pos, p.cause.Kind)
	if !ok {
		return head + "не закончена"
	}
	s := r.V.String()
	if r.Note != "" {
		if r.V == pvNoData {
			s += ": " + r.Note
		} else {
			s += " (" + r.Note + ")"
		}
	}
	return head + s
}
