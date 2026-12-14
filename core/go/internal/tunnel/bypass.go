//go:build linux

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"dev.zvpn/core/internal/bypass"
	"dev.zvpn/core/internal/desync"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/policy"
	"dev.zvpn/core/internal/relay"
	"dev.zvpn/core/internal/sniff"
)

// Подтверждение стратегии реальной передачей: столько байт вниз за confirmWindow.
const (
	confirmVideo = 64 << 10
	// Больше порога заморозки ТСПУ (~20 КБ для потоков, где DPI не прочитал
	// имя: замерено 2026-12-13 — 19–24 КБ), иначе замороженное соединение
	// сошло бы за рабочее.
	confirmOther  = 32 << 10
	confirmWindow = 20 * time.Second
)

// connBox — исходящее соединение сессии, которое меняется при повторе обхода.
type connBox struct{ v atomic.Pointer[net.Conn] }

func (b *connBox) Store(c net.Conn) { b.v.Store(&c) }
func (b *connBox) Load() net.Conn {
	if p := b.v.Load(); p != nil {
		return *p
	}
	return nil
}

type parsedStrategies struct {
	eng   *policy.Engine
	lists map[string][]desync.Strategy // список ID (через \x00) → разобранные
}

// strategiesFor — разобранные стратегии группы метки (свой список группы или
// общий). Кэш на настройки: разбор — один раз на список.
func (t *Tunnel) strategiesFor(pol *policy.Engine, l policy.Label) []desync.Strategy {
	ids := pol.Strategies(l)
	key := strings.Join(ids, "\x00")
	t.parsedMu.Lock()
	defer t.parsedMu.Unlock()
	p := t.parsed
	if p == nil || p.eng != pol {
		p = &parsedStrategies{eng: pol, lists: map[string][]desync.Strategy{}}
		t.parsed = p
	}
	if list, ok := p.lists[key]; ok {
		return list
	}
	if len(ids) == 0 {
		return nil
	}
	list := parseStrategies(ids)
	if len(list) == 0 && l.Known() {
		// Список группы не разобрался целиком (ошибка в настройках) — общий,
		// а не «обход выключен без единой попытки». (Без рекурсии: parsedMu взят.)
		logx.Every("bypass-badlist "+l.Service+"·"+l.Group, 10*time.Minute, logx.Warn,
			"обход [%s·%s]: в списке стратегий группы нет ни одной верной → общий список", l.Service, l.Group)
		list = parseStrategies(pol.Strategies(policy.Label{}))
	}
	p.lists[key] = list
	return list
}

func parseStrategies(ids []string) []desync.Strategy {
	var list []desync.Strategy
	for _, id := range ids {
		s, err := desync.Parse(id)
		if err != nil {
			logx.Warnf("обход: стратегия пропущена: %v", err)
			continue
		}
		list = append(list, s)
	}
	return list
}

// runBypass устанавливает соединение с обходом: первый пакет уходит по
// стратегии, при неудаче — в новом соединении со следующей. Возвращает
// соединение, прошедшее до ServerHello, и уже полученные байты ответа.
// При неудаче все исходящие соединения закрыты (ok == false).
func (t *Tunnel) runBypass(ctx context.Context, pol *policy.Engine, key bypass.Key, first sniff.First,
	label policy.Label, app string, dst netip.AddrPort, remote net.Conn, box *connBox) (conn net.Conn, pending []byte, info, winner string, ok bool) {

	st := t.cfg.Stats
	cfg := pol.Config()
	sel := t.cfg.Selector
	cands := sel.Pick(key, t.strategiesFor(pol, label), cfg.ForceStrategy)
	maxAttempts := cfg.Bypass.MaxAttempts
	if cfg.ForceStrategy == "" {
		// Стабильный режим: стратегия, давшая данные на этом узле, — первой;
		// не прошедшие на узле — в конец. Если рабочая известна (на узле или
		// в группе), попытка одна: неудачная попытка следующей стратегией
		// показала бы DPI настоящее имя, а приложение и так переподключится.
		// При подборе — не больше двух.
		var nodeKnown bool
		cands, nodeKnown = t.nodeGoodFirst(key.Net, dst, cands)
		cands = t.orderForNode(key.Net, dst, cands)
		// Одна попытка — только если первой идёт проверенная (рабочая группы
		// или давшая данные на узле); иначе (рабочую на узле отложили после
		// случайной смерти, идёт подбор) — две.
		known, confirmed := sel.Known(key)
		if len(cands) > 0 && (nodeKnown || (confirmed && cands[0].ID == known)) {
			// Только сама проверенная: неприменимые попытки не тратят счётчик,
			// и «одна попытка» иначе ушла бы следующей, непроверенной.
			maxAttempts, cands = 1, cands[:1]
		} else {
			maxAttempts = min(maxAttempts, 2)
		}
	}
	st.BypassConns.Add(1)
	// Замер хопов (для подделок) — сразу в фоне, параллельно первым попыткам.
	for _, c := range cands {
		if c.NeedsHops() {
			go t.hops(t.ctx, key.Net, dst)
			break
		}
	}

	start := time.Now()
	res, err := bypass.Establish(ctx, bypass.Params{
		First: first.Raw,
		Hello: first.Hello,
		Conn:  remote,
		Redial: func(ctx context.Context) (net.Conn, error) {
			c, err := t.cfg.Dialer.DialTCP(ctx, dst)
			if err == nil {
				box.Store(c) // чтобы сброс сессии оборвал и это соединение
			}
			return c, err
		},
		Hops:        func(ctx context.Context) int { return t.hops(ctx, key.Net, dst) },
		Candidates:  cands,
		Budget:      time.Duration(cfg.Bypass.BudgetMs) * time.Millisecond,
		MaxAttempts: maxAttempts,
	})
	// Все проверенные кандидаты неприменимы (обычно — число хопов до узла не
	// замерить, а подделке оно нужно, или единственная проверенная — с
	// подделкой): одна попытка стратегиями общего списка без подделки, в
	// оставшееся время. Только для групп с общим списком — это их же
	// стратегии, исходы идут в подбор как обычно. Группе со своим списком
	// (видео) запасной заход вернул бы приёмы, показывающие DPI имя, — там RST.
	if err != nil && ctx.Err() == nil && cfg.ForceStrategy == "" && !pol.OwnStrategies(label) && allNotApplicable(res.Attempts) {
		var fb []desync.Strategy
		for _, s := range t.strategiesFor(pol, policy.Label{}) {
			if !s.HasFake() && !slices.ContainsFunc(cands, func(c desync.Strategy) bool { return c.ID == s.ID }) {
				fb = append(fb, s)
			}
		}
		fb = t.orderForNode(key.Net, dst, fb)
		left := time.Duration(cfg.Bypass.BudgetMs)*time.Millisecond - time.Since(start)
		if len(fb) > 0 && left > 500*time.Millisecond {
			st.BypassFallbackGlobal.Add(1)
			logx.Every("bypass-fallback "+key.Service+"·"+key.Group, time.Minute, logx.Info,
				"обход [%s] %s: проверенные стратегии неприменимы (%s) → одна попытка общими без подделки",
				who(label, app), dst, describeAttempts(res.Attempts))
			res2, err2 := bypass.Establish(ctx, bypass.Params{
				First: first.Raw, Hello: first.Hello,
				Conn: res.Conn, // нетронутое соединение первой попытки (nil — переподключится)
				Redial: func(ctx context.Context) (net.Conn, error) {
					c, err := t.cfg.Dialer.DialTCP(ctx, dst)
					if err == nil {
						box.Store(c)
					}
					return c, err
				},
				Candidates:  fb,
				Budget:      left,
				MaxAttempts: 1,
			})
			res2.Attempts = append(res.Attempts, res2.Attempts...)
			res, err = res2, err2
		}
	}
	took := time.Since(start)
	// Выводы о стратегиях — только если за время попыток не сменилась сеть
	// и сессию не сбросили.
	report := ctx.Err() == nil && t.netKey() == key.Net

	tried := 0
	for _, a := range res.Attempts {
		if a.Outcome == bypass.NotApplicable {
			st.BypassNA.Add(1)
			continue
		}
		tried++
		st.BypassAttempts.Add(1)
		if a.Outcome == bypass.SuspectBan {
			st.BypassSuspectBan.Add(1)
		}
		if a.Outcome == bypass.FailFakeLeak {
			t.forgetHops(key.Net, dst)
		}
		if a.Outcome.Failure() && a.Outcome != bypass.FailLocalWait {
			t.markNodeBad(key.Net, dst, a.Strategy)
		}
		if report && (a.Outcome.Failure() || a.Outcome == bypass.OK) {
			sel.ReportAt(key, a.Strategy, a.Outcome, dst.Addr().String())
		}
	}
	if tried > 1 {
		st.BypassReplays.Add(int64(tried - 1))
	}
	summary := describeAttempts(res.Attempts)
	who := who(label, app)
	if err != nil {
		st.BypassFailed.Add(1)
		logx.Every("bypass-fail "+key.Service+"·"+key.Group+" "+dst.Addr().String(), 30*time.Second, logx.Info,
			"обход [%s] %s: не удался за %d мс: %s → RST приложению (режим DIRECT: на сервер не переключаемся)",
			who, dst, took.Milliseconds(), summary)
		if res.Conn != nil {
			abort(res.Conn) // нетронутое соединение (все стратегии неприменимы)
		}
		return nil, nil, "", "", false
	}
	st.BypassOK.Add(1)
	plan := ""
	if n := len(res.Attempts); n > 0 {
		plan = " [" + res.Attempts[n-1].Plan + "]"
	}
	info = fmt.Sprintf("обход %s%s, попыток %d, +%d мс", res.Winner, plan, tried, took.Milliseconds())
	if d, ok := t.sinceDeath(key.Net, dst); ok {
		info += fmt.Sprintf(", через %d мс после смерти на узле", d.Milliseconds())
	}
	logx.Infof("обход [%s] %s: %s (%s) | %s", who, dst, res.Winner, sel.State(key), summary)
	return res.Conn, res.Pending, info, res.Winner, true
}

// Замер хопов: срок одной пробы (молчащий роутер не ответит ICMP), всего и
// сколько хранить результат.
const (
	hopProbeWait = 400 * time.Millisecond
	hopsTotal    = 2500 * time.Millisecond
	hopsTTL      = 10 * time.Minute
	hopsWaitMax  = 150 * time.Millisecond
	hopsFailTTL  = time.Minute
)

type hopEntry struct {
	done chan struct{}
	hops int
	at   time.Time
}

// hops — число хопов до dst в текущей сети. Кэш на подсеть /24 (IPv6 — /48):
// узлы одного сервиса рядом. Параллельные соединения ждут один замер.
func (t *Tunnel) hops(ctx context.Context, nk string, dst netip.AddrPort) int {
	bits := 24
	if dst.Addr().Is6() {
		bits = 48
	}
	pfx, _ := dst.Addr().Prefix(bits)
	k := nk + "|" + pfx.String()
	t.hopsMu.Lock()
	e, ok := t.hopsCache[k]
	if ok {
		select {
		case <-e.done:
			ttl := hopsTTL
			if e.hops == 0 {
				ttl = hopsFailTTL
			}
			if time.Since(e.at) > ttl {
				ok = false
			}
		default:
		}
	}
	if !ok {
		if len(t.hopsCache) > 512 {
			clear(t.hopsCache)
		}
		e = &hopEntry{done: make(chan struct{})}
		t.hopsCache[k] = e
		t.hopsMu.Unlock()
		go t.measureHops(e, k, nk, dst)
	} else {
		t.hopsMu.Unlock()
	}
	// Попытку держим на замере не дольше hopsWaitMax: дальше — догадка по
	// соседним подсетям этой сети (замер продолжается в фоне). Неудачный замер
	// тоже не должен давать «подделка неприменима» и RST — тогда догадка.
	timer := time.NewTimer(hopsWaitMax)
	defer timer.Stop()
	select {
	case <-e.done:
		if e.hops > 0 {
			return e.hops
		}
		return t.hopsFallback(nk, dst)
	case <-timer.C:
		if g := t.hopsFallback(nk, dst); g > 0 {
			return g
		}
	case <-ctx.Done():
		return t.hopsFallback(nk, dst)
	}
	select { // в этой сети ещё ничего не замерено — ждём замер
	case <-e.done:
		return e.hops
	case <-ctx.Done():
		return 0
	}
}

// hopsGuess — догадка для замера: хопы до подсети из того же /16 в этой сети,
// иначе — последний замер в этой сети (узлы одного сервиса обычно рядом).
func (t *Tunnel) hopsGuess(nk string, dst netip.AddrPort) int {
	bits := 16
	if dst.Addr().Is6() {
		bits = 32
	}
	wide, _ := dst.Addr().Prefix(bits)
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	best, bestAt, near := 0, time.Time{}, false
	for k, e := range t.hopsCache {
		select {
		case <-e.done:
		default:
			continue
		}
		if e.hops == 0 || !strings.HasPrefix(k, nk+"|") {
			continue
		}
		p, err := netip.ParsePrefix(k[len(nk)+1:])
		if err != nil {
			continue
		}
		isNear := wide.Contains(p.Addr())
		if (isNear && !near) || (isNear == near && e.at.After(bestAt)) {
			best, bestAt, near = e.hops, e.at, isNear
		}
	}
	return best
}

// hopsFallback — запасное число хопов для TTL подделки, пока замер не готов:
// минимум замеренного в этой сети (среди того же /16, если есть). Меньший TTL
// безопаснее: завышенный довёл бы подделку до сервера.
func (t *Tunnel) hopsFallback(nk string, dst netip.AddrPort) int {
	bits := 16
	if dst.Addr().Is6() {
		bits = 32
	}
	wide, _ := dst.Addr().Prefix(bits)
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	nearMin, anyMin := 0, 0
	for k, e := range t.hopsCache {
		select {
		case <-e.done:
		default:
			continue
		}
		if e.hops == 0 || !strings.HasPrefix(k, nk+"|") {
			continue
		}
		p, err := netip.ParsePrefix(k[len(nk)+1:])
		if err != nil {
			continue
		}
		if anyMin == 0 || e.hops < anyMin {
			anyMin = e.hops
		}
		if wide.Contains(p.Addr()) && (nearMin == 0 || e.hops < nearMin) {
			nearMin = e.hops
		}
	}
	if nearMin > 0 {
		return nearMin
	}
	return anyMin
}

// forgetHops — после утечки подделки до сервера: число хопов, видимо, завышено.
func (t *Tunnel) forgetHops(nk string, dst netip.AddrPort) {
	bits := 24
	if dst.Addr().Is6() {
		bits = 48
	}
	pfx, _ := dst.Addr().Prefix(bits)
	t.hopsMu.Lock()
	delete(t.hopsCache, nk+"|"+pfx.String())
	t.hopsMu.Unlock()
}

// measureHops — отдельно от соединения: его отмена не должна портить кэш.
func (t *Tunnel) measureHops(e *hopEntry, k, nk string, dst netip.AddrPort) {
	ctx, cancel := context.WithTimeout(t.ctx, hopsTotal)
	defer cancel()
	start := time.Now()
	probes := 0
	// Переоценка числа хопов опасна (подделка дойдёт до сервера), недооценка —
	// нет. Поэтому «не дошло» — только по ICMP (EHOSTUNREACH/ENETUNREACH) или
	// после двух сроков подряд (молчащий роутер); потерянный SYN или медленный
	// ответ сервера одним сроком не считаются. Отказ сервера (RST) — дошло.
	probe := func(ctx context.Context, ttl int) bool {
		for try := 0; try < 2 && ctx.Err() == nil; try++ {
			probes++
			pctx, cancel := context.WithTimeout(ctx, hopProbeWait)
			c, err := t.cfg.Dialer.DialTCPTTL(pctx, dst, ttl)
			cancel()
			switch {
			case err == nil:
				abort(c)
				return true
			case errors.Is(err, syscall.ECONNREFUSED):
				return true
			case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
				return false
			}
		}
		return false
	}
	hops := bypass.FindHopsGuess(ctx, probe, t.hopsGuess(nk, dst))
	if t.netKey() != nk {
		hops = 0 // сеть сменилась во время замера — результат не про эту сеть
	}
	e.hops, e.at = hops, time.Now()
	close(e.done)
	logx.Infof("обход: до %s хопов %d (проб %d, %d мс) — TTL подделки по умолчанию %d",
		k[strings.IndexByte(k, '|')+1:], e.hops, probes, time.Since(start).Milliseconds(), max(e.hops-1, 0))
}

// abort закрывает соединение сразу (RST), без FIN-обмена.
func abort(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	c.Close()
}

// describeAttempts — «1) tlsrec(s+1): ClientHello не подтверждён за 260 мс (…) 2) …».
func describeAttempts(as []bypass.Attempt) string {
	var b strings.Builder
	n := 0
	for _, a := range as {
		if a.Outcome == bypass.NotApplicable {
			continue
		}
		n++
		if n > 1 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%d) %s [%s]: %s за %d мс", n, a.Strategy, a.Plan, a.Outcome.Text(), a.Elapsed.Milliseconds())
		if a.RTT > 0 {
			fmt.Fprintf(&b, ", rtt %d мс", a.RTT.Milliseconds())
		}
		if a.Diag != "" {
			b.WriteString(" [" + a.Diag + "]")
		}
		if a.Acked != "" {
			b.WriteString(", " + a.Acked)
		}
		if a.Redial > 0 {
			fmt.Fprintf(&b, ", переподключение %d мс", a.Redial.Milliseconds())
		}
	}
	if n == 0 {
		return "ни одна стратегия не подходит к этому ClientHello"
	}
	return b.String()
}

// Сторож после рукопожатия (v2, по мотивам byedpi -W/-T и счётчиков zapret2):
// смерть соединения распознаётся по состоянию TCP, а не одним общим сроком.
//
//	D1 — запрос не подтверждён сервером, и ядро уже повторяло отправку: через
//	     RTO + 50 мс (не меньше d1Min) после запроса;
//	D2 — запрос подтверждён, ответа нет: через d2For — по замеренным TTFB
//	     этой сети и группы (RTT + p95), в пределах [d2Min, d2Max];
//	D3 — ответ встал посреди TLS-записи (первые 64 КиБ): через d3Quiet тишины.
//
// D1/D2 — свойство узла (в подбор группы не идут), D3 — возможно, стратегии.
const (
	reqMin  = 1 << 10
	reqMax  = 64 << 10
	d1Min   = 300 * time.Millisecond
	d3Quiet = 500 * time.Millisecond
	// watchIdleMax — сколько сторож ждёт первый запрос по открытому заранее
	// соединению; deathsToDemote — смертей D1/D2 подряд до откладывания стратегии.
	watchIdleMax   = 2 * time.Minute
	deathsToDemote = 2
	// watchTick, d2Max/d2Min, respStartedMin, respBigVideo — в watchrules.go.
	// nodeBadTTL — сколько не начинать со стратегии, не прошедшей на узле
	// (подсети): ТСПУ, по отчётам, помнит неудачи по адресу ~10 минут, и каждая
	// лишняя попытка — повод для DPI.
	nodeBadTTL = 10 * time.Minute
)

// deathKind — вид смерти соединения после рукопожатия.
type deathKind string

const (
	deathD1 deathKind = "D1 запрос не доставлен"
	deathD2 deathKind = "D2 ответа нет"
	deathD3 deathKind = "D3 встал посреди записи"
)

// bypassWatch — что сторож узнал о соединении с обходом.
type bypassWatch struct {
	key       bypass.Key
	id        string
	dst       netip.AddrPort
	upBase    int64 // байт вверх на момент начала пересылки (ClientHello)
	remote    net.Conn
	sock      desync.Sock // для TCP_INFO; создаётся один раз
	tls       tlsTracker
	downAtReq atomic.Int64 // байт вниз до запроса (для afterBypass)
	confirmed atomic.Bool
	stalled   atomic.Bool
	ttfbMs    atomic.Int64 // от запроса до начала ответа; -1 — не было
	respSeen  atomic.Bool  // ответ начался (по правилу respStarted)
	strict    bool         // узел видео (rr*---sn-*): служебные записи — не ответ

	// Запрос и база «до запроса» снимаются в момент, когда байты приложения
	// переходят reqMin (observeUp): клиент шлёт Finished и запрос только после
	// всего полёта сервера, так что сертификаты в «ответ» не попадают.
	upSeen, downSeen    atomic.Int64 // байт после ClientHello / вниз (наблюдатели)
	reqAtNano           atomic.Int64
	bigAtReq, recsAtReq atomic.Int64
	reqCh               chan struct{} // закрывается при запросе
	judged              atomic.Bool   // смерть уже учтена (сторож или итог) — один раз

	// Всплеск байт вверх (только горутина вверх): запрос — всплеск ≥ reqMin
	// после байт вниз или паузы ≥ flowBurstGap, а не накопленные байты.
	burstUp, burstDown int64
	burstLast          time.Time
	burstAt            time.Time
	requested          bool
}

func newBypassWatch(key bypass.Key, id string, dst netip.AddrPort, upBase int64, remote net.Conn, host string) *bypassWatch {
	w := &bypassWatch{key: key, id: id, dst: dst, upBase: upBase, remote: remote, reqCh: make(chan struct{}),
		strict: key.Group == "video" && isVideoNode(host)}
	w.ttfbMs.Store(-1)
	return w
}

// isVideoNode — узел раздачи видео (не redirector и не прочие *.googlevideo.com).
func isVideoNode(host string) bool {
	return strings.HasSuffix(host, ".googlevideo.com") && strings.Contains(host, "---sn-")
}

// observeUp / observeDown — наблюдатели relay (вверх — без ClientHello: он ушёл в Establish).
func (w *bypassWatch) observeUp(b []byte) {
	w.upSeen.Add(int64(len(b)))
	if w.requested {
		return
	}
	now := time.Now()
	down := w.downSeen.Load()
	if w.burstAt.IsZero() || down != w.burstDown || now.Sub(w.burstLast) >= flowBurstGap {
		w.burstAt, w.burstUp, w.burstDown = now, 0, down
	}
	w.burstUp += int64(len(b))
	w.burstLast = now
	if w.burstUp >= reqMin {
		w.requested = true
		w.downAtReq.Store(down)
		w.bigAtReq.Store(int64(w.tls.Big()))
		w.recsAtReq.Store(int64(w.tls.Records()))
		w.reqAtNano.Store(w.burstAt.UnixNano())
		close(w.reqCh)
	}
}

// started — начался ли ответ на запрос (для сторожа и итога соединения).
func (w *bypassWatch) started() bool {
	if w.respSeen.Load() {
		return true
	}
	return respStarted(w.strict, w.downSeen.Load()-w.downAtReq.Load(), w.tls.Big()-int(w.bigAtReq.Load()), !w.tls.Broken())
}

func (w *bypassWatch) observeDown(b []byte) {
	w.tls.Feed(b)
	w.downSeen.Add(int64(len(b)))
}

// tcpState — снимок TCP исходящего сокета для сторожа и журнала.
func (w *bypassWatch) tcpState() (desync.TCPInfo, bool) {
	if w.sock == nil {
		if w.remote == nil {
			return desync.TCPInfo{}, false
		}
		s, err := desync.NewSock(w.remote)
		if err != nil {
			return desync.TCPInfo{}, false
		}
		w.sock = s
	}
	info, err := w.sock.Info()
	return info, err == nil
}

// watchBypass подтверждает стратегию, когда по соединению реально пошли
// данные, и обрывает соединение, если оно умерло после рукопожатия: такая
// стратегия на этом узле не работает, а приложение быстрее переподключится.
// Окно суда отсчитывается от запроса (а не от открытия: приложение заранее
// открывает соединения и шлёт запрос позже).
func (t *Tunnel) watchBypass(w *bypassWatch, f *relay.Flow, done <-chan struct{}, sess *session) {
	need := t.confirmNeed(w.key)
	var reqAt time.Time
	var reqInfo desync.TCPInfo // TCP в момент запроса: от него судим D1
	var haveReqInfo bool
	confirm := func() {
		w.confirmed.Store(true)
		t.confirm(w.key, w.id)
		t.markNodeGood(w.key.Net, w.dst, w.id)
	}
	kill := func(kind deathKind, detail string) {
		if w.judged.Swap(true) {
			return
		}
		w.stalled.Store(true)
		reason := fmt.Sprintf("обход %s: %s", w.id, kind)
		sess.reset.Store(&reason)
		t.bypassDead(w, kind, detail)
		sess.abort()
	}
	// До запроса — без частых тиков (заранее открытые соединения ждут долго):
	// раз в секунду проверяем подтверждение.
	idle := time.NewTimer(watchIdleMax)
	slow := time.NewTicker(time.Second)
	stopIdle := func() { idle.Stop(); slow.Stop() }
wait:
	for {
		select {
		case <-w.reqCh:
			break wait
		case <-done:
			stopIdle()
			if f.Down.Load() >= need {
				confirm()
			}
			return
		case <-t.ctx.Done():
			stopIdle()
			return
		case <-idle.C:
			stopIdle()
			return
		case <-slow.C:
			if f.Down.Load() >= need {
				stopIdle()
				confirm()
				return
			}
		}
	}
	stopIdle()
	reqAt = time.Unix(0, w.reqAtNano.Load())
	deadline := reqAt.Add(confirmWindow)
	reqInfo, haveReqInfo = w.tcpState()
	d2 := t.d2For(w.key, w.strict)
	tick := time.NewTicker(watchTick)
	defer tick.Stop()
	for {
		select {
		case <-done:
			if f.Down.Load() >= need {
				confirm()
			}
			return
		case <-t.ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		if f.Down.Load() >= need {
			confirm()
			return
		}
		sent := w.upSeen.Load()
		if sent >= reqMax { // долгая отправка — не судим
			if now.After(deadline) {
				return
			}
			continue
		}
		since := now.Sub(reqAt)
		resp := w.downSeen.Load() - w.downAtReq.Load()
		if w.started() {
			if !w.respSeen.Swap(true) {
				w.ttfbMs.Store(since.Milliseconds())
				t.noteTTFB(w.key, since)
				t.clearDeaths(w.key.Net, w.dst, w.id) // узел отвечает — счёт смертей заново
			}
			quiet := now.Sub(time.Unix(0, f.LastDown.Load()))
			if quiet >= d3Quiet && w.tls.Incomplete() {
				kill(deathD3, fmt.Sprintf("ответ %s и встал на %d мс посреди TLS-записи", size(resp), quiet.Milliseconds()))
				return
			}
		} else {
			info, ok := w.tcpState()
			switch {
			// D1: после запроса подтверждение не сдвинулось, был повтор, данные
			// не подтверждены — дольше RTO + 50 мс.
			case ok && haveReqInfo && info.Unacked > 0 && info.BytesAcked == reqInfo.BytesAcked &&
				info.TotalRetrans > reqInfo.TotalRetrans && since >= max(info.RTO+50*time.Millisecond, d1Min):
				kill(deathD1, fmt.Sprintf("запрос %s не подтверждён, повторов +%d, rto %d мс, через %d мс", size(sent),
					info.TotalRetrans-reqInfo.TotalRetrans, info.RTO.Milliseconds(), since.Milliseconds()))
				return
			case since >= d2:
				// Срок вышел без ответа: замер TTFB «не меньше» — чтобы срок D2 мог расти.
				t.noteTTFBCensored(w.key, since*3/2)
				detail := fmt.Sprintf("запрос %s, ответа нет %d мс (срок %d мс), после запроса ↓%s в %d записях", size(sent),
					since.Milliseconds(), d2.Milliseconds(), size(resp), int64(w.tls.Records())-w.recsAtReq.Load())
				if ok && haveReqInfo {
					detail += fmt.Sprintf(", неподтв. %d, повторов +%d", info.Unacked, info.TotalRetrans-reqInfo.TotalRetrans)
				}
				kill(deathD2, detail)
				return
			}
		}
		if now.After(deadline) {
			return
		}
	}
}

func (t *Tunnel) confirmNeed(k bypass.Key) int64 {
	if k.Group == "video" {
		return confirmVideo
	}
	return confirmOther
}

// afterBypass — итог соединения с обходом: сервер оборвал или закрыл его после
// запроса приложения раньше, чем отдал confirm-порог, — смерть после рукопожатия.
func (t *Tunnel) afterBypass(w *bypassWatch, res relay.Result, sess *session, took time.Duration) {
	if w.confirmed.Load() || w.stalled.Load() || sess.reset.Load() != nil {
		return
	}
	reqNano := w.reqAtNano.Load()
	if reqNano == 0 || time.Since(time.Unix(0, reqNano)) > confirmWindow || res.Down >= t.confirmNeed(w.key) {
		return
	}
	if res.ErrSide == relay.SideServer || (res.Err == nil && res.FirstEOF == relay.SideServer) {
		kind := deathD2
		if w.started() {
			// Ответ начался. Штатное закрытие сервером на границе TLS-записи
			// (ответ дочитан) — не смерть; оборван сбросом или посреди записи — D3.
			if res.ErrSide != relay.SideServer && !w.tls.Incomplete() {
				return
			}
			kind = deathD3
		}
		if w.judged.Swap(true) {
			return
		}
		t.bypassDead(w, kind, fmt.Sprintf("сервер оборвал через %s (после запроса %s): запрос %s, ответ %s",
			took.Round(100*time.Millisecond), time.Since(time.Unix(0, reqNano)).Round(100*time.Millisecond),
			size(w.upSeen.Load()), size(res.Down)))
	}
}

// bypassDead учитывает смерть соединения после рукопожатия. D1/D2 («ответа
// нет совсем») — свойство узла, а не стратегии: стратегию не откладываем
// (иначе следующее соединение к узлу начнёт с менее проверенной и с двумя
// попытками). D3 (встал посреди записи) может зависеть от стратегии: она
// откладывается на узле и идёт в подбор группы (с весом, см. Selector).
func (t *Tunnel) bypassDead(w *bypassWatch, kind deathKind, detail string) {
	st := t.cfg.Stats
	st.BypassDead.Add(1)
	t.noteDeath(w.key.Net, w.dst)
	note := "стратегия не виновата — узел"
	if kind != deathD3 {
		// Две смерти D1/D2 подряд на узле с той же стратегией — всё же откладываем
		// её: вдруг виновата она (например, DPI прочёл имя).
		if n := t.deathStreak(w.key.Net, w.dst, w.id); n >= deathsToDemote {
			t.markNodeBad(w.key.Net, w.dst, w.id)
			note = fmt.Sprintf("%d-я подряд на узле — стратегия %s отложена на %s", n, w.id, nodeBadTTL)
		}
	}
	if kind == deathD3 {
		t.markNodeBad(w.key.Net, w.dst, w.id)
		note = fmt.Sprintf("стратегия %s на этом узле отложена на %s", w.id, nodeBadTTL)
		if t.netKey() == w.key.Net {
			t.cfg.Selector.ReportAt(w.key, w.id, bypass.FailStall, w.dst.Addr().String())
		}
	}
	logx.Every("bypass-dead "+w.key.Service+"·"+w.key.Group+" "+w.dst.Addr().String(), 10*time.Second, logx.Info,
		"обход [%s] %s: смерть после рукопожатия — %s: %s (%s)", w.key, w.dst, kind, detail, note)
}

// noteTTFBCensored — ответа не дождались за d: «TTFB не меньше d». Пишется
// несколько раз, чтобы срок D2 быстро вырос, если он оказался мал.
func (t *Tunnel) noteTTFBCensored(k bypass.Key, d time.Duration) {
	for range 4 {
		t.noteTTFB(k, d)
	}
}

func (t *Tunnel) noteTTFB(k bypass.Key, d time.Duration) {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	key := k.Net + "|" + k.Group
	r := t.ttfb[key]
	if r == nil {
		if len(t.ttfb) > 64 {
			clear(t.ttfb)
		}
		r = &ttfbRing{}
		t.ttfb[key] = r
	}
	r.add(d)
}

// d2For — срок D2 для сети и группы: p95 TTFB (TTFB уже включает RTT) плюс
// запас на тик сторожа, в пределах [d2Min, d2Max]; мало замеров — d2Max.
func (t *Tunnel) d2For(k bypass.Key, strict bool) time.Duration {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	floor := d2Min
	if strict {
		floor = d2MinVideo
	}
	return d2From(t.ttfb[k.Net+"|"+k.Group], floor)
}

// clearDeaths — узел ответил на этой стратегии: счёт смертей подряд заново.
func (t *Tunnel) clearDeaths(nk string, dst netip.AddrPort, id string) {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	delete(t.deaths, nodeKey(nk, dst)+"|"+id)
}

// deathStreak считает смерти D1/D2 подряд для узла и стратегии (окно
// nodeBadTTL); успех на узле (markNodeGood) сбрасывает счёт.
func (t *Tunnel) deathStreak(nk string, dst netip.AddrPort, id string) int {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	k := nodeKey(nk, dst) + "|" + id
	e := t.deaths[k]
	if time.Since(e.at) > nodeBadTTL {
		e.n = 0
	}
	e.n++
	e.at = time.Now()
	if len(t.deaths) > 2048 {
		clear(t.deaths)
	}
	t.deaths[k] = e
	return e.n
}

type deathCount struct {
	n  int
	at time.Time
}

// noteDeath / sinceDeath — для замера, через сколько приложение переподключается
// к узлу после нашего RST (диагностика).
func (t *Tunnel) noteDeath(nk string, dst netip.AddrPort) {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	if len(t.lastDeath) > 2048 {
		clear(t.lastDeath)
	}
	t.lastDeath[nodeKey(nk, dst)] = time.Now()
}

func (t *Tunnel) sinceDeath(nk string, dst netip.AddrPort) (time.Duration, bool) {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	at, ok := t.lastDeath[nodeKey(nk, dst)]
	if !ok {
		return 0, false
	}
	d := time.Since(at)
	return d, d < 15*time.Second
}

// nodeKey — узел для учёта неудач: подсеть /24 (IPv6 — /48) в этой сети.
func nodeKey(nk string, dst netip.AddrPort) string {
	bits := 24
	if dst.Addr().Is6() {
		bits = 48
	}
	pfx, _ := dst.Addr().Prefix(bits)
	return nk + "|" + pfx.String()
}

func (t *Tunnel) markNodeBad(nk string, dst netip.AddrPort, id string) {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	if len(t.nodeBad) > 2048 {
		clear(t.nodeBad)
	}
	t.nodeBad[nodeKey(nk, dst)+"|"+id] = time.Now().Add(nodeBadTTL)
}

// nodeIsBad: стратегия (или "quic") недавно не прошла на этом узле.
func (t *Tunnel) nodeIsBad(nk string, dst netip.AddrPort, id string) bool {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	until, ok := t.nodeBad[nodeKey(nk, dst)+"|"+id]
	return ok && time.Now().Before(until)
}

// orderForNode ставит в конец стратегии, недавно не прошедшие на этом узле.
func (t *Tunnel) orderForNode(nk string, dst netip.AddrPort, cands []desync.Strategy) []desync.Strategy {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	node := nodeKey(nk, dst)
	now := time.Now()
	var good, bad []desync.Strategy
	for _, c := range cands {
		if until, ok := t.nodeBad[node+"|"+c.ID]; ok && now.Before(until) {
			bad = append(bad, c)
		} else {
			good = append(good, c)
		}
	}
	return append(good, bad...)
}

func allNotApplicable(as []bypass.Attempt) bool {
	for _, a := range as {
		if a.Outcome != bypass.NotApplicable {
			return false
		}
	}
	return len(as) > 0
}

// nodeGoodTTL — сколько помнить стратегию, давшую данные на узле.
const nodeGoodTTL = 30 * time.Minute

type nodeGoodEntry struct {
	id string
	at time.Time
}

func (t *Tunnel) markNodeGood(nk string, dst netip.AddrPort, id string) {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	if len(t.nodeGood) > 2048 {
		clear(t.nodeGood)
	}
	t.nodeGood[nodeKey(nk, dst)] = nodeGoodEntry{id, time.Now()}
	// Данные пошли — значит, на узле стратегия работает: снимаем отметку о
	// случайной смерти параллельного соединения.
	delete(t.nodeBad, nodeKey(nk, dst)+"|"+id)
	delete(t.deaths, nodeKey(nk, dst)+"|"+id)
}

// nodeGoodFirst ставит первой стратегию, недавно давшую данные на этом узле
// (если она есть среди кандидатов и с тех пор там не умирала).
func (t *Tunnel) nodeGoodFirst(nk string, dst netip.AddrPort, cands []desync.Strategy) ([]desync.Strategy, bool) {
	t.hopsMu.Lock()
	g, ok := t.nodeGood[nodeKey(nk, dst)]
	t.hopsMu.Unlock()
	if !ok || time.Since(g.at) > nodeGoodTTL || t.nodeIsBad(nk, dst, g.id) {
		return cands, false
	}
	i := slices.IndexFunc(cands, func(c desync.Strategy) bool { return c.ID == g.id })
	if i < 0 {
		return cands, false
	}
	out := append([]desync.Strategy{cands[i]}, cands[:i]...)
	return append(out, cands[i+1:]...), true
}

func (t *Tunnel) confirm(key bypass.Key, id string) {
	t.cfg.Stats.BypassConfirmed.Add(1)
	t.cfg.Selector.Confirm(key, id)
}
