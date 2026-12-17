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
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dev.zvpn/core/internal/bypass"
	"dev.zvpn/core/internal/desync"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/nodehealth"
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
// При неудаче все исходящие соединения закрыты (ok == false), а info — итог
// попыток для журнала (пишет вызывающий: он знает, будет ли переход на сервер).
func (t *Tunnel) runBypass(ctx context.Context, pol *policy.Engine, key bypass.Key, first sniff.First,
	label policy.Label, app string, dst netip.AddrPort, remote net.Conn, box *connBox, late *sync.WaitGroup) (conn net.Conn, pending []byte, info, winner string, ok bool) {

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
	full := time.Duration(cfg.Bypass.BudgetMs) * time.Millisecond
	// Отладка (замеры перехода): DPI «съедает» всё от узла — входящие пакеты
	// сокетов обхода отбрасываются фильтром, попытки кончаются настоящими
	// исходами (нет подтверждения / нет ответа), как при блокировке.
	debugDrop := pol.DebugFail(label) == policy.DebugFailHandshake
	if debugDrop {
		if err := blackhole(remote); err != nil {
			logx.Warnf("ОТЛАДКА [%s] %s: фильтр сокета не поставлен: %v", who(label, app), dst, err)
		} else {
			logx.Infof("ОТЛАДКА [%s] %s: обход сломан (handshake) — ответы узла отбрасываются", who(label, app), dst)
		}
	}
	run := bypassRun{t: t, pol: pol, key: key, first: first, label: label, app: app, dst: dst, cands: cands,
		maxAttempts: maxAttempts, debugDrop: debugDrop, start: start}
	if !t.autoFB(pol) {
		res, err := run.establish(ctx, remote, full, box)
		return run.finish(res, err, ctx.Err() == nil, false)
	}
	// AUTO: попытка обхода идёт с полным бюджетом, но приложение ждёт её не
	// дольше autoBypassBudget — дальше то же соединение уходит через сервер
	// (запасной путь уже открыт), а попытка доигрывается в фоне до вердикта:
	// подбор стратегий и память неудач учатся, пользователь не ждёт. Свой
	// ящик соединений: сессия после перехода держит соединение через сервер.
	ectx, cancel := context.WithTimeout(t.ctx, full)
	var bg connBox
	type done struct {
		res bypass.Result
		err error
	}
	ch := make(chan done, 1)
	go func() {
		defer logx.Recover("обход в фоне " + dst.String())
		res, err := run.establish(ectx, remote, full, &bg)
		ch <- done{res, err}
	}()
	hedge := time.NewTimer(autoBypassBudget)
	defer hedge.Stop()
	select {
	case d := <-ch:
		cancel()
		return run.finish(d.res, d.err, ctx.Err() == nil, false)
	case <-ctx.Done(): // сессию сбросили до перехода — обход больше не нужен
		cancel()
		d := <-ch
		run.finish(d.res, d.err, false, false)
		return nil, nil, "сессия сброшена во время обхода", "", false
	case <-hedge.C:
		t.cfg.Stats.AutoBypassHedged.Add(1)
		if late != nil {
			late.Add(1) // итог попытки придёт после перехода (проба соединения ждёт его)
		}
		go func() {
			if late != nil {
				defer late.Done()
			}
			defer logx.Recover("обход в фоне " + dst.String())
			defer cancel()
			d := <-ch
			// Вывод о стратегии — если туннель жив (срок попытки истекает сам,
			// это не сброс); сеть проверяет finish.
			if c, _, _, _, ok := run.finish(d.res, d.err, t.ctx.Err() == nil, true); ok {
				abort(c) // соединение уже обслужено сервером — прямое не нужно
			}
		}()
		return nil, nil, fmt.Sprintf("не ответил за %d мс (попытка доигрывается в фоне)", autoBypassBudget.Milliseconds()), "", false
	}
}

// bypassRun — одна попытка обхода для соединения (параметры для establish и
// итога finish; в AUTO итог может подводиться в фоне после перехода).
type bypassRun struct {
	t           *Tunnel
	pol         *policy.Engine
	key         bypass.Key
	first       sniff.First
	label       policy.Label
	app         string
	dst         netip.AddrPort
	cands       []desync.Strategy
	maxAttempts int
	debugDrop   bool
	start       time.Time
	hopsUsed    int // число хопов, с которым считался TTL подделки (0 — не понадобилось)
}

// establish — попытки стратегиями (и общими без подделки, если свои неприменимы).
func (r *bypassRun) establish(ctx context.Context, remote net.Conn, budget time.Duration, box *connBox) (bypass.Result, error) {
	t, dst, key, pol := r.t, r.dst, r.key, r.pol
	cfg := pol.Config()
	st := t.cfg.Stats
	redial := func(ctx context.Context) (net.Conn, error) {
		c, err := t.cfg.Dialer.DialTCP(ctx, dst)
		if err == nil {
			box.Store(c) // чтобы сброс оборвал и это соединение
			if r.debugDrop {
				blackhole(c)
			}
		}
		return c, err
	}
	res, err := bypass.Establish(ctx, bypass.Params{
		First:  r.first.Raw,
		Hello:  r.first.Hello,
		Conn:   remote,
		Redial: redial,
		Hops: func(ctx context.Context) int {
			r.hopsUsed = t.hops(ctx, key.Net, dst)
			return r.hopsUsed
		},
		Candidates:  r.cands,
		Budget:      budget,
		MaxAttempts: r.maxAttempts,
	})
	// Все проверенные кандидаты неприменимы (обычно — число хопов до узла не
	// замерить, а подделке оно нужно, или единственная проверенная — с
	// подделкой): одна попытка стратегиями общего списка без подделки, в
	// оставшееся время. Только для групп с общим списком — это их же
	// стратегии, исходы идут в подбор как обычно. Группе со своим списком
	// (видео) запасной заход вернул бы приёмы, показывающие DPI имя, — там RST.
	if err != nil && ctx.Err() == nil && cfg.ForceStrategy == "" && !pol.OwnStrategies(r.label) && allNotApplicable(res.Attempts) {
		var fb []desync.Strategy
		for _, s := range t.strategiesFor(pol, policy.Label{}) {
			if !s.HasFake() && !slices.ContainsFunc(r.cands, func(c desync.Strategy) bool { return c.ID == s.ID }) {
				fb = append(fb, s)
			}
		}
		fb = t.orderForNode(key.Net, dst, fb)
		left := budget - time.Since(r.start)
		if len(fb) > 0 && left > 500*time.Millisecond {
			st.BypassFallbackGlobal.Add(1)
			logx.Every("bypass-fallback "+key.Service+"·"+key.Group, time.Minute, logx.Info,
				"обход [%s] %s: проверенные стратегии неприменимы (%s) → одна попытка общими без подделки",
				who(r.label, r.app), dst, describeAttempts(res.Attempts))
			res2, err2 := bypass.Establish(ctx, bypass.Params{
				First: r.first.Raw, Hello: r.first.Hello,
				Conn:        res.Conn, // нетронутое соединение первой попытки (nil — переподключится)
				Redial:      redial,
				Candidates:  fb,
				Budget:      left,
				MaxAttempts: 1,
			})
			res2.Attempts = append(res.Attempts, res2.Attempts...)
			res, err = res2, err2
		}
	}
	return res, err
}

// finish — итог попыток: статистика, подбор, память неудач AUTO, журнал.
// alive — выводы о стратегиях можно делать (сессию не сбросили); late —
// итог подводится в фоне, соединение уже ушло через сервер (AUTO).
func (r *bypassRun) finish(res bypass.Result, err error, alive, late bool) (conn net.Conn, pending []byte, info, winner string, ok bool) {
	t, key, dst, pol := r.t, r.key, r.dst, r.pol
	st := t.cfg.Stats
	sel := t.cfg.Selector
	took := time.Since(r.start)
	// Выводы о стратегиях — только если за время попыток не сменилась сеть
	// и сессию не сбросили.
	report := alive && t.netKey() == key.Net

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
			t.forgetHops(key.Net, dst, r.hopsUsed)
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
	who := who(r.label, r.app)
	if err != nil {
		st.BypassFailed.Add(1)
		if res.Conn != nil {
			abort(res.Conn) // нетронутое соединение (все стратегии неприменимы)
		}
		// AUTO: в память неудач — только признаки DPI. Нехватка бюджета,
		// локальное ожидание и «подделка дошла до сервера» (наша ошибка в числе
		// хопов — замер уже сброшен, следующее соединение пройдёт) о блокировке
		// ничего не говорят: это соединение всё равно уйдёт через сервер, но
		// узел и группа — нет.
		if report {
			switch {
			case slices.ContainsFunc(res.Attempts, func(a bypass.Attempt) bool { return dpiFailure(a.Outcome) }):
				t.fbFail(pol, key, dst, "рукопожатие")
			case onlyLeaks(res.Attempts):
				// Подделка дошла до сервера — наша ошибка в числе хопов (потолок
				// уже снижен): проба обхода не провалена, её отпустит конец
				// соединения, и следующее соединение попробует с меньшим TTL.
			default:
				t.fbWeak(pol, key, "обход не дошёл до ответа: "+summary)
			}
		}
		if late {
			logx.Infof("%s обход [%s] %s: в фоне — не удался за %d мс: %s", fbTag, who, dst, took.Milliseconds(), summary)
		}
		return nil, nil, fmt.Sprintf("не удался за %d мс: %s", took.Milliseconds(), summary), "", false
	}
	if late {
		// Обход дошёл до ServerHello, но позже, чем приложение могло ждать:
		// стратегия рабочая (подбор её запомнил), однако для сроков ТЗ медленно
		// — в память неудач как «медленный обход»: после повторов в разных
		// местах группа пойдёт через сервер, проба по сроку перепроверит.
		st.AutoBypassLateOK.Add(1)
		if report {
			t.fbFail(pol, key, dst, fmt.Sprintf("обход медленный (%d мс)", took.Milliseconds()))
		}
		logx.Infof("%s обход [%s] %s: в фоне дошёл до ответа за %d мс (%s) — стратегия рабочая, но медленнее %d мс; соединение уже обслужил сервер",
			fbTag, who, dst, took.Milliseconds(), res.Winner, autoBypassBudget.Milliseconds())
		return res.Conn, nil, "", "", true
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

// HopStore — замеры числа хопов до подсетей и потолки после утечек подделки.
// Ключ — «сеть|подсеть», поэтому одна память годится всем туннелям процесса:
// мост создаёт её один раз, и перезапуск VPN или смена режима не начинают
// замеры с нуля (иначе первая пачка соединений после старта шла на догадку).
type HopStore struct {
	mu    sync.Mutex
	cache map[string]*hopEntry
	cap   map[string]hopCap
}

// NewHopStore — пустая память хопов.
func NewHopStore() *HopStore {
	return &HopStore{cache: map[string]*hopEntry{}, cap: map[string]hopCap{}}
}

// hopCap — потолок числа хопов подсети после утечки подделки до сервера: TTL
// подделки дальше не поднимается выше, чем тот, что утёк, минус один, —
// откуда бы ни взялось число (замер, догадка по соседним подсетям /16). Без
// потолка догадка по соседу с более длинным путём повторяла утечку на каждом
// соединении (2026-12-17: 57.144.222.0/24 — 17 хопов, 57.144.244.0/24 — 15).
type hopCap struct {
	max int
	at  time.Time
}

// hopsKey — ключ кэша хопов: сеть и подсеть /24 (IPv6 — /48).
func hopsKey(nk string, dst netip.AddrPort) string {
	bits := 24
	if dst.Addr().Is6() {
		bits = 48
	}
	pfx, _ := dst.Addr().Prefix(bits)
	return nk + "|" + pfx.String()
}

// capHops ограничивает h потолком подсети k (hs.mu не держим).
func (t *Tunnel) capHops(k string, h int) int {
	t.hs.mu.Lock()
	defer t.hs.mu.Unlock()
	c, ok := t.hs.cap[k]
	if !ok {
		return h
	}
	if time.Since(c.at) > hopsTTL {
		delete(t.hs.cap, k)
		return h
	}
	if h > c.max {
		return c.max
	}
	return h
}

// hops — число хопов до dst в текущей сети. Кэш на подсеть /24 (IPv6 — /48):
// узлы одного сервиса рядом. Параллельные соединения ждут один замер.
func (t *Tunnel) hops(ctx context.Context, nk string, dst netip.AddrPort) int {
	k := hopsKey(nk, dst)
	return t.capHops(k, t.hopsRaw(ctx, k, nk, dst))
}

// hopsRaw — число хопов без потолка утечки.
func (t *Tunnel) hopsRaw(ctx context.Context, k, nk string, dst netip.AddrPort) int {
	t.hs.mu.Lock()
	e, ok := t.hs.cache[k]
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
		if len(t.hs.cache) > 512 {
			clear(t.hs.cache)
		}
		e = &hopEntry{done: make(chan struct{})}
		t.hs.cache[k] = e
		t.hs.mu.Unlock()
		go t.measureHops(e, k, nk, dst)
	} else {
		t.hs.mu.Unlock()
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
		return t.hopsFallbackSafe(nk, dst)
	case <-timer.C:
		if g := t.hopsFallbackSafe(nk, dst); g > 0 {
			return g
		}
	case <-ctx.Done():
		return t.hopsFallbackSafe(nk, dst)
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
	t.hs.mu.Lock()
	defer t.hs.mu.Unlock()
	best, bestAt, near := 0, time.Time{}, false
	for k, e := range t.hs.cache {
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
	t.hs.mu.Lock()
	defer t.hs.mu.Unlock()
	nearMin, anyMin := 0, 0
	for k, e := range t.hs.cache {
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

// hopsGuessMargin — запас догадки по соседним подсетям: заниженный TTL
// безопасен (подделке достаточно пройти DPI провайдера в первых хопах),
// завышенный доводит подделку до сервера и ломает соединение. Соседняя
// подсеть того же /16 бывает дальше на 2 хопа (Wi‑Fi: 57.144.222.0/24 — 17,
// 57.144.244.0/24 — 15; LTE: догадка 15 при замере 13, 2026-12-17).
const hopsGuessMargin = 2

// hopsFallbackSafe — догадка по соседям с запасом (не меньше 2: TTL подделки ≥ 1).
func (t *Tunnel) hopsFallbackSafe(nk string, dst netip.AddrPort) int {
	g := t.hopsFallback(nk, dst)
	if g == 0 {
		return 0
	}
	return max(g-hopsGuessMargin, 2)
}

// forgetHops — после утечки подделки до сервера: число хопов, видимо, завышено.
// Замер подсети — заново, а used (хопы, с которыми подделка утекла) задаёт
// потолок: следующие подделки не выше прежнего TTL минус один.
func (t *Tunnel) forgetHops(nk string, dst netip.AddrPort, used int) {
	k := hopsKey(nk, dst)
	t.hs.mu.Lock()
	delete(t.hs.cache, k)
	capped := false
	if used > 1 {
		if c, ok := t.hs.cap[k]; !ok || used-1 < c.max || time.Since(c.at) > hopsTTL {
			t.hs.cap[k] = hopCap{max: used - 1, at: time.Now()}
			capped = true
		}
	}
	t.hs.mu.Unlock()
	if capped {
		logx.Infof("обход: до %s подделка дошла до сервера с хопами %d → потолок %d (TTL подделки не выше %d), замер заново",
			k[strings.IndexByte(k, '|')+1:], used, used-1, used-2)
	}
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
	if hops == 0 && t.ctx.Err() != nil {
		// Туннель остановлен посреди замера: память общая для туннелей, «не
		// удалось» в ней остаться не должно — следующий туннель замерит заново.
		t.hs.mu.Lock()
		if t.hs.cache[k] == e {
			delete(t.hs.cache, k)
		}
		t.hs.mu.Unlock()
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

// Сторож после рукопожатия: правила суда — episodeTracker (episode.go:
// D1 — запрос не доставлен, D2 — ответа нет / только служебные записи,
// D3 — ответ встал посреди TLS-записи; константы epReqMin, epReqMax, epD1Min,
// epD3Quiet, epWindow). D1/D2 — свойство узла (стратегию не откладывают),
// D3 — возможно, стратегии.
const (
	// watchIdleMax — сколько сторож ждёт первый запрос по открытому заранее
	// соединению; deathsToDemote — смертей D1/D2 подряд до откладывания стратегии.
	watchIdleMax = 2 * time.Minute
	// backpressureMax — приложение не забирает данные дольше — вердикт откладывается
	// на backpressureDelay (молчание сети не доказано).
	backpressureMax   = 200 * time.Millisecond
	backpressureDelay = 250 * time.Millisecond
	deathsToDemote    = 2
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
	// deathD2h — после запроса пришли только служебные записи (заголовки), данных нет.
	deathD2h deathKind = "D2 только служебные записи"
	deathD3  deathKind = "D3 встал посреди записи"
)

// bypassWatch — что сторож узнал о соединении с обходом. Суд над запросами —
// episodeTracker (episode.go, чистая логика); здесь — склейка: таймер, TCP_INFO,
// подбор стратегии, журнал.
type bypassWatch struct {
	key       bypass.Key
	id        string
	dst       netip.AddrPort
	remote    net.Conn
	flow      *relay.Flow // DownWriteAt — подпор приложения
	sock      desync.Sock // для TCP_INFO; создаётся один раз, только в горутине сторожа
	tr        *episodeTracker
	strict    bool // узел видео (rr*---sn-*): служебные записи — не ответ
	lifetime  bool // судить каждый запрос всё время жизни (этап 1)
	confirmed atomic.Bool
	stalled   atomic.Bool
	judged    atomic.Bool               // смерть уже учтена (сторож или итог) — один раз
	node      *nodeCtx                  // здоровье видеоузла (этап 2); nil или !ok — без учёта
	ttfbMs    atomic.Int64              // от запроса до начала ответа; -1 — не было
	host      string                    // SNI (стартовые узлы Onesie)
	pathMode  Mode                      // проба пути при тишине (pathprobe.go): off|observe
	probe     atomic.Pointer[pathProbe] // последняя проба пути соединения (прежние — по prev)
	spared    bool                      // Onesie не рвём: счётчик уже учтён (только горутина сторожа)
}

func (t *Tunnel) newBypassWatch(key bypass.Key, id string, dst netip.AddrPort, remote net.Conn, flow *relay.Flow, host string, wm policy.Watch, nc *nodeCtx) *bypassWatch {
	g := t.groupOf(key.Service, key.Group)
	strict := g.IsMedia() && g.IsNode(host) // узел раздачи видео (policy.Group.Media)
	// Этап 1: поздние запросы узлов видео по умолчанию судятся в тени (observe).
	episodes, _ := ParseMode(wm.Episodes, ModeObserve)
	// Этап 3: быстрый D2-заголовки по умолчанию в тени (только узлы видео, ниже).
	headers, _ := ParseMode(wm.HeadersKill, ModeObserve)
	late, _ := ParseMode(wm.LateStall, ModeOff)
	// F2: Onesie по сроку — по умолчанию тень (профиль стартовых запросов).
	onesie, _ := ParseMode(wm.OnesieCut, ModeObserve)
	pathMode := pathProbeMode(wm.PathProbe, strict)
	lifetime := strict && episodes != ModeOff
	// Карантин открытого соединения: по умолчанию тень; только узлы видео с
	// учётом здоровья (nodeCtx).
	live, _ := ParseMode(wm.LiveQuarantine, ModeObserve)
	if !strict { // быстрые правила — только для узлов видео (план, раздел 1.1)
		headers, late, onesie, live = ModeOff, ModeOff, ModeOff, ModeOff
	}
	var nodes liveNodes
	if live != ModeOff && nc != nil && nc.ok && t.cfg.Nodes != nil {
		nodes = liveNodeLookup{t: t, nc: nc}
	}
	now := time.Now()
	known := onesie != ModeOff && t.onesie.known(key.Net, host, now)
	if onesie == ModeOn && !known && !wm.OnesieCutAll {
		onesie = ModeObserve // режем только известные стартовые узлы сети
	}
	var gate func(time.Time) (time.Time, time.Time)
	if onesie != ModeOff && host != "" {
		// Режется старт, а не узел: прошлые кандидат и обрыв на узле сети.
		gate = func(at time.Time) (time.Time, time.Time) { return t.onesie.cand(key.Net, host, at) }
	}
	w := &bypassWatch{key: key, id: id, dst: dst, remote: remote, flow: flow, strict: strict, lifetime: lifetime, host: host, pathMode: pathMode,
		tr: newEpisodeTracker(epParams{Lifetime: lifetime, Strict: strict, D2First: t.d2For(key, strict), D2Later: t.d2LaterFor(key),
			Episodes: episodes, HeadersKill: headers, LateStall: late, ConfirmNeed: t.confirmNeed(key),
			OnesieCut: onesie, OnesieCutAt: time.Duration(wm.OnesieCutMs) * time.Millisecond, OnesieKnown: known,
			OnesieGate: gate, OnesieSpare: strict && wm.OnesieSpare == policy.WatchOn, LiveQuar: live,
			LiveQuarSuspect: wm.LiveQuarSuspect, Nodes: nodes}, now),
		node: nc}
	w.ttfbMs.Store(-1)
	return w
}

// observeUp / observeDown — наблюдатели relay (вверх — без ClientHello: он ушёл в Establish).
func (w *bypassWatch) observeUp(b []byte, now time.Time)   { w.tr.Up(len(b), now) }
func (w *bypassWatch) observeDown(b []byte, now time.Time) { w.tr.Down(b, now) }

// ensureSock — сокет для TCP_INFO (только в горутине сторожа); nil — нет.
func (w *bypassWatch) ensureSock() desync.Sock {
	if w.sock == nil && w.remote != nil {
		if s, err := desync.NewSock(w.remote); err == nil {
			w.sock = s
		}
	}
	return w.sock
}

// tcpState — снимок TCP исходящего сокета для сторожа и журнала.
func (w *bypassWatch) tcpState() (desync.TCPInfo, bool) {
	if w.ensureSock() == nil {
		return desync.TCPInfo{}, false
	}
	info, err := w.sock.Info()
	return info, err == nil
}

// watchBypass подтверждает стратегию, когда по соединению реально пошли
// данные, и обрывает соединение, если оно умерло после рукопожатия: такая
// стратегия на этом узле не работает, а приложение быстрее переподключится.
// Работает на событиях (Wake трекера и один таймер на ближайший срок), без
// периодического тикера: без открытого запроса — ни одного пробуждения.
func (t *Tunnel) watchBypass(w *bypassWatch, done <-chan struct{}, sess *session) {
	tr := w.tr
	confirm := func() {
		w.confirmed.Store(true)
		t.confirm(w.key, w.id)
		t.markNodeGood(w.key.Net, w.dst, w.id)
		t.fb.NodeOK(nodeKeyOf(w.key.Net, w.dst)) // узел снова отдаёт данные напрямую — ступень с нуля
	}
	kill := func(kind deathKind, detail string, since time.Duration) {
		if w.judged.Swap(true) {
			return
		}
		w.stalled.Store(true)
		reason := fmt.Sprintf("обход %s: %s", w.id, kind)
		sess.reset.Store(&reason)
		t.bypassDead(w, kind, detail, since)
		w.pathProbeEnd() // идущая проба пути — последний снимок до обрыва
		sess.abort()
	}
	st := t.cfg.Stats
	served := func() {
		for _, v := range tr.TakeServed() {
			st.EpServed.Add(1)
			if w.node != nil {
				t.nodeReport(w.node, nodehealth.EvServed, "данные")
			}
			switch {
			case v.Pos == 1 && !v.Late:
				w.ttfbMs.Store(v.TTFB.Milliseconds())
				t.noteTTFB(w.key, v.TTFB)
				t.clearDeaths(w.key.Net, w.dst, w.id) // узел отвечает — счёт смертей заново
			case !v.Ambig: // ответ мог быть на прежний запрос с тенью — не замер
				t.noteLaterTTFB(w.key, v.TTFB)
			}
		}
		right, wrong := tr.TakeShadow()
		st.EpShadowRight.Add(int64(right))
		st.EpShadowWrong.Add(int64(wrong))
		hr, hw := tr.TakeHdrShadow()
		st.EpHdrShadowRight.Add(int64(hr))
		st.EpHdrShadowWrong.Add(int64(hw))
		t.addLiveStats(tr)
	}
	// Без Lifetime — как прежний сторож: первый запрос ждём не дольше watchIdleMax.
	// С Lifetime ждать бесплатно (без таймера) — заранее открытые соединения тоже судятся.
	idleUntil := time.Now().Add(watchIdleMax)
	timer := time.NewTimer(watchIdleMax)
	if w.lifetime {
		timer.Stop()
	}
	defer timer.Stop()
	d2 := t.d2For(w.key, w.strict)
	inBP := false // идёт подпор приложения
	for {
		select {
		case <-done:
			served() // точность тени по эпизодам, закрытым итогом, — в afterBypass
			if tr.TakeConfirm() {
				confirm()
			}
			return
		case <-t.ctx.Done():
			return
		case <-tr.Wake():
		case <-timer.C:
		}
		st.WatchWakeups.Add(1)
		now := time.Now()
		served() // до выхода по подтверждению: иначе быстрый TTFB терялся
		if tr.TakeConfirm() {
			confirm()
			if !w.lifetime && !tr.OnesieArmed() { // срок Onesie впереди — ждём его
				return
			}
		}
		// Карантин открытого соединения — на открытии запроса, раньше отсрочки по
		// подпору и Check: RST (on) должен успеть до ожидания.
		if lv := tr.LiveQuar(now); lv.Kind == vLiveQuar {
			if lv.Act == actKill {
				t.liveQuarKill(w, sess, lv)
				return
			}
			logx.Infof("сторож [%s] %s: карантин-тень — убил бы запрос №%d %s", w.key, w.dst, lv.Pos, lv.Detail)
		}
		if tr.NeedBase() {
			d2 = t.d2For(w.key, w.strict) // срок — на момент запроса, как прежде
			tr.SetD2(d2, t.d2LaterFor(w.key))
			tr.SetBase(w.tcpView())
		}
		// Подпор: есть неотвеченный запрос, а приложение не забирает данные дольше
		// backpressureMax — молчание сети не доказано (relay не читает сервер, пока
		// пишет приложению). Вердикт откладываем (Check не вызываем: его вердикт
		// окончателен) и после подпора даём ещё backpressureDelay.
		if tr.Pending() {
			if wb := w.flow.DownWriteAt.Load(); wb != 0 && now.Sub(time.Unix(0, wb)) > backpressureMax {
				if !inBP {
					inBP = true
					st.WatchBackpressure.Add(1)
				}
				rearm(timer, now.Add(backpressureDelay), now)
				continue
			}
			if inBP {
				inBP = false
				rearm(timer, now.Add(backpressureDelay), now)
				continue
			}
		}
		var tcp tcpView
		if tr.WantTCP() {
			tcp = w.tcpView()
		}
		v, next := tr.Check(now, tcp)
		if v.Kind == vOnesieCut {
			t.onesieCut(w, sess, v)
			return
		}
		// Проба пути — до обрыва (kill ниже): снимок, пока сокет открыт.
		if w.pathMode != ModeOff && silenceKind(v.Kind) {
			t.pathProbeStart(w, v, done)
		}
		hdrShadow := v.Fast && v.Act == actShadow // тень быстрого D2-заголовки — свои счётчики
		if v.Kind != vNone && !hdrShadow {
			st.EpJudged.Add(1)
			switch v.Kind {
			case vD1:
				st.EpD1.Add(1)
			case vD2None:
				st.EpD2None.Add(1)
			case vD2Hdr:
				st.EpD2Hdr.Add(1)
			case vD3, vLateStall:
				st.EpD3.Add(1)
			}
		}
		switch v.Act {
		case actKill:
			switch {
			case v.Late:
				st.EpLaterKills.Add(1)
				// Срок поздних может только сокращаться по настоящим ответам —
				// цензурированный замер «не меньше», чтобы он мог расти.
				t.noteLaterTTFB(w.key, v.Since*5/4)
			case v.Pos == 1 && (v.Kind == vD2None || v.Kind == vD2Hdr) && v.Since >= d2-watchTick:
				// Срок вышел без ответа: замер TTFB «не меньше» — чтобы срок D2 мог
				// расти. Быстрый обрыв по заголовкам (раньше срока) — не замер.
				t.noteTTFBCensored(w.key, v.Since*3/2)
			}
			if ev, ok := nodeEvent(v.Kind, v.Late, false); ok && w.node != nil {
				t.nodeReport(w.node, ev, v.Detail)
			}
			kill(deathOf(v.Kind), v.Detail, v.Since)
			return
		case actShadow:
			if !hdrShadow && !v.Spared { // пощажённый Onesie — свои счётчики (OnesieSpare*)
				st.EpShadowKills.Add(1)
			}
			// Тень сторожа (поздний запрос без ответа) — всё равно свидетельство
			// молчания узла: жёсткое событие для здоровья (одно на соединение).
			if (v.Kind == vD2None || v.Kind == vD1) && w.node != nil {
				if ev, ok := nodeEvent(v.Kind, v.Late, false); ok {
					t.nodeReport(w.node, ev, "тень сторожа: "+v.Detail)
				}
			}
			mark := ""
			if v.Spared {
				// Onesie не рвём (watch.onesieSpare): RST заменён тенью — ни смерти,
				// ни откладывания стратегии; здоровье узла — как у тени (выше).
				mark = " (Onesie не рвём)"
				if !w.spared {
					w.spared = true
					st.OnesieSparedKill.Add(1)
				}
			}
			logx.Infof("сторож [%s] %s: тень — убил бы запрос №%d (%s)%s: %s", w.key, w.dst, v.Pos, v.Kind, mark, v.Detail)
		case actNone:
			if v.Kind != vNone && v.Kind != vServed {
				logx.Infof("сторож [%s] %s: запрос №%d — %s (только журнал): %s", w.key, w.dst, v.Pos, v.Kind, v.Detail)
			}
		}
		if tr.Done() {
			return
		}
		if !w.lifetime && tr.Episodes() == 0 {
			if !now.Before(idleUntil) {
				return
			}
			if next.IsZero() || next.After(idleUntil) {
				next = idleUntil
			}
		}
		rearm(timer, next, now)
	}
}

// pathProbeStart — проба пути на вердикте сторожа о тишине (pathprobe.go):
// одна на эпизод (запрос №N), не больше одной идущей на соединение, в
// пределах pathLim. Быстрый D2-заголовки в тени не пробуется: он часто
// ошибается, а при настоящей тишине D2 по сроку того же запроса даст свой
// вердикт. Только в горутине сторожа.
func (t *Tunnel) pathProbeStart(w *bypassWatch, v verdict, done <-chan struct{}) {
	if v.Fast && v.Act == actShadow {
		return
	}
	prev := w.probe.Load()
	if prev != nil {
		if v.Pos <= prev.cause.Pos {
			return // этот эпизод уже пробовали
		}
		if _, ended := prev.result(); !ended {
			t.cfg.Stats.PathProbeBusy.Add(1)
			return
		}
	}
	now := time.Now()
	if !t.pathLim.allow(now) {
		t.cfg.Stats.PathProbeLimited.Add(1)
		return
	}
	p := startPathProbe(w.ensureSock(), v, v.Act == actKill, now,
		func(p *pathProbe, r pathResult) { t.pathProbeReport(w, p, r) })
	p.prev = prev
	w.probe.Store(p)
	if _, ended := p.result(); !ended {
		go p.run(pathProbeWait, done, t.ctx.Done())
	}
}

// pathProbeReport — вывод пробы: счётчик и строка журнала (без содержимого
// трафика: только числа TCP_INFO и времена).
func (t *Tunnel) pathProbeReport(w *bypassWatch, p *pathProbe, r pathResult) {
	st := t.cfg.Stats
	switch r.V {
	case pvDead:
		st.PathProbeDead.Add(1)
	case pvAliveSilent:
		st.PathProbeAliveSilent.Add(1)
	case pvNoKAAck:
		st.PathProbeNoKeepaliveAck.Add(1)
	case pvAliveData:
		st.PathProbeAliveData.Add(1)
	default:
		st.PathProbeNoData.Add(1)
	}
	logx.Infof("сторож [%s] %s: проба пути: %s — повод %s №%d (%s)", w.key, w.dst, r, p.cause.Kind, p.cause.Pos, p.cause.Act)
}

// pathProbeEnd — соединение закрывается (relay.Opts.BeforeClose): последний
// снимок пробы, пока сокет открыт.
func (w *bypassWatch) pathProbeEnd() {
	if p := w.probe.Load(); p != nil {
		p.finish(time.Now())
	}
}

// onesieCut — обрыв ответа Onesie по сроку (режим on): RST приложению, как у
// смерти, но это не смерть — ни bypassDead, ни здоровья узла, ни откладывания
// стратегии, ни замеров TTFB; afterBypass по sess.reset итог не судит.
func (t *Tunnel) onesieCut(w *bypassWatch, sess *session, v verdict) {
	if w.judged.Swap(true) {
		return
	}
	reason := fmt.Sprintf("обход %s: %s %d мс", w.id, v.Kind, v.Since.Milliseconds())
	sess.reset.Store(&reason)
	// Повтор приложения к узлу после обрыва второй раз не режется (onesieRetryWin).
	t.onesie.cutNote(w.key.Net, w.host, time.Now())
	logx.Infof("сторож [%s] %s: %s — RST приложению (не смерть: узел и стратегия не трогаются): %s",
		w.key, w.dst, v.Kind, v.Detail)
	w.pathProbeEnd()
	sess.abort()
}

// liveQuarKill — RST запроса к узлу в карантине (с watch.liveQuarSuspect — и в
// подозрении) по открытому соединению (watch.liveQuarantine=on): как у смерти, но это не смерть — ни bypassDead, ни
// события здоровья узла (он уже в карантине), ни откладывания стратегии, ни
// замеров TTFB; afterBypass по sess.reset итог не судит.
func (t *Tunnel) liveQuarKill(w *bypassWatch, sess *session, v verdict) {
	if w.judged.Swap(true) {
		return
	}
	reason := fmt.Sprintf("обход %s: %s", w.id, v.Kind)
	sess.reset.Store(&reason)
	logx.Infof("сторож [%s] %s: %s — RST запроса №%d %s; не смерть: узел и стратегия не трогаются",
		w.key, w.dst, v.Kind, v.Pos, v.Detail)
	w.pathProbeEnd()
	sess.abort()
}

// addLiveStats — счётчики карантина открытого соединения с прошлого вызова.
func (t *Tunnel) addLiveStats(tr *episodeTracker) {
	c := tr.TakeLive()
	if c == (liveCounts{}) {
		return
	}
	st := t.cfg.Stats
	st.LiveQrSeen.Add(c.Seen)
	st.LiveQrQuarRight.Add(c.QuarRight)
	st.LiveQrQuarWrong.Add(c.QuarWrong)
	st.LiveQrQuarUnknown.Add(c.QuarUnknown)
	st.LiveQrSuspRight.Add(c.SuspRight)
	st.LiveQrSuspWrong.Add(c.SuspWrong)
	st.LiveQrSuspUnknown.Add(c.SuspUnknown)
	st.LiveQrSaveMsSum.Add(c.SaveMsSum)
	st.LiveQrSaveN.Add(c.SaveN)
	st.LiveQrLateData.Add(c.LateData)
	st.LiveQrReqHealthy.Add(c.ReqHealthy)
	st.LiveQrReqProbation.Add(c.ReqProbation)
	st.LiveQrKilled.Add(c.Killed)
	st.LiveQrKilledSusp.Add(c.KilledSusp)
	st.LiveQrLimited.Add(c.Limited)
}

// onesieEnd — итог профиля Onesie: счётчики и память стартовых узлов.
func (t *Tunnel) onesieEnd(w *bypassWatch) {
	r := w.tr.OnesieResult()
	if !r.Cand {
		return
	}
	st := t.cfg.Stats
	st.OnesieSeen.Add(1)
	if r.Known {
		st.OnesieKnown.Add(1)
	}
	if r.WouldCut {
		st.OnesieWouldCut.Add(1)
	}
	if r.Cut {
		st.OnesieCut.Add(1)
	}
	if r.SelfEnd {
		st.OnesieSelfEnd.Add(1)
	}
	if r.Spared {
		st.OnesieSpared.Add(1)
	}
	if r.Repeat {
		st.OnesieRepeat.Add(1)
	}
	if r.AfterCut {
		st.OnesieRetryAfterCut.Add(1)
	}
	if r.SaveMs >= 0 {
		st.OnesieSaveMsSum.Add(r.SaveMs)
		st.OnesieSaveN.Add(1)
	}
	if r.Learn && t.onesie.learn(w.key.Net, w.host, time.Now()) {
		st.OnesieLearned.Add(1)
		logx.Infof("сторож [%s] %s: %s — стартовый узел Onesie сети запомнен (узлов в сети %d)",
			w.key, w.dst, w.host, t.onesie.count(w.key.Net))
	}
}

// rearm взводит таймер на next (ноль — остановить).
func rearm(timer *time.Timer, next, now time.Time) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	if !next.IsZero() {
		timer.Reset(max(0, next.Sub(now)))
	}
}

// deathOf — вид смерти для учёта по вердикту трекера.
func deathOf(k verdictKind) deathKind {
	switch k {
	case vD1:
		return deathD1
	case vD2Hdr:
		return deathD2h
	case vD3, vLateStall:
		return deathD3
	}
	return deathD2
}

// tcpView — снимок TCP для трекера (только в горутине сторожа).
func (w *bypassWatch) tcpView() tcpView {
	info, ok := w.tcpState()
	if !ok {
		return tcpView{}
	}
	return tcpView{OK: true, Unacked: info.Unacked, NotSent: info.NotSent, TotalRetrans: info.TotalRetrans,
		BytesAcked: info.BytesAcked, RTO: info.RTO, RTT: info.RTT}
}

func (t *Tunnel) confirmNeed(k bypass.Key) int64 {
	if b := t.groupOf(k.Service, k.Group).ConfirmBytes(); b > 0 {
		return int64(b) // policy.Group.ConfirmKB (видео YouTube — 64 КБ)
	}
	return confirmOther
}

// groupOf — свойства группы в текущих настройках (nil — нет такой группы).
func (t *Tunnel) groupOf(service, group string) *policy.Group {
	if p := t.cfg.Policy.Load(); p != nil {
		return p.Group(service, group)
	}
	return nil
}

// afterBypass — итог соединения с обходом (episodeTracker.End): сервер оборвал
// или закрыл его после запроса приложения раньше, чем отдал порог
// подтверждения, — смерть после рукопожатия.
func (t *Tunnel) afterBypass(w *bypassWatch, res relay.Result, sess *session, took time.Duration) {
	// End — всегда: он же дозасчитывает точность тени по последним запросам.
	v := w.tr.End(res.ErrSide == relay.SideServer, res.Err == nil && res.FirstEOF == relay.SideServer, time.Now())
	right, wrong := w.tr.TakeShadow()
	t.cfg.Stats.EpShadowRight.Add(int64(right))
	t.cfg.Stats.EpShadowWrong.Add(int64(wrong))
	hr, hw := w.tr.TakeHdrShadow()
	t.cfg.Stats.EpHdrShadowRight.Add(int64(hr))
	t.cfg.Stats.EpHdrShadowWrong.Add(int64(hw))
	t.addLiveStats(w.tr) // кандидаты, решённые концом соединения
	switch w.tr.SpareOutcome() {
	case spareServed:
		t.cfg.Stats.OnesieSpareServed.Add(1)
	case spareSilent:
		t.cfg.Stats.OnesieSpareSilent.Add(1)
	}
	t.onesieEnd(w)
	// Сервер действительно закрыл соединение без ответа — событие для здоровья
	// узла, даже если смерть по прежним правилам не учитывается (тень поздних).
	// Сброс сервером почти сразу после запроса (<1 с) — истечение простоявшего
	// соединения, а не молчание узла (план, 1.3): не событие.
	// Для первого запроса «нет ответа» по итогу — только после срока D2 (раньше
	// сервер/DPI мог оборвать по иной причине).
	late := v.Late || v.Pos > 1
	minSince := time.Second
	if !late {
		minSince = t.d2For(w.key, w.strict) - watchTick
	}
	if v.Kind != vNone && w.node != nil && !w.stalled.Load() && sess.reset.Load() == nil &&
		(v.Kind != vD2None || v.Since >= minSince) {
		if ev, ok := nodeEvent(v.Kind, late, true); ok {
			t.nodeReport(w.node, ev, "сервер закрыл: "+v.Detail)
		}
	}
	// С Lifetime подтверждение не мешает итогу: «сервер молча оборвал» поздний
	// неотвеченный запрос — событие для здоровья узла (этап 2); End сам
	// проверяет порог подтверждения для запроса №1.
	if (w.confirmed.Load() && !w.lifetime) || w.stalled.Load() || sess.reset.Load() != nil {
		return
	}
	if v.Act != actKill || w.judged.Swap(true) {
		return
	}
	t.bypassDead(w, deathOf(v.Kind), fmt.Sprintf("сервер оборвал через %s %s", took.Round(100*time.Millisecond), v.Detail), v.Since)
}

// bypassDead учитывает смерть соединения после рукопожатия. D1/D2 («ответа
// нет совсем») — свойство узла, а не стратегии: стратегию не откладываем
// (иначе следующее соединение к узлу начнёт с менее проверенной и с двумя
// попытками). D3 (встал посреди записи) может зависеть от стратегии: она
// откладывается на узле и идёт в подбор группы (с весом, см. Selector).
// dpiFailure — исход попытки, говорящий о блокировке (для памяти AUTO).
// onlyLeaks: все применённые попытки кончились утечкой подделки до сервера.
func onlyLeaks(as []bypass.Attempt) bool {
	n := 0
	for _, a := range as {
		switch a.Outcome {
		case bypass.NotApplicable, bypass.Aborted:
		case bypass.FailFakeLeak:
			n++
		default:
			return false
		}
	}
	return n > 0
}

func dpiFailure(o bypass.Outcome) bool {
	switch o {
	case bypass.FailUnacked, bypass.FailTimeout, bypass.FailRST, bypass.FailAlert, bypass.FailBadHello, bypass.SuspectBan:
		return true
	}
	return false
}

// since — сколько прошло от запроса, оставшегося без ответа, до вердикта:
// ожидание пользователя началось с запроса, а не с вердикта сторожа.
func (t *Tunnel) bypassDead(w *bypassWatch, kind deathKind, detail string, since time.Duration) {
	st := t.cfg.Stats
	st.BypassDead.Add(1)
	t.noteDeath(w.key.Net, w.dst)
	note := "стратегия не виновата — узел"
	if kind != deathD3 && t.cfg.Policy.Load().Watch().DeathDemotes {
		// Откат (watch.deathDemotes): две смерти D1/D2 подряд на узле с той же
		// стратегией откладывают её. По умолчанию нет: D1/D2 — свойство узла
		// (доля смертей одна на всех стратегиях, журнал 2026-12-14).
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
	// AUTO: зависание — в память неудач группы (до обрыва соединения сторожем:
	// переподключение приложения уже увидит переход на сервер).
	if t.netKey() == w.key.Net {
		pol := t.cfg.Policy.Load()
		if pol.Config().Mode == policy.ModeAuto {
			// Ожидание пользователя — с момента зависания; закончится первыми
			// данными переподключения через сервер.
			t.fb.Episode(fbKey{Net: w.key.Net, Service: w.key.Service, Group: w.key.Group}, fmt.Sprint("зависание ", kind), time.Now().Add(-since))
		}
		t.fbFail(pol, w.key, w.dst, fmt.Sprint("зависание ", kind))
	}
}

// noteLaterTTFB / d2LaterFor — замеры и срок D2 поздних запросов (№≥2) сети и
// группы: только настоящие ответы (без цензурированных), p99 × 1,5.
func (t *Tunnel) noteLaterTTFB(k bypass.Key, d time.Duration) {
	if k.Service == bypass.LearnService {
		return // сайты самообучения: их много, кольца групп сервисов не вытесняем
	}
	t.noteTTFB(bypass.Key{Net: k.Net, Group: k.Group + "|later"}, d)
}

func (t *Tunnel) d2LaterFor(k bypass.Key) time.Duration {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	return d2LaterFrom(t.ttfb[k.Net+"|"+k.Group+"|later"])
}

// noteTTFBCensored — ответа не дождались за d: «TTFB не меньше d». Пишется
// несколько раз, чтобы срок D2 быстро вырос, если он оказался мал.
func (t *Tunnel) noteTTFBCensored(k bypass.Key, d time.Duration) {
	if k.Service == bypass.LearnService {
		return // сайты самообучения: их много, кольца групп сервисов не вытесняем
	}
	for range 4 {
		t.noteTTFB(k, d)
	}
}

func (t *Tunnel) noteTTFB(k bypass.Key, d time.Duration) {
	if k.Service == bypass.LearnService {
		return // сайты самообучения: их много, кольца групп сервисов не вытесняем
	}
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
	t.fbSuccess(key) // AUTO: обход работает (данными, а не одним ServerHello)
	if key.Service != bypass.LearnService {
		t.bh.ok(bhKeyOf(key))
	}
}
