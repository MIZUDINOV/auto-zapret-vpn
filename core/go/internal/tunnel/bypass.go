//go:build linux

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
	eng  *policy.Engine
	list []desync.Strategy
}

// strategies — разобранные стратегии из настроек (кэш на снимок настроек).
func (t *Tunnel) strategies(pol *policy.Engine) []desync.Strategy {
	if p := t.parsed.Load(); p != nil && p.eng == pol {
		return p.list
	}
	var list []desync.Strategy
	for _, id := range pol.Config().Bypass.Strategies {
		s, err := desync.Parse(id)
		if err != nil {
			logx.Warnf("обход: стратегия пропущена: %v", err)
			continue
		}
		list = append(list, s)
	}
	t.parsed.Store(&parsedStrategies{pol, list})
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
	cands := sel.Pick(key, t.strategies(pol), cfg.ForceStrategy)
	if cfg.ForceStrategy == "" {
		cands = t.orderForNode(key.Net, dst, cands)
	}
	st.BypassConns.Add(1)
	maxAttempts := cfg.Bypass.MaxAttempts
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
		return nil, nil, "", "", false
	}
	st.BypassOK.Add(1)
	plan := ""
	if n := len(res.Attempts); n > 0 {
		plan = " [" + res.Attempts[n-1].Plan + "]"
	}
	info = fmt.Sprintf("обход %s%s, попыток %d, +%d мс", res.Winner, plan, tried, took.Milliseconds())
	logx.Infof("обход [%s] %s: %s (%s) | %s", who, dst, res.Winner, sel.State(key), summary)
	return res.Conn, res.Pending, info, res.Winner, true
}

// Замер хопов: срок одной пробы (молчащий роутер не ответит ICMP), всего и
// сколько хранить результат.
const (
	hopProbeWait = 400 * time.Millisecond
	hopsTotal    = 2500 * time.Millisecond
	hopsTTL      = 10 * time.Minute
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
	select {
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

// Сторож после рукопожатия: запрос приложения не меньше reqMin, а ответа
// нет stallWait — соединение мёртвое (DPI режет поток после рукопожатия).
const (
	reqMin    = 1 << 10
	reqMax    = 64 << 10
	stallWait = 2 * time.Second
	// nodeBadTTL — сколько не начинать со стратегии, не прошедшей на узле
	// (подсети): ТСПУ, по отчётам, помнит неудачи по адресу ~10 минут, и каждая
	// лишняя попытка — повод для DPI.
	nodeBadTTL = 10 * time.Minute
)

// bypassWatch — что сторож узнал о соединении с обходом.
type bypassWatch struct {
	key       bypass.Key
	id        string
	dst       netip.AddrPort
	upBase    int64 // байт вверх на момент начала пересылки (ClientHello)
	confirmed atomic.Bool
	stalled   atomic.Bool
}

// watchBypass подтверждает стратегию, когда по соединению реально пошли
// данные, и обрывает соединение, если после запроса ответа нет: такая
// стратегия на этом узле не работает, а приложение быстрее переподключится.
func (t *Tunnel) watchBypass(w *bypassWatch, f *relay.Flow, done <-chan struct{}, sess *session) {
	need := t.confirmNeed(w.key)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	deadline := time.Now().Add(confirmWindow)
	lastUp, lastDown := f.Up.Load(), f.Down.Load()
	var pendingSince time.Time // приложение отправило данные, ответа с тех пор нет
	for {
		select {
		case <-done:
			if f.Down.Load() >= need {
				w.confirmed.Store(true)
				t.confirm(w.key, w.id)
			}
			return
		case <-t.ctx.Done():
			return
		case now := <-tick.C:
			up, down := f.Up.Load(), f.Down.Load()
			if down >= need {
				w.confirmed.Store(true)
				t.confirm(w.key, w.id)
				return
			}
			switch {
			case down > lastDown:
				pendingSince = time.Time{}
			case up > lastUp && pendingSince.IsZero():
				pendingSince = now
			}
			lastUp, lastDown = up, down
			// Только первый запрос (< reqMax): долгая отправка без ответа — не признак.
			if sent := up - w.upBase; !pendingSince.IsZero() && sent >= reqMin && sent < reqMax && now.Sub(pendingSince) >= stallWait {
				w.stalled.Store(true)
				reason := fmt.Sprintf("обход %s: после рукопожатия ответа нет %s", w.id, stallWait)
				sess.reset.Store(&reason)
				t.bypassDead(w, fmt.Sprintf("запрос %s, ответа нет %s", size(up-w.upBase), stallWait))
				sess.abort()
				return
			}
			if now.After(deadline) {
				return
			}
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
// запроса приложения раньше, чем отдал confirm-порог, — стратегия не сработала.
func (t *Tunnel) afterBypass(w *bypassWatch, res relay.Result, sess *session, took time.Duration) {
	if w.confirmed.Load() || w.stalled.Load() || sess.reset.Load() != nil || took > confirmWindow {
		return
	}
	if res.Up-w.upBase < reqMin || res.Down >= t.confirmNeed(w.key) {
		return
	}
	if res.ErrSide == relay.SideServer || (res.Err == nil && res.FirstEOF == relay.SideServer) {
		t.bypassDead(w, fmt.Sprintf("сервер оборвал через %s: запрос %s, ответ %s", took.Round(100*time.Millisecond), size(res.Up-w.upBase), size(res.Down)))
	}
}

// bypassDead учитывает смерть соединения после рукопожатия.
func (t *Tunnel) bypassDead(w *bypassWatch, detail string) {
	st := t.cfg.Stats
	st.BypassDead.Add(1)
	t.markNodeBad(w.key.Net, w.dst, w.id)
	if t.netKey() == w.key.Net {
		t.cfg.Selector.ReportAt(w.key, w.id, bypass.FailDead, w.dst.Addr().String())
	}
	logx.Every("bypass-dead "+w.key.Service+"·"+w.key.Group+" "+w.dst.Addr().String(), 10*time.Second, logx.Info,
		"обход [%s] %s: %s — %s (стратегия %s на этом узле отложена на %s)",
		w.key, w.dst, bypass.FailDead.Text(), detail, w.id, nodeBadTTL)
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

func (t *Tunnel) confirm(key bypass.Key, id string) {
	t.cfg.Stats.BypassConfirmed.Add(1)
	t.cfg.Selector.Confirm(key, id)
}
