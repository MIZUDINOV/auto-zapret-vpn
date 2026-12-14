// Package bypass — установка соединения с обходом DPI: попытка со стратегией,
// вердикт по фактической передаче, повтор первого пакета со следующей
// стратегией; подбор и запоминание рабочей стратегии для сети и сервиса.
package bypass

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"dev.zvpn/core/internal/desync"
	"dev.zvpn/core/internal/sniff"
)

// Outcome — исход попытки.
type Outcome string

const (
	OK            Outcome = "ok"         // ServerHello получен целиком
	FailUnacked   Outcome = "unacked"    // сервер не подтвердил ClientHello (DPI съел пакет)
	FailTimeout   Outcome = "timeout"    // ответа нет
	FailRST       Outcome = "rst"        // соединение сброшено или закрыто до ServerHello
	FailAlert     Outcome = "alert"      // сервер ответил TLS alert (ClientHello испорчен?)
	FailBadHello  Outcome = "bad_hello"  // ответ — не ServerHello (заглушка DPI?)
	FailLocalWait Outcome = "local_wait" // часть не ушла в сеть вовремя — разрез не гарантирован
	NoTCP         Outcome = "no_tcp"     // переподключиться не удалось — не DPI, повторы бессмысленны
	// SuspectBan — не подтверждено ни байта, хотя первая часть не содержала
	// имени сайта: либо временный бан адреса, либо DPI собирает поток и держит
	// его целиком до решения (так ТСПУ поступает с googlevideo, 2026-12-13:
	// адрес при этом доступен с другим именем). Считаем неудачей стратегии —
	// для журнала выделено отдельно.
	SuspectBan Outcome = "suspect_ban"
	// HRR — сервер ответил HelloRetryRequest: второй ClientHello пойдёт без обхода,
	// поэтому соединение отдаём, но успехом стратегии не считаем.
	HRR Outcome = "hrr"
	// FailFakeLeak — сервер ответил на подделку (эхо её session id): она дошла
	// до сервера — TTL велик или ядро скопировало страницу вместо ссылки.
	FailFakeLeak Outcome = "fake_leak"
	// FailDead — рукопожатие прошло, но после запроса приложения данных нет
	// (DPI режет поток после рукопожатия): ответ не пришёл или сервер оборвал
	// соединение раньше, чем отдал первые КБ.
	FailDead Outcome = "dead"
	// FailStall — после рукопожатия ответ встал посреди TLS-записи (D3): может
	// зависеть от стратегии; в подборе весит треть обычной неудачи.
	FailStall Outcome = "stall"
	// OutOfBudget — ответа не дождались, потому что кончился бюджет соединения:
	// про стратегию это ничего не говорит.
	OutOfBudget   Outcome = "budget"
	NotApplicable Outcome = "n/a"     // стратегия не подходит к этому ClientHello
	Aborted       Outcome = "aborted" // приложение ушло или VPN остановлен
)

// Failure: исход считается неудачей стратегии (понижает её).
func (o Outcome) Failure() bool {
	switch o {
	case FailUnacked, FailTimeout, FailRST, FailAlert, FailBadHello, FailLocalWait, FailFakeLeak, SuspectBan, FailDead, FailStall:
		return true
	}
	return false
}

// Text — исход по-русски для журнала.
func (o Outcome) Text() string {
	switch o {
	case OK:
		return "ServerHello получен"
	case FailUnacked:
		return "ClientHello не подтверждён сервером"
	case FailTimeout:
		return "нет ответа"
	case FailRST:
		return "сброс до ServerHello"
	case FailAlert:
		return "сервер ответил TLS alert"
	case FailBadHello:
		return "ответ не похож на ServerHello"
	case FailLocalWait:
		return "часть не ушла в сеть вовремя"
	case NoTCP:
		return "не переподключиться"
	case NotApplicable:
		return "не подходит"
	case SuspectBan:
		return "не подтверждено ни байта (бан адреса или DPI держит поток)"
	case HRR:
		return "сервер запросил второй ClientHello (HRR)"
	case FailFakeLeak:
		return "подделка дошла до сервера"
	case FailDead:
		return "после рукопожатия данных нет"
	case FailStall:
		return "после рукопожатия ответ встал посреди записи"
	case OutOfBudget:
		return "не хватило времени"
	case Aborted:
		return "прервано"
	}
	return string(o)
}

// Attempt — одна попытка для журнала и подбора.
type Attempt struct {
	Strategy string
	Outcome  Outcome
	Elapsed  time.Duration // от отправки первой части до вердикта
	Redial   time.Duration // переподключение перед попыткой (0 для первой)
	Plan     string        // длины частей
	RTT      time.Duration
	Acked    string // «подтверждено X/Y Б» при unacked
	// Diag — состояние TCP на вердикте (для подбора сроков): подтверждено,
	// повторов от отправки, SACK, неподтверждённых сегментов, RTO.
	Diag string
	Err  error
}

// Params — что нужно для установки соединения с обходом.
type Params struct {
	First       []byte      // первый пакет приложения (ClientHello) как есть
	Hello       sniff.Hello // его разбор
	Conn        net.Conn    // уже открытое соединение с сервером (для первой попытки)
	Redial      func(ctx context.Context) (net.Conn, error)
	Candidates  []desync.Strategy
	Budget      time.Duration // на всё
	MaxAttempts int
	// NewSock — обёртка соединения для отправки частей; nil — desync.NewSock (тесты подменяют).
	NewSock func(net.Conn) (desync.Sock, error)
	// Hops — число хопов до сервера (для TTL подделки); вызывается лениво, не
	// больше раза, только если кандидату с fake оно нужно. 0 — неизвестно.
	Hops func(ctx context.Context) int
}

// Result — итог.
type Result struct {
	Conn     net.Conn // соединение, по которому прошёл ServerHello
	Pending  []byte   // всё, что сервер уже прислал (ServerHello и дальше) — отдать приложению первым
	Winner   string
	Attempts []Attempt
}

// ErrExhausted — все попытки не удались.
var ErrExhausted = errors.New("обход не удался")

// Сроки вердикта (план, §5): от RTT соединения, в разумных пределах.
// На медленном канале (RTT > ~400 мс) верхние пределы не должны резать
// здоровые соединения: ждём не меньше полутора/двух RTT с запасом.
func ackWait(rtt time.Duration) time.Duration {
	return max(clamp(2*rtt+50*time.Millisecond, 250*time.Millisecond, 600*time.Millisecond), rtt*3/2+150*time.Millisecond)
}
func respWait(rtt time.Duration) time.Duration {
	return max(clamp(3*rtt+300*time.Millisecond, 400*time.Millisecond, 1200*time.Millisecond), 2*rtt+400*time.Millisecond)
}

// Вердикт B′: опрос TCP_INFO и запас к srtt после повтора намеренно
// потерянной части.
const (
	retransPoll  = 20 * time.Millisecond
	retransGrace = 100 * time.Millisecond
)

// minAttempt — меньше этого остатка бюджета новую попытку не начинаем.
const minAttempt = 300 * time.Millisecond

func clamp(v, lo, hi time.Duration) time.Duration { return min(max(v, lo), hi) }

// lostWait — запас на повтор ядром намеренно потерянной части (disorder, fake):
// по SACK следующих частей (RACK) — за пару RTT, иначе по таймеру (от 200 мс,
// бывает и два круга). На телефоне подделка в 1,5 КБ к серверу с RTT 63 мс
// была подтверждена лишь на 1024 Б через 500 мс.
// На LTE (Tele2, RTT 60–220 мс с разбросом) повтор подделки на 1,5 КБ
// подтверждался позже 0,9 с — ждём не меньше пяти RTT.
func lostWait(rtt time.Duration) time.Duration { return max(800*time.Millisecond, 5*rtt) }

// Establish пробует кандидатов по очереди. Первая попытка — на уже открытом
// соединении p.Conn; каждая следующая — на новом соединении с тем же первым
// пакетом (сервер ещё ничего не получил, повтор безопасен). Возвращает
// соединение, прошедшее до ServerHello, или ErrExhausted: все соединения
// закрыты, кроме случая, когда ни одной попытки не было (все кандидаты
// неприменимы, пустой список, отмена или бюджет до первой попытки) — тогда
// нетронутое p.Conn возвращается в Result.Conn и закрывать его — вызывающему.
func Establish(ctx context.Context, p Params) (Result, error) {
	var res Result
	deadline := time.Now().Add(p.Budget)
	conn := p.Conn
	attempts := 0
	var redialTook time.Duration
	hops, hopsKnown := 0, false
	for _, cand := range p.Candidates {
		if attempts >= p.MaxAttempts || ctx.Err() != nil {
			break
		}
		plan, err := desync.Resolve(cand, p.First, p.Hello)
		if err != nil {
			res.Attempts = append(res.Attempts, Attempt{Strategy: cand.ID, Outcome: NotApplicable, Err: err})
			continue // соединение не тронуто — следующему кандидату
		}
		if len(plan.Fake) > 0 {
			if plan.NeedsHops() && !hopsKnown && p.Hops != nil {
				// Замер идёт в фоне и для следующих соединений; это соединение ждёт
				// его, только пока на саму попытку остаётся время.
				hctx, cancel := context.WithDeadline(ctx, deadline.Add(-2*minAttempt))
				hops, hopsKnown = p.Hops(hctx), true
				cancel()
			}
			if !plan.SetFakeTTL(hops) {
				err := fmt.Errorf("%w: TTL подделки не подобрать (хопов до сервера: %d)", desync.ErrNotApplicable, hops)
				res.Attempts = append(res.Attempts, Attempt{Strategy: cand.ID, Outcome: NotApplicable, Err: err})
				continue
			}
		}
		// Меньше этого на попытку — честного вердикта не получить.
		if time.Until(deadline) < minAttempt {
			break
		}
		if conn == nil {
			left := time.Until(deadline)
			dctx, cancel := context.WithTimeout(ctx, min(1500*time.Millisecond, left))
			start := time.Now()
			conn, err = p.Redial(dctx)
			cancel()
			redialTook = time.Since(start)
			if err != nil {
				out := NoTCP
				if ctx.Err() != nil {
					out = Aborted
				}
				res.Attempts = append(res.Attempts, Attempt{Strategy: cand.ID, Outcome: out, Redial: redialTook, Err: err})
				return res, ErrExhausted
			}
		}
		attempts++
		newSock := p.NewSock
		if newSock == nil {
			newSock = desync.NewSock
		}
		a, pending := try(ctx, conn, newSock, cand.ID, plan, deadline)
		a.Redial = redialTook
		res.Attempts = append(res.Attempts, a)
		if a.Outcome == NotApplicable {
			attempts-- // приём недоступен на устройстве, в сокет ничего не ушло
			continue
		}
		if a.Outcome == OK || a.Outcome == HRR {
			res.Conn, res.Pending, res.Winner = conn, pending, cand.ID
			return res, nil
		}
		abort(conn)
		conn = nil
		if a.Outcome == Aborted {
			return res, ErrExhausted
		}
	}
	if conn != nil && (conn != p.Conn || attempts > 0) {
		abort(conn)
	} else if conn != nil {
		res.Conn = conn // ни одной попытки (все неприменимы): соединение не тронуто — вернуть вызывающему
	}
	return res, ErrExhausted
}

// try — одна попытка на соединении c.
func try(ctx context.Context, c net.Conn, newSock func(net.Conn) (desync.Sock, error), id string, plan desync.Plan, deadline time.Time) (Attempt, []byte) {
	a := Attempt{Strategy: id, Plan: plan.Describe()}
	sock, err := newSock(c)
	if err != nil {
		a.Outcome, a.Err = FailRST, err
		return a, nil
	}
	info0, _ := sock.Info()
	a.RTT = info0.RTT

	start := time.Now()
	if tr, err := desync.Apply(ctx, sock, plan); err != nil {
		a.Elapsed, a.Err = time.Since(start), err
		switch {
		case errors.Is(err, desync.ErrSetup) && len(tr.Parts) == 0:
			a.Outcome = NotApplicable
		case ctx.Err() != nil:
			a.Outcome = Aborted
		case errors.Is(err, desync.ErrLocalWait):
			a.Outcome = FailLocalWait
		default:
			a.Outcome = FailRST
		}
		return a, nil
	}

	extra := time.Duration(0)
	if plan.Lost() > 0 {
		extra = lostWait(info0.RTT)
	}
	respBy := start.Add(respWait(info0.RTT) + extra)
	capped := false
	if respBy.After(deadline) {
		respBy, capped = deadline, true
	}
	c.SetReadDeadline(respBy)
	type readRes struct {
		data []byte
		err  error
	}
	done := make(chan readRes, 1)
	go func() { data, err := readServerHello(c); done <- readRes{data, err} }()

	// Проверка подтверждения: если к сроку сервер не подтвердил весь ClientHello,
	// пакет съел DPI — ждать ответа дальше бессмысленно.
	unacked, nothingAcked := false, false
	ackTimer := time.NewTimer(ackWait(info0.RTT) + extra)
	defer ackTimer.Stop()
	var r readRes
	var lastGot uint64
	// B′ (по мотивам счётчика повторов zapret2): у плана с намеренно
	// потерянной частью ядро повторяет её (настоящий ClientHello). Если после
	// повтора подтверждение не сдвинулось за srtt + 100 мс — повтор съел DPI,
	// ждать ответа дальше бессмысленно (~0,4–0,7 с вместо 1–1,4 с).
	var poll <-chan time.Time
	if plan.Lost() > 0 && info0.HasAcked {
		pt := time.NewTicker(retransPoll)
		defer pt.Stop()
		poll = pt.C
	}
	lastRetrans := info0.TotalRetrans
	var retransAt time.Time
	var ackedAtRetrans uint64
wait:
	for {
		select {
		case r = <-done:
			break wait
		case <-poll:
			now := time.Now()
			info, err := sock.Info()
			if err != nil || !info.HasAcked {
				poll = nil
				continue
			}
			sent := uint64(len(plan.Data) + len(plan.OOB))
			got := info.BytesAcked - info0.BytesAcked
			switch {
			case got >= sent:
				poll = nil // всё подтверждено — ждём ответа
			case info.TotalRetrans > lastRetrans:
				lastRetrans, retransAt, ackedAtRetrans = info.TotalRetrans, now, got
			case !retransAt.IsZero() && got > ackedAtRetrans:
				ackedAtRetrans = got // восстановление идёт (дыра больше MSS) — ждём
			// Первый повтор — обычно «пробный» (TLP) последнего сегмента, а не
			// дыры с настоящим ClientHello; дыру ядро повторяет по RTO (SACK от
			// сервера не приходит: Tele2, 2026-12-13 — у удачных попыток два
			// повтора, sack 0). Поэтому судим только после повтора по RTO.
			case !retransAt.IsZero() && info.TotalRetrans-info0.TotalRetrans >= 2 &&
				now.Sub(retransAt) >= max(info.RTT+retransGrace, info.RTO*2/3) && now.Sub(start) >= info.RTO+info.RTT+retransGrace:
				unacked = true
				a.Acked = fmt.Sprintf("повтор не подтверждён за %d мс: подтверждено %d/%d Б", now.Sub(retransAt).Milliseconds(), got, sent)
				c.SetReadDeadline(time.Now())
				r = <-done
				break wait
			}
		case <-ctx.Done():
			c.SetReadDeadline(time.Now())
			r = <-done
			break wait
		case <-ackTimer.C:
			info, err := sock.Info()
			if err != nil || !info.HasAcked || !info0.HasAcked {
				r = <-done
				break wait
			}
			sent := uint64(len(plan.Data) + len(plan.OOB)) // «срочные» байты тоже занимают номера
			got := info.BytesAcked - info0.BytesAcked
			if got >= sent {
				r = <-done
				break wait
			}
			// Потерянные намеренно части приходят повтором ядра: пока подтверждение
			// растёт — ждём ещё (до срока ответа), встало — пакет съел DPI.
			if plan.Lost() > 0 && got > lastGot {
				lastGot = got
				ackTimer.Reset(lostWait(info0.RTT))
				continue
			}
			unacked = true
			// Первая часть без имени сайта, а не подтверждено ничего: это не SNI-фильтр.
			// (Если первая часть потеряна намеренно, 0 — не признак бана.)
			nothingAcked = got == 0 && plan.Lost() == 0 && len(plan.Cuts) > 0 && plan.SNIAt >= 0 && plan.Cuts[0] <= plan.SNIAt+1
			a.Acked = fmt.Sprintf("подтверждено %d/%d Б, retrans %d", got, sent, info.TotalRetrans)
			c.SetReadDeadline(time.Now())
			r = <-done
			break wait
		}
	}
	c.SetReadDeadline(time.Time{})
	a.Elapsed = time.Since(start)
	if info, err := sock.Info(); err == nil && info.HasAcked && info0.HasAcked {
		a.Diag = fmt.Sprintf("tcp: подтв. %d/%d, повторов +%d, sack %d, неподтв. %d, rto %d мс",
			info.BytesAcked-info0.BytesAcked, len(plan.Data)+len(plan.OOB), info.TotalRetrans-info0.TotalRetrans,
			info.Sacked, info.Unacked, info.RTO.Milliseconds())
	}

	sh, perr := sniff.ParseServerHello(r.data)
	switch {
	case perr == nil && len(plan.FakeSessionID) > 0 && bytes.Equal(sh.SessionID(), plan.FakeSessionID):
		a.Outcome = FailFakeLeak
	case perr == nil && sh.HRR:
		a.Outcome = HRR
		return a, r.data
	case perr == nil:
		a.Outcome = OK
		return a, r.data
	case ctx.Err() != nil:
		a.Outcome = Aborted
	case errors.Is(perr, sniff.ErrAlert):
		a.Outcome = FailAlert
	case errors.Is(perr, sniff.ErrNotServerHello):
		a.Outcome = FailBadHello
	case nothingAcked:
		a.Outcome = SuspectBan
	case unacked:
		a.Outcome = FailUnacked
	case isTimeout(r.err) && capped:
		a.Outcome = OutOfBudget
	case isTimeout(r.err):
		a.Outcome = FailTimeout
	default:
		a.Outcome, a.Err = FailRST, r.err
	}
	return a, nil
}

// readServerHello читает ответ сервера, пока не придёт ServerHello целиком,
// alert, не-TLS или ошибка/срок. Возвращает всё прочитанное.
func readServerHello(c net.Conn) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if _, perr := sniff.ParseServerHello(buf); !errors.Is(perr, sniff.ErrIncomplete) {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
		if len(buf) > 64<<10 {
			return buf, nil
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// abort закрывает соединение сбросом: серверу незачем ждать FIN.
func abort(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	c.Close()
}
