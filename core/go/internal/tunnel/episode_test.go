package tunnel

import (
	"bytes"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

var epT0 = time.Unix(5000, 0)

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }
func epAt(n int) time.Time   { return epT0.Add(ms(n)) }
func recs(ls ...int) (out []byte) { // записи TLS подряд
	for _, l := range ls {
		out = append(out, tlsRec(l)...)
	}
	return out
}

// tcpHealthy — запрос подтверждён через 40 мс после ackFrom, повторов нет.
func tcpHealthy(ackFrom time.Time) func(time.Time) tcpView {
	return func(now time.Time) tcpView {
		if now.Before(ackFrom.Add(ms(40))) {
			return tcpView{OK: true, Unacked: 3, BytesAcked: 1000, RTO: ms(200)}
		}
		return tcpView{OK: true, BytesAcked: 9000, RTO: ms(200)}
	}
}

// tcpDead — запрос не подтверждается, повтор в retransAt (ноль — без повторов).
func tcpDead(retransAt time.Time, rto time.Duration) func(time.Time) tcpView {
	return func(now time.Time) tcpView {
		v := tcpView{OK: true, Unacked: 3, BytesAcked: 1000, RTO: rto}
		if !retransAt.IsZero() && !now.Before(retransAt) {
			v.TotalRetrans = 1
		}
		return v
	}
}

type epVerdictAt struct {
	at time.Time
	v  verdict
}

// epHarness — сторож на событиях поверх трекера, как его склеит watch.go:
// пробуждение по Wake или по сроку из Check, поддельное время.
type epHarness struct {
	tr        *episodeTracker
	tcp       func(time.Time) tcpView
	timer     time.Time
	wakes     int
	verdicts  []epVerdictAt
	served    []verdict
	confirmed bool
	stopped   bool
	nexts     []time.Time
	live      []epVerdictAt // вердикты LiveQuar (карантин открытого соединения)
}

func newEpHarness(p epParams, tcp func(time.Time) tcpView) *epHarness {
	if tcp == nil {
		tcp = func(time.Time) tcpView { return tcpView{} }
	}
	return &epHarness{tr: newEpisodeTracker(p, epT0), tcp: tcp}
}

func (h *epHarness) wakeup(now time.Time) {
	if h.stopped {
		return
	}
	h.wakes++
	if h.tr.TakeConfirm() {
		h.confirmed = true
		if !h.tr.p.Lifetime && !h.tr.OnesieArmed() { // как watchBypass
			h.stopped = true
			return
		}
	}
	h.served = append(h.served, h.tr.TakeServed()...)
	// Карантин открытого соединения — до Check, как в watchBypass.
	if lv := h.tr.LiveQuar(now); lv.Kind == vLiveQuar {
		h.live = append(h.live, epVerdictAt{now, lv})
		if lv.Act == actKill {
			h.stopped = true
			return
		}
	}
	if h.tr.NeedBase() {
		h.tr.SetBase(h.tcp(now))
	}
	var tcp tcpView
	if h.tr.WantTCP() {
		tcp = h.tcp(now)
	}
	v, next := h.tr.Check(now, tcp)
	if v.Kind != vNone {
		h.verdicts = append(h.verdicts, epVerdictAt{now, v})
	}
	h.nexts = append(h.nexts, next)
	if v.Act == actKill || h.tr.Done() {
		h.stopped = true
		return
	}
	h.timer = next
}

// advance — сработать сроки до to включительно.
func (h *epHarness) advance(to time.Time) {
	for !h.stopped && !h.timer.IsZero() && !h.timer.After(to) {
		now := h.timer
		h.timer = time.Time{}
		h.wakeup(now)
	}
}

func (h *epHarness) pump(now time.Time) {
	select {
	case <-h.tr.Wake():
		h.wakeup(now)
	default:
	}
}

func (h *epHarness) up(n int, at time.Time) {
	h.advance(at)
	h.tr.Up(n, at)
	h.pump(at)
}

func (h *epHarness) down(b []byte, at time.Time) {
	h.advance(at)
	h.tr.Down(b, at)
	h.pump(at)
}

// downChunks — b кусками по size с шагом step начиная с at; возвращает время последнего.
func (h *epHarness) downChunks(b []byte, size int, at time.Time, step time.Duration) time.Time {
	for len(b) > 0 {
		k := min(size, len(b))
		h.down(b[:k], at)
		b = b[k:]
		if len(b) > 0 {
			at = at.Add(step)
		}
	}
	return at
}

func (h *epHarness) kills() []epVerdictAt {
	var out []epVerdictAt
	for _, v := range h.verdicts {
		if v.v.Act == actKill {
			out = append(out, v)
		}
	}
	return out
}

func videoParams() epParams {
	return epParams{Strict: true, D2First: ms(1500), D2Later: ms(1200), ConfirmNeed: confirmVideo64,
		HeadersKill: ModeObserve, LateStall: ModeObserve, Episodes: ModeObserve}
}

const confirmVideo64 = 64 << 10

// handshake — ServerHello и сертификаты (до запроса).
func handshake(h *epHarness) {
	h.down(recs(90, 4000, 300), epAt(20))
	h.up(80, epAt(60))          // Finished
	h.down(recs(250), epAt(80)) // билет: всплеск Finished кончился
}

func TestEpisodeSmallBurstNotEpisode(t *testing.T) {
	h := newEpHarness(videoParams(), tcpHealthy(epAt(0)))
	handshake(h)
	h.up(583, epAt(100))
	if h.tr.Episodes() != 0 || h.wakes != 0 {
		t.Fatalf("583 Б — не эпизод: эпизодов %d, пробуждений %d", h.tr.Episodes(), h.wakes)
	}
	h.down(recs(250), epAt(150)) // билет — всплеск кончился
	h.up(4100, epAt(400))
	if h.tr.Episodes() != 1 || h.wakes != 1 || !h.tr.FirstReqAt().Equal(epAt(400)) {
		t.Fatalf("4,1 КБ — эпизод: эпизодов %d, пробуждений %d", h.tr.Episodes(), h.wakes)
	}
	if s := h.tr.Summary(); !strings.Contains(s, "эпизодов 1 (малых 1)") {
		t.Fatal(s)
	}
}

func TestEpisodeBurstJoinsWithoutDown(t *testing.T) {
	// Два куска по 583 Б без байт вниз и паузы — один всплеск 1166 Б → запрос (как прежде).
	h := newEpHarness(videoParams(), nil)
	h.up(583, epAt(100))
	h.up(583, epAt(350))
	if h.tr.Episodes() != 1 || !h.tr.FirstReqAt().Equal(epAt(100)) {
		t.Fatal(h.tr.Episodes(), h.tr.FirstReqAt())
	}
	// Пауза ≥ flowBurstGap — новый всплеск.
	h2 := newEpHarness(videoParams(), nil)
	h2.up(583, epAt(100))
	h2.up(583, epAt(400))
	if h2.tr.Episodes() != 0 {
		t.Fatal("пауза 300 мс — разные всплески")
	}
}

func TestEpisodeWindowUpdatesNothing(t *testing.T) {
	h := newEpHarness(videoParams(), tcpHealthy(epAt(0)))
	handshake(h)
	for i := 0; i < 60; i++ {
		h.up(35, epAt(200+i*40))
		h.down(recs(30), epAt(220+i*40))
	}
	if h.tr.Episodes() != 0 || h.wakes != 0 || len(h.verdicts) != 0 {
		t.Fatalf("WINDOW_UPDATE — ничего: эпизодов %d, пробуждений %d", h.tr.Episodes(), h.wakes)
	}
	if v, next := h.tr.Check(epAt(5000), tcpView{}); v.Kind != vNone || !next.IsZero() {
		t.Fatal("без эпизода — ни вердикта, ни таймера", v, next)
	}
}

// .209: запрос 8,5 КБ, только служебные записи 19/20/28/19 за 156 мс, тишина.
func TestEpisodeHeadersOnly209(t *testing.T) {
	for _, hk := range []Mode{ModeOff, ModeObserve, ModeOn} {
		p := videoParams()
		p.HeadersKill = hk
		h := newEpHarness(p, tcpHealthy(epAt(500)))
		handshake(h)
		h.up(8500, epAt(500))
		for i, l := range []int{19, 20, 28, 19} {
			h.down(tlsRec(l), epAt(600+i*20))
		}
		h.advance(epAt(10000))
		switch hk {
		case ModeOff:
			if len(h.verdicts) != 1 || h.verdicts[0].v.Kind != vD2Hdr || h.verdicts[0].v.Act != actKill ||
				!h.verdicts[0].at.Equal(epAt(2000)) {
				t.Fatalf("off: D2hdr по сроку 1,5 с: %+v", h.verdicts)
			}
		case ModeObserve:
			if len(h.verdicts) != 2 || h.verdicts[0].v.Kind != vD2Hdr || h.verdicts[0].v.Act != actShadow ||
				!h.verdicts[0].at.Equal(epAt(1700)) || h.verdicts[1].v.Act != actKill || !h.verdicts[1].at.Equal(epAt(2000)) {
				t.Fatalf("observe: тень в 1,2 с, RST в 1,5 с: %+v", h.verdicts)
			}
			if h.verdicts[1].v.Resp != 106 || h.verdicts[1].v.Recs != 4 {
				t.Fatalf("%+v", h.verdicts[1].v)
			}
		case ModeOn:
			if len(h.verdicts) != 1 || h.verdicts[0].v.Kind != vD2Hdr || h.verdicts[0].v.Act != actKill ||
				!h.verdicts[0].at.Equal(epAt(1700)) {
				t.Fatalf("on: RST в 1,2 с: %+v", h.verdicts)
			}
		}
		if h.wakes > 10 {
			t.Errorf("%v: пробуждений %d", hk, h.wakes)
		}
	}
}

func TestEpisodeHeadersFastNeedsQuietAndEmptySocket(t *testing.T) {
	p := videoParams()
	p.D2First = ms(2000)
	// Сокет не пуст (неподтверждённое) — быстрого D2hdr нет, только срок.
	h := newEpHarness(p, tcpDead(time.Time{}, ms(200)))
	h.up(8500, epAt(500))
	h.down(recs(19, 20, 28, 19), epAt(600))
	h.advance(epAt(10000))
	if len(h.verdicts) != 1 || h.verdicts[0].v.Act != actKill || !h.verdicts[0].at.Equal(epAt(2500)) {
		t.Fatalf("%+v", h.verdicts)
	}
	// Запрос мельче hdrReqMin — быстрого нет.
	h = newEpHarness(p, tcpHealthy(epAt(500)))
	h.up(4000, epAt(500))
	h.down(recs(19, 20), epAt(600))
	h.advance(epAt(10000))
	if len(h.verdicts) != 1 || h.verdicts[0].v.Act != actKill {
		t.Fatalf("%+v", h.verdicts)
	}
	// Тишина отсчитывается от последнего байта: запись в +900 мс → срок +1900.
	h = newEpHarness(p, tcpHealthy(epAt(500)))
	h.up(8500, epAt(500))
	h.down(recs(19), epAt(600))
	h.down(recs(40), epAt(1400))
	h.advance(epAt(10000))
	if len(h.verdicts) != 2 || !h.verdicts[0].at.Equal(epAt(2400)) || h.verdicts[0].v.Act != actShadow {
		t.Fatalf("%+v", h.verdicts)
	}
}

func TestEpisodeServedBy1KRecord(t *testing.T) {
	h := newEpHarness(videoParams(), tcpHealthy(epAt(300)))
	handshake(h)
	h.up(4100, epAt(300))
	h.down(recs(19, 40), epAt(400))       // служебные — не ответ
	h.down(tlsRec(1024)[:300], epAt(712)) // запись с данными: виден заголовок
	h.down(tlsRec(1024)[300:], epAt(720))
	h.advance(epAt(30000))
	if len(h.served) != 1 || h.served[0].TTFB != ms(412) || h.served[0].Pos != 1 || h.served[0].Kind != vServed {
		t.Fatalf("%+v", h.served)
	}
	if len(h.verdicts) != 0 || !h.stopped || h.wakes > 6 {
		t.Fatalf("вердикты %+v, остановлен %v, пробуждений %d", h.verdicts, h.stopped, h.wakes)
	}
}

func TestEpisodeServedBySmallRecords(t *testing.T) {
	// Видео: 16 КиБ мелкими записями; прочие: > 1 КиБ.
	for _, strict := range []bool{true, false} {
		p := videoParams()
		p.Strict = strict
		h := newEpHarness(p, tcpHealthy(epAt(300)))
		h.up(4100, epAt(300))
		at := 400
		for i := 0; i < 50; i++ {
			h.down(tlsRec(400), epAt(at))
			at += 10
		}
		want := ms(100 + 10*2) // 3 записи по 405 Б > 1 КиБ
		if strict {
			want = ms(100 + 10*40) // 41 запись ≥ 16 КиБ
		}
		if len(h.served) != 1 || h.served[0].TTFB != want {
			t.Fatalf("strict=%v: %+v, ждали %v", strict, h.served, want)
		}
	}
}

func TestEpisodeD1(t *testing.T) {
	// Повтор в +250 мс, RTO 200 → D1 не раньше +300 мс.
	h := newEpHarness(videoParams(), tcpDead(epAt(750), ms(200)))
	h.up(4100, epAt(500))
	h.advance(epAt(5000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD1 || !k[0].at.Equal(epAt(800)) {
		t.Fatalf("%+v", h.verdicts)
	}
	// Повтор в +750 мс: перепроверки раз в 200 мс (+300, +500, +700) → +900.
	h = newEpHarness(videoParams(), tcpDead(epAt(1250), ms(200)))
	h.up(4100, epAt(500))
	h.advance(epAt(5000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD1 || !k[0].at.Equal(epAt(1400)) ||
		!strings.Contains(k[0].v.Detail, "повторов +1, rto 200 мс") {
		t.Fatalf("%+v", h.verdicts)
	}
	// RTO 600 → срок +650 мс.
	h = newEpHarness(videoParams(), tcpDead(epAt(600), ms(600)))
	h.up(4100, epAt(500))
	if h.nexts[0] != epAt(1150) {
		t.Fatalf("срок D1 %v", h.nexts[0].Sub(epT0))
	}
	h.advance(epAt(5000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD1 || !k[0].at.Equal(epAt(1150)) {
		t.Fatalf("%+v", h.verdicts)
	}
	// Подтверждение выросло — D1 нет, D2-пусто по сроку; перепроверок D1 больше нет.
	h = newEpHarness(videoParams(), tcpHealthy(epAt(500)))
	h.up(4100, epAt(500))
	h.advance(epAt(5000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD2None || !k[0].at.Equal(epAt(2000)) {
		t.Fatalf("%+v", h.verdicts)
	}
	if h.wakes != 3 { // открытие, проверка D1 в +300, D2
		t.Fatalf("пробуждений %d", h.wakes)
	}
	// Без повтора D1 нет, даже без подтверждения.
	h = newEpHarness(videoParams(), tcpDead(time.Time{}, ms(200)))
	h.up(4100, epAt(500))
	h.advance(epAt(5000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD2None || !strings.Contains(k[0].v.Detail, "неподтв. 3, повторов +0") {
		t.Fatalf("%+v", h.verdicts)
	}
	if h.wakes > 10 {
		t.Fatalf("мёртвый эпизод: пробуждений %d", h.wakes)
	}
	// Нет базы TCP — D1 невозможен, таймер сразу на D2.
	h = newEpHarness(videoParams(), func(time.Time) tcpView { return tcpView{} })
	h.up(4100, epAt(500))
	if h.nexts[0] != epAt(2000) {
		t.Fatalf("срок %v", h.nexts[0].Sub(epT0))
	}
}

func TestEpisodeD3Only64K(t *testing.T) {
	h := newEpHarness(videoParams(), tcpHealthy(epAt(300)))
	handshake(h)
	h.up(4100, epAt(300))
	r := tlsRec(16000)
	h.down(r[:5000], epAt(500))
	h.down(r[5000:9000], epAt(520))
	h.advance(epAt(5000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD3 || !k[0].at.Equal(epAt(1020)) {
		t.Fatalf("%+v", h.verdicts)
	}
	// Тишина на границе записи — не D3.
	h = newEpHarness(videoParams(), tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.down(tlsRec(16000), epAt(500))
	h.advance(epAt(30000))
	if len(h.verdicts) != 0 {
		t.Fatalf("%+v", h.verdicts)
	}
	// Поток уже прошёл 64 КиБ — D3 не судится (как прежде).
	p := videoParams()
	p.ConfirmNeed = 1 << 30
	h = newEpHarness(p, tcpHealthy(epAt(300)))
	h.down(recs(16000, 16000, 16000, 16000, 2000), epAt(20))
	h.up(4100, epAt(300))
	h.down(r[:5000], epAt(500))
	h.advance(epAt(30000))
	if len(h.verdicts) != 0 || !h.stopped {
		t.Fatalf("после 64 КиБ: %+v", h.verdicts)
	}
}

func TestEpisodeD3NoWakePerChunk(t *testing.T) {
	p := videoParams()
	p.ConfirmNeed = 1 << 30
	h := newEpHarness(p, tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.down(tlsRec(1500), epAt(400)) // ответ начался
	w := h.wakes
	// Запись с данными идёт кусками по 100 Б каждые 10 мс (посреди записи):
	// срок тишины взведён — будить на каждый кусок не нужно.
	r := tlsRec(16000)
	last := h.downChunks(r[:6000], 100, epAt(450), ms(10))
	if h.wakes-w > 2 {
		t.Fatalf("пробуждений на %d кусков: %d", 60, h.wakes-w)
	}
	h.advance(last.Add(ms(499)))
	if len(h.verdicts) != 0 {
		t.Fatalf("%+v", h.verdicts)
	}
	h.advance(epAt(30000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD3 || !k[0].at.Equal(last.Add(ms(500))) {
		t.Fatalf("%+v (последний кусок %v)", h.verdicts, last.Sub(epT0))
	}
	// Запись дочитана, потом новая запись встала — сторож разбужен и судит.
	h = newEpHarness(p, tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.down(tlsRec(1500), epAt(400))
	h.advance(epAt(3000)) // сроки D3 не нужны: на границе записи
	if !h.timer.Equal(epAt(20300)) {
		t.Fatalf("таймер %v — ждали конец окна", h.timer.Sub(epT0))
	}
	w = h.wakes
	h.down(r[:3000], epAt(3000))
	if h.wakes != w+1 || !h.timer.Equal(epAt(3500)) {
		t.Fatalf("пробуждений +%d, таймер %v", h.wakes-w, h.timer.Sub(epT0))
	}
	h.advance(epAt(30000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD3 || !k[0].at.Equal(epAt(3500)) {
		t.Fatalf("%+v", h.verdicts)
	}
}

func TestEpisodeReqMaxSkip(t *testing.T) {
	h := newEpHarness(videoParams(), tcpDead(epAt(400), ms(200)))
	h.up(1500, epAt(300))
	for i := 0; i < 5; i++ {
		h.up(16000, epAt(305+i*5))
	}
	h.advance(epAt(19000))
	if len(h.verdicts) != 0 || h.stopped || !h.timer.Equal(epAt(20300)) {
		t.Fatalf("выгрузка 70 КБ не судится: %+v, таймер %v", h.verdicts, h.timer.Sub(epT0))
	}
	h.advance(epAt(20300))
	if !h.stopped || !h.tr.Done() {
		t.Fatal("окно кончилось — сторож выходит")
	}
	if len(h.served) != 0 {
		t.Fatal(h.served)
	}
}

func TestEpisodeWindowEnd(t *testing.T) {
	p := videoParams()
	p.ConfirmNeed = 1 << 30
	h := newEpHarness(p, tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.down(tlsRec(2000), epAt(400))
	h.advance(epAt(20299))
	if h.stopped || !h.timer.Equal(epAt(20300)) {
		t.Fatal(h.timer.Sub(epT0))
	}
	h.advance(epAt(20300))
	if !h.stopped {
		t.Fatal("окно кончилось")
	}
	// После окна новых эпизодов и пробуждений нет.
	w := h.wakes
	h.down(recs(30), epAt(30000))
	h.up(5000, epAt(30100))
	if h.wakes != w || h.tr.Episodes() != 1 {
		t.Fatal(h.wakes-w, h.tr.Episodes())
	}
	if s := h.tr.Summary(); s != "эпизодов 1, несудимых запросов 1" {
		t.Fatal(s)
	}
}

func TestEpisodeConfirm(t *testing.T) {
	h := newEpHarness(videoParams(), tcpHealthy(epAt(300)))
	handshake(h)
	h.up(4100, epAt(300))
	h.down(tlsRec(16000), epAt(400))
	w := h.wakes
	h.down(recs(16000, 16000), epAt(410))
	if h.wakes != w {
		t.Fatal("кусок ниже порога — не будим")
	}
	h.down(recs(16000), epAt(420))
	if !h.confirmed || !h.stopped || h.wakes != w+1 || !h.tr.Done() {
		t.Fatal("порог подтверждения — разбудить и выйти", h.confirmed, h.wakes-w)
	}
	if h.tr.TakeConfirm() {
		t.Fatal("подтверждение — один раз")
	}
	// Подтверждение без запроса (заранее открытое соединение).
	h = newEpHarness(videoParams(), nil)
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(100))
	if !h.confirmed {
		t.Fatal("без запроса")
	}
}

// События relay между TakeConfirm/NeedBase и Check (сторож уже разбужен,
// сигнал поглощён) не теряются: Check будит ещё раз, Done ждёт TakeConfirm.
func TestEpisodeNoLostWakeBetweenTakeAndCheck(t *testing.T) {
	tr := newEpisodeTracker(videoParams(), epT0)
	tr.Up(4100, epAt(300)) // будит: открыт эпизод
	<-tr.Wake()
	tr.TakeConfirm()
	tr.NeedBase() // эпизод нужен снимок — но сторож отвлёкся
	tr.Down(recs(16000, 16000, 16000, 16000, 16000), epAt(400))
	select {
	case <-tr.Wake():
		t.Fatal("сигнал должен быть поглощён (wakePend)")
	default:
	}
	tr.Check(epAt(400), tcpView{})
	if tr.Done() {
		t.Fatal("подтверждение не забрано — выходить рано")
	}
	select {
	case <-tr.Wake():
	default:
		t.Fatal("Check должен разбудить ещё раз")
	}
	if !tr.TakeConfirm() || tr.TakeServed() == nil {
		t.Fatal("подтверждение и Served должны дождаться сторожа")
	}
	tr.Check(epAt(401), tcpView{})
	if !tr.Done() {
		t.Fatal("всё забрано — выход")
	}

	// Эпизод открылся между NeedBase и Check: снимок TCP для D1 не пропущен.
	p := videoParams()
	p.Lifetime = true
	tr = newEpisodeTracker(p, epT0)
	tr.Down(recs(16000, 16000, 16000, 16000, 16000), epAt(10)) // будит: подтверждение
	<-tr.Wake()
	tr.TakeConfirm()
	if tr.NeedBase() {
		t.Fatal("эпизода ещё нет")
	}
	tr.Up(4100, epAt(300))
	tr.Check(epAt(300), tcpView{})
	select {
	case <-tr.Wake():
	default:
		t.Fatal("эпизоду нужен снимок — разбудить ещё раз")
	}
	if !tr.NeedBase() {
		t.Fatal("NeedBase")
	}
}

func TestEpisodeEnd(t *testing.T) {
	p := videoParams()
	mk := func() *episodeTracker { return newEpisodeTracker(p, epT0) }
	type step func(tr *episodeTracker)
	upReq := func(tr *episodeTracker) { tr.Up(4100, epAt(300)) }
	cases := []struct {
		name     string
		steps    []step
		rst, fin bool
		at       int
		want     verdictKind
	}{
		{"без запроса", nil, true, false, 1000, vNone},
		{"FIN без ответа", []step{upReq}, false, true, 1000, vD2None},
		{"RST после заголовков", []step{upReq, func(tr *episodeTracker) { tr.Down(recs(19, 20), epAt(400)) }}, true, false, 1000, vD2Hdr},
		{"закрыл приложение", []step{upReq}, false, false, 1000, vNone},
		{"FIN на границе записи", []step{upReq, func(tr *episodeTracker) { tr.Down(recs(3000, 19), epAt(400)) }}, false, true, 1000, vNone},
		{"FIN посреди записи", []step{upReq, func(tr *episodeTracker) { tr.Down(tlsRec(3000)[:2000], epAt(400)) }}, false, true, 1000, vD3},
		{"RST на границе записи", []step{upReq, func(tr *episodeTracker) { tr.Down(recs(3000), epAt(400)) }}, true, false, 1000, vD3},
		{"позже окна", []step{upReq}, true, false, 20301, vNone},
		{"ровно окно", []step{upReq}, true, false, 20300, vD2None},
		{"подтверждено", []step{upReq, func(tr *episodeTracker) { tr.Down(recs(16000, 16000, 16000, 16000, 16000), epAt(400)) }}, true, false, 1000, vNone},
		{"после RST сторожа", []step{upReq, func(tr *episodeTracker) { tr.Check(epAt(1800), tcpView{}) }}, true, false, 1900, vNone},
		{"после 64 КиБ: FIN посреди записи — не D3", []step{func(tr *episodeTracker) { tr.Down(recs(16000, 16000, 16000, 16000, 2000), epAt(10)) }, upReq,
			func(tr *episodeTracker) { tr.Down(tlsRec(3000)[:2000], epAt(400)) }}, false, true, 1000, vNone},
	}
	for _, c := range cases {
		tr := mk()
		if c.name == "после 64 КиБ: FIN посреди записи — не D3" {
			tr.p.ConfirmNeed = 1 << 30
		}
		for _, s := range c.steps {
			s(tr)
		}
		v := tr.End(c.rst, c.fin, epAt(c.at))
		if v.Kind != c.want || (c.want != vNone && v.Act != actKill) {
			t.Errorf("%s: %v %v (%s)", c.name, v.Kind, v.Act, v.Detail)
		}
		if c.name == "FIN без ответа" && v.Detail != "(после запроса 700ms): запрос 4.0 КБ, ответ 0 Б" {
			t.Errorf("%q", v.Detail)
		}
	}
}

func TestEpisodeNoTimerWithoutEpisode(t *testing.T) {
	p := videoParams()
	p.Lifetime = true
	h := newEpHarness(p, tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.down(recs(3000, 16000), epAt(500))
	h.advance(epAt(1000))
	if !h.timer.IsZero() {
		t.Fatalf("ответ дочитан — таймер не нужен: %v", h.timer.Sub(epT0))
	}
}

func TestEpisodeLifetime(t *testing.T) {
	p := videoParams()
	p.Lifetime, p.Episodes = true, ModeOn
	h := newEpHarness(p, tcpHealthy(epAt(300)))
	handshake(h)
	h.up(4100, epAt(300))
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500)) // ответ и подтверждение
	if !h.confirmed || h.stopped {
		t.Fatal("строгий сторож после подтверждения не выходит")
	}
	// №2 через 45 с, ответ за 974 мс.
	h.tcp = tcpHealthy(epAt(45000))
	h.up(3500, epAt(45000))
	if h.tr.Episodes() != 2 {
		t.Fatal(h.tr.Episodes())
	}
	h.down(recs(19, 20), epAt(45100))
	h.down(recs(16000), epAt(45974))
	if n := len(h.served); n != 2 || h.served[1].Pos != 2 || h.served[1].TTFB != ms(974) {
		t.Fatalf("%+v", h.served)
	}
	// №3: ни байта → D2-пусто ровно в d2Later = 1,2 с.
	h.tcp = tcpHealthy(epAt(60000))
	h.up(3500, epAt(60000))
	// Перекрытие: новый всплеск при неотвеченном — отсчёт от старшего.
	h.down(recs(30), epAt(60500)) // WINDOW_UPDATE ответ — всплеск сбросился
	h.up(4000, epAt(60600))
	if h.tr.Episodes() != 3 {
		t.Fatal("перекрытие — эпизод не открывается", h.tr.Episodes())
	}
	h.advance(epAt(70000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD2Hdr || k[0].v.Pos != 3 {
		// После ответа 30 Б эпизод уже с заголовками: поздний D2hdr — только журнал, RST нет.
		if len(k) != 0 {
			t.Fatalf("%+v", h.verdicts)
		}
	}
	if len(h.verdicts) != 1 || h.verdicts[0].v.Kind != vD2Hdr || h.verdicts[0].v.Act != actNone ||
		!h.verdicts[0].at.Equal(epAt(61200)) {
		t.Fatalf("поздний D2hdr <6 КиБ — журнал в 1,2 с: %+v", h.verdicts)
	}
	// №4: ни байта → RST ровно в 1,2 с.
	h.tcp = tcpHealthy(epAt(80000))
	h.up(3500, epAt(80000))
	if h.tr.Episodes() != 4 {
		t.Fatal("после вердикта-журнала новый эпизод открывается", h.tr.Episodes())
	}
	h.advance(epAt(90000))
	k := h.kills()
	if len(k) != 1 || k[0].v.Kind != vD2None || k[0].v.Pos != 4 || !k[0].at.Equal(epAt(81200)) {
		t.Fatalf("%+v", h.verdicts)
	}
	if s := h.tr.Summary(); !strings.Contains(s, "эпизодов 4") || !strings.Contains(s, "убит на №4 D2-пусто") {
		t.Fatal(s)
	}
}

func TestEpisodeLifetimeObserve(t *testing.T) {
	p := videoParams()
	p.Lifetime = true // Episodes: observe
	h := newEpHarness(p, tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500)) // ответ и подтверждение: окно №1 закрыто
	h.up(3500, epAt(5000))
	h.advance(epAt(9000))
	if len(h.verdicts) != 1 || h.verdicts[0].v.Act != actShadow || h.verdicts[0].v.Kind != vD2None || h.stopped {
		t.Fatalf("%+v", h.verdicts)
	}
	// Ответ после тени — Served для учёта точности тени.
	h.down(recs(16000), epAt(9100))
	if len(h.served) != 2 || h.served[1].Pos != 2 {
		t.Fatalf("%+v", h.served)
	}
	// Поздний D3 — только тень: тишина 1,5 с посреди записи.
	h.up(3500, epAt(20000))
	h.down(tlsRec(16000)[:3000], epAt(20100))
	h.advance(epAt(30000))
	last := h.verdicts[len(h.verdicts)-1]
	if last.v.Kind != vLateStall || last.v.Act != actShadow || !last.at.Equal(epAt(21600)) || h.stopped {
		t.Fatalf("%+v", h.verdicts)
	}
	if !h.timer.IsZero() {
		t.Fatal("после тени таймер не нужен", h.timer.Sub(epT0))
	}
	// Выгрузка (№≥2 ≥ reqMax) не судится.
	h.down(tlsRec(16000)[3000:], epAt(40000))
	n := len(h.verdicts)
	for i := 0; i < 5; i++ {
		h.up(16000, epAt(50000+i))
	}
	h.advance(epAt(60000))
	if len(h.verdicts) != n {
		t.Fatalf("%+v", h.verdicts[n:])
	}
}

func TestEpisodeLifetimeD1Later(t *testing.T) {
	// Для поздних D1 нет (простой радио, пробные повторы): судит D2 по d2Later.
	p := videoParams()
	p.Lifetime, p.Episodes = true, ModeOn
	h := newEpHarness(p, tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	h.tcp = tcpDead(epAt(5250), ms(200))
	h.up(3500, epAt(5000))
	h.advance(epAt(9000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD2None || k[0].v.Pos != 2 || !k[0].v.Late ||
		!k[0].at.Equal(epAt(5000).Add(p.D2Later)) {
		t.Fatalf("%+v", h.verdicts)
	}
	// End после обрыва сторожем — без смерти.
	if v := h.tr.End(true, false, epAt(9000)); v.Kind != vNone {
		t.Fatal(v)
	}
}

// №1 после подтверждения (сторож прежде уже вышел бы) судится как поздний:
// в тени — без обрыва.
func TestEpisodeLateFirstAfterConfirm(t *testing.T) {
	p := videoParams()
	p.Lifetime = true // Episodes: observe
	h := newEpHarness(p, tcpHealthy(epAt(0)))
	handshake(h)
	h.up(500, epAt(100))
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(200)) // подтверждение без судимого запроса
	h.up(4100, epAt(5000))
	h.advance(epAt(9000))
	if len(h.kills()) != 0 || len(h.verdicts) != 1 || h.verdicts[0].v.Act != actShadow || !h.verdicts[0].v.Late {
		t.Fatalf("%+v", h.verdicts)
	}
}

// Окно №1 (до подтверждения, 20 с): второй запрос не открывается — прежний D3
// по заморозке посреди записи срабатывает как раньше.
func TestEpisodeLifetimeKeepsLegacyD3(t *testing.T) {
	p := videoParams()
	p.Lifetime = true
	h := newEpHarness(p, tcpHealthy(epAt(300)))
	handshake(h)
	h.up(4100, epAt(300))
	h.down(tlsRec(16000)[:9000], epAt(500))
	h.up(3500, epAt(700))
	h.advance(epAt(5000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD3 || !k[0].at.Equal(epAt(1000)) {
		t.Fatalf("%+v", h.verdicts)
	}
}

func TestEpisodeLifetimeSilentAbort(t *testing.T) {
	p := videoParams()
	p.Lifetime, p.Episodes = true, ModeOn
	tr := newEpisodeTracker(p, epT0)
	tr.Up(4100, epAt(300))
	tr.Down(recs(16000), epAt(500))
	tr.Up(3500, epAt(30000))
	if v := tr.End(true, false, epAt(31000)); v.Kind != vNone {
		t.Fatal("раньше d2Later — не смерть", v)
	}
	tr = newEpisodeTracker(p, epT0)
	tr.Up(4100, epAt(300))
	tr.Down(recs(16000), epAt(500))
	tr.Up(3500, epAt(30000))
	if v := tr.End(true, false, epAt(31300)); v.Kind != vD2None || v.Pos != 2 || v.Act != actKill {
		t.Fatal(v)
	}
}

func TestParseMode(t *testing.T) {
	for s, want := range map[string]Mode{"": ModeObserve, "off": ModeOff, "observe": ModeObserve, "on": ModeOn} {
		if m, ok := ParseMode(s, ModeObserve); !ok || m != want || (s != "" && m.String() != s) {
			t.Errorf("%q → %v %v", s, m, ok)
		}
	}
	if _, ok := ParseMode("yes", ModeOff); ok {
		t.Error("неизвестное значение")
	}
}

func TestBurstDetector(t *testing.T) {
	var b burstDetector
	if up, at := b.add(500, epAt(0), 0); up != 500 || !at.Equal(epAt(0)) {
		t.Fatal(up, at)
	}
	if up, at := b.add(600, epAt(299), 0); up != 1100 || !at.Equal(epAt(0)) {
		t.Fatal(up, at)
	}
	if up, at := b.add(10, epAt(598), 0); up != 1110 || !at.Equal(epAt(0)) {
		t.Fatal("пауза считается от последнего куска", up, at)
	}
	if up, at := b.add(10, epAt(898), 0); up != 10 || !at.Equal(epAt(898)) {
		t.Fatal("пауза 300 мс — новый всплеск", up, at)
	}
	if up, at := b.add(10, epAt(900), 5); up != 10 || !at.Equal(epAt(900)) {
		t.Fatal("байт вниз — новый всплеск", up, at)
	}
}

// --- recParser ---

func TestRecParserChunks(t *testing.T) {
	stream := recs(19, 1500, 20, 16000, 3, 0, 40)
	var whole recParser
	whole.feed(stream)
	for _, step := range []int{1, 2, 3, 4, 5, 6, 7, 13, 4096} {
		var p recParser
		for i := 0; i < len(stream); i += step {
			p.feed(stream[i:min(i+step, len(stream))])
		}
		if p.recs != 7 || p.big != 2 || p.seen != int64(len(stream)) || p.incomplete() || p.String() != whole.String() {
			t.Fatalf("шаг %d: %+v %q", step, p, p.String())
		}
	}
	if whole.String() != "записей TLS 7, последние 3,0,40" {
		// последние 4: 16000,3,0,40
		if whole.String() != "записей TLS 7, последние 16000,3,0,40" {
			t.Fatal(whole.String())
		}
	}
	// Рваный заголовок и запись посреди.
	var p recParser
	p.feed(stream[:3])
	if !p.incomplete() || !p.incomplete64() || p.recs != 0 {
		t.Fatal("рваный заголовок — посреди записи")
	}
	p.feed(stream[3:10])
	if !p.incomplete() || p.recs != 1 {
		t.Fatal(p)
	}
	if s := p.String(); s != "записей TLS 1, последние 19, конец посреди записи" {
		t.Fatal(s)
	}
	// Не TLS.
	var bad recParser
	bad.feed([]byte("HTTP/1.1 200 OK\r\n"))
	if !bad.broken || bad.incomplete() || bad.incomplete64() || bad.String() != "" {
		t.Fatal(bad)
	}
	var bad2 recParser
	bad2.feed(recs(100))
	bad2.feed([]byte("GET / HTTP/1.1"))
	if bad2.String() != "не TLS" || bad2.complete() {
		t.Fatal(bad2.String())
	}
}

func TestRecParser64K(t *testing.T) {
	var p recParser
	p.feed(recs(16000, 16000, 16000, 16000, 16000))
	r := tlsRec(16000)
	p.feed(r[:100])
	if !p.incomplete() || p.incomplete64() || p.big != 6 {
		t.Fatal("после 64 КиБ: посреди записи, но не для D3; счёт записей — без предела", p.big)
	}
}

// recParser повторяет tlsTracker (в пределах его 64 КиБ) на случайных потоках и стыках.
func TestRecParserMatchesTLSTracker(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	for iter := 0; iter < 400; iter++ {
		var stream []byte
		for len(stream) < 90<<10 {
			l := []int{0, 3, 19, 40, 250, 1023, 1024, 1500, 16000, 16384}[rnd.Intn(10)]
			stream = append(stream, tlsRec(l)...)
		}
		if rnd.Intn(8) == 0 {
			i := rnd.Intn(len(stream))
			stream = append(stream[:i:i], []byte("GARBAGE!")...)
		}
		var old tlsTracker
		var p recParser
		for i := 0; i < len(stream); {
			k := min(len(stream)-i, 1+rnd.Intn(3000))
			old.Feed(stream[i : i+k])
			p.feed(stream[i : i+k])
			i += k
			if old.Incomplete() != p.incomplete64() || old.Broken() != p.broken {
				t.Fatalf("итерация %d, %d Б: Incomplete %v/%v Broken %v/%v", iter, i, old.Incomplete(), p.incomplete64(), old.Broken(), p.broken)
			}
			if old.Seen() < tlsTrackMax && (int64(old.Records()) != p.recs || int64(old.Big()) != p.big) {
				t.Fatalf("итерация %d: записи %d/%d, с данными %d/%d", iter, old.Records(), p.recs, old.Big(), p.big)
			}
		}
	}
}

// --- p95 ---

func TestTTFBRingP95Cache(t *testing.T) {
	rnd := rand.New(rand.NewSource(3))
	r := &ttfbRing{}
	for i := 0; i < 300; i++ {
		r.add(time.Duration(rnd.Intn(3000)) * time.Millisecond)
		s := slices.Clone(r.v[:r.n])
		slices.Sort(s)
		if want := s[min(len(s)-1, len(s)*95/100)]; r.p95() != want {
			t.Fatalf("%d: %v ≠ %v", i, r.p95(), want)
		}
	}
	if a := testing.AllocsPerRun(100, func() { r.add(time.Second) }); a != 0 {
		t.Fatalf("add: %v аллокаций", a)
	}
}

func TestEpisodeHotPathAllocs(t *testing.T) {
	p := videoParams()
	p.Lifetime = true
	tr := newEpisodeTracker(p, epT0)
	chunk := bytes.Repeat([]byte{0x17, 3, 3, 0x3e, 0x80}, 1)
	chunk = append(chunk, make([]byte, 16000)...)
	now := epT0
	if a := testing.AllocsPerRun(1000, func() {
		now = now.Add(time.Millisecond)
		tr.Up(40, now)
		tr.Down(chunk, now)
		tr.Up(5000, now)
	}); a != 0 {
		t.Fatalf("Up/Down: %v аллокаций", a)
	}
}

func BenchmarkEpisodeDown32K(b *testing.B) {
	tr := newEpisodeTracker(videoParams(), epT0)
	// Ровно 32 КиБ из двух целых записей: поток остаётся TLS на каждом куске
	// (иначе разбор ломается на первом же куске и замеряется путь «не TLS»).
	chunk := recs(16379, 16379)
	tr.Up(4000, epT0)
	now := epT0
	b.ReportAllocs()
	for b.Loop() {
		now = now.Add(time.Microsecond)
		tr.Down(chunk, now)
	}
}

// --- эквивалентность с прежним сторожем (bypassWatch + tlsTracker + тик 50 мс) ---

// legacyWatch — модель прежнего watchBypass/afterBypass (bypass.go) на поддельном времени.
type legacyWatch struct {
	strict bool
	need   int64
	d2     time.Duration
	tcp    func(time.Time) tcpView

	tls                 tlsTracker
	upSeen, down        int64
	burstUp, burstDown  int64
	burstAt, burstLast  time.Time
	requested           bool
	reqAt               time.Time
	downAtReq, bigAtReq int64
	respSeen            bool
	ttfb                time.Duration
	lastDown            time.Time
	base                tcpView
	nextTick, nextSlow  time.Time
	confirmed, stopped  bool
	killed              verdictKind
	killAt              time.Time
}

func newLegacyWatch(strict bool, need int64, d2 time.Duration, tcp func(time.Time) tcpView) *legacyWatch {
	return &legacyWatch{strict: strict, need: need, d2: d2, tcp: tcp, ttfb: -1, nextSlow: epT0.Add(time.Second)}
}

func (l *legacyWatch) started() bool {
	return l.respSeen || respStarted(l.strict, l.down-l.downAtReq, l.tls.Big()-int(l.bigAtReq), !l.tls.Broken())
}

func (l *legacyWatch) advance(to time.Time) {
	for !l.stopped {
		if !l.requested {
			if l.nextSlow.After(to) {
				return
			}
			if l.down >= l.need {
				l.confirmed, l.stopped = true, true
				return
			}
			l.nextSlow = l.nextSlow.Add(time.Second)
			continue
		}
		if l.nextTick.After(to) {
			return
		}
		l.tick(l.nextTick)
		l.nextTick = l.nextTick.Add(watchTick)
	}
}

func (l *legacyWatch) tick(now time.Time) {
	if l.down >= l.need {
		l.confirmed, l.stopped = true, true
		return
	}
	deadline := l.reqAt.Add(confirmWindowT)
	if l.upSeen >= epReqMax {
		if now.After(deadline) {
			l.stopped = true
		}
		return
	}
	since := now.Sub(l.reqAt)
	resp := l.down - l.downAtReq
	kill := func(k verdictKind) { l.killed, l.killAt, l.stopped = k, now, true }
	if l.started() {
		if !l.respSeen {
			l.respSeen, l.ttfb = true, since
		}
		if now.Sub(l.lastDown) >= epD3Quiet && l.tls.Incomplete() {
			kill(vD3)
			return
		}
	} else {
		info := l.tcp(now)
		switch {
		case info.OK && l.base.OK && info.Unacked > 0 && info.BytesAcked == l.base.BytesAcked &&
			info.TotalRetrans > l.base.TotalRetrans && since >= max(info.RTO+50*time.Millisecond, epD1Min):
			kill(vD1)
			return
		case since >= l.d2:
			if resp > 0 {
				kill(vD2Hdr)
			} else {
				kill(vD2None)
			}
			return
		}
	}
	if now.After(deadline) {
		l.stopped = true
	}
}

const confirmWindowT = 20 * time.Second

func (l *legacyWatch) up(n int, at time.Time) {
	l.advance(at)
	l.upSeen += int64(n)
	if l.requested {
		return
	}
	if l.burstAt.IsZero() || l.down != l.burstDown || at.Sub(l.burstLast) >= flowBurstGap {
		l.burstAt, l.burstUp, l.burstDown = at, 0, l.down
	}
	l.burstUp += int64(n)
	l.burstLast = at
	if l.burstUp >= reqMinT && !l.stopped {
		l.requested = true
		l.downAtReq, l.bigAtReq = l.down, int64(l.tls.Big())
		l.reqAt = l.burstAt
		l.base = l.tcp(at)
		l.nextTick = at.Add(watchTick)
	}
}

const reqMinT = 1 << 10

func (l *legacyWatch) downB(b []byte, at time.Time) {
	l.advance(at)
	l.tls.Feed(b)
	l.down += int64(len(b))
	l.lastDown = at
}

// end — конец relay: сторож видит done, затем afterBypass.
func (l *legacyWatch) end(rst, fin bool, at time.Time) verdictKind {
	l.advance(at)
	if !l.stopped && l.down >= l.need {
		l.confirmed = true
	}
	l.stopped = true
	if l.confirmed || l.killed != vNone || !l.requested {
		return vNone
	}
	if at.Sub(l.reqAt) > confirmWindowT || l.down >= l.need || !(rst || fin) {
		return vNone
	}
	if l.started() {
		if !rst && !l.tls.Incomplete() {
			return vNone
		}
		return vD3
	}
	if l.down-l.downAtReq > 0 {
		return vD2Hdr
	}
	return vD2None
}

type epEv struct {
	at   time.Duration
	up   int
	down []byte
}

type epTrace struct {
	strict   bool
	d2       time.Duration
	evs      []epEv
	tcp      func(time.Time) tcpView
	end      time.Duration
	rst, fin bool
	reqAt    time.Duration
	desc     string
}

// genTrace — случайный поток: рукопожатие, служебные всплески, запрос,
// ответ одного из видов, конец. Времена — вдали от порогов (тик 50 мс прежнего
// сторожа и перепроверка D1 раз в 200 мс дают расхождение только по времени).
func genTrace(rnd *rand.Rand) epTrace {
	pick := func(xs ...int) int { return xs[rnd.Intn(len(xs))] }
	tr := epTrace{strict: rnd.Intn(3) > 0, d2: ms(pick(1500, 2000))}
	var d []string
	t := 20
	addDown := func(b []byte, chunk, step int) {
		for len(b) > 0 {
			k := min(chunk, len(b))
			tr.evs = append(tr.evs, epEv{at: ms(t), down: b[:k]})
			b = b[k:]
			if len(b) > 0 {
				t += step
			}
		}
	}
	addDown(recs(90, pick(2500, 4000), 300), pick(1400, 9000), 1)
	t += 40
	tr.evs = append(tr.evs, epEv{at: ms(t), up: 80})
	switch pick(0, 1, 2) {
	case 1: // служебный всплеск 583 Б и билет
		t += 40
		tr.evs = append(tr.evs, epEv{at: ms(t), up: 583})
		t += 40
		addDown(recs(250), 1500, 1)
		d = append(d, "583")
	case 2: // WINDOW_UPDATE
		for i := 0; i < 10; i++ {
			t += 20
			tr.evs = append(tr.evs, epEv{at: ms(t), up: 35})
			t += 20
			addDown(recs(30), 1500, 1)
		}
		d = append(d, "wu")
	}
	t += pick(50, 300, 1000, 2500)
	// Запрос.
	size := pick(1100, 4100, 8500, 8500, 70000)
	chunk := 700
	if size > 64<<10 {
		chunk = 16000
	}
	reqAt := t
	cross := -1
	for sent := 0; sent < size; {
		k := min(chunk, size-sent)
		tr.evs = append(tr.evs, epEv{at: ms(t), up: k})
		sent += k
		if cross < 0 && sent >= 1024 {
			cross = t
		}
		if sent < size {
			t += 5
		}
	}
	d = append(d, fmt.Sprintf("req %d", size))
	tr.reqAt = ms(reqAt)
	if rnd.Intn(4) == 0 {
		r := pick(150, 400, 900)
		tr.tcp = tcpDead(epAt(cross+r), ms(200))
		d = append(d, fmt.Sprintf("dead+%d", r))
	} else {
		tr.tcp = tcpHealthy(epAt(cross))
	}
	// Ответ (у мёртвого TCP — нет ответа или очень поздний).
	h := pick(100, 156, 300, 800, 1200, 2600, 3000)
	if tr.tcp(epAt(cross+3000)).TotalRetrans > 0 {
		h = 3500
	}
	t = reqAt + h
	gap := func() int { return pick(10, 20, 100, 300, 700, 1000) }
	switch kind := pick(0, 1, 2, 3, 4, 5, 6); kind {
	case 0:
		d = append(d, "нет ответа")
	case 1:
		for _, l := range []int{19, 20, 28, 19} {
			addDown(tlsRec(l), 1500, 1)
			t += 5
		}
		d = append(d, fmt.Sprintf("заголовки +%d", h))
	case 2, 3: // запись с данными целиком / с паузой посреди / встала
		n := pick(1, 2, 5, 8)
		b := recs(slices.Repeat([]int{16000}, n)...)
		if kind == 3 {
			b = b[:len(b)-pick(100, 5000)]
		}
		g := gap()
		addDown(b, pick(1400, 4000, 16000), g)
		d = append(d, fmt.Sprintf("данные×%d +%d шаг %d обрыв %v", n, h, g, kind == 3))
	case 4: // мелкие записи
		n := pick(10, 40, 160)
		g := gap()
		addDown(recs(slices.Repeat([]int{400}, n)...), 4*405, g)
		d = append(d, fmt.Sprintf("мелкие×%d +%d шаг %d", n, h, g))
	case 5: // заголовки, потом данные
		addDown(recs(19, 20), 1500, 1)
		t += pick(300, 700, 1000)
		addDown(recs(16000, 16000), 4000, 20)
		d = append(d, "заголовки→данные")
	case 6: // поток до подтверждения
		addDown(recs(slices.Repeat([]int{16000}, 6)...), 16005, 20)
		d = append(d, "поток")
	}
	tr.end = ms(t + pick(100, 300, 800, 3000, 25000))
	switch rnd.Intn(3) {
	case 0:
		tr.rst = true
	case 1:
		tr.fin = true
	}
	tr.desc = strings.Join(d, ", ")
	return tr
}

func TestEpisodeEquivalenceLegacy(t *testing.T) {
	rnd := rand.New(rand.NewSource(20261214))
	runs, skipped := 0, 0
	kills, ends := map[verdictKind]int{}, map[verdictKind]int{}
	for iter := 0; iter < 3000; iter++ {
		tr := genTrace(rnd)
		// Байт вниз у самого срока D2 или конца окна: прежний сторож решал
		// тиком (до 50 мс позже) — пропускаем.
		if slices.ContainsFunc(tr.evs, func(e epEv) bool {
			d2, w := e.at-tr.reqAt-tr.d2, e.at-tr.reqAt-confirmWindowT
			return e.down != nil && (d2 > -ms(60) && d2 < ms(60) || w > -ms(60) && w < ms(60))
		}) {
			skipped++
			continue
		}
		need := int64(confirmOtherT)
		if tr.strict {
			need = confirmVideo64
		}
		p := epParams{Strict: tr.strict, D2First: tr.d2, ConfirmNeed: need, HeadersKill: ModeObserve}
		h := newEpHarness(p, tr.tcp)
		l := newLegacyWatch(tr.strict, need, tr.d2, tr.tcp)
		for _, e := range tr.evs {
			at := epT0.Add(e.at)
			if e.up > 0 {
				h.up(e.up, at)
				l.up(e.up, at)
			} else {
				h.down(e.down, at)
				l.downB(e.down, at)
			}
		}
		endAt := epT0.Add(tr.end)
		h.advance(endAt)
		var hk []epVerdictAt
		hk = h.kills()
		newEnd := vNone
		if !h.confirmed {
			newEnd = h.tr.End(tr.rst, tr.fin, endAt).Kind
		}
		oldEnd := l.end(tr.rst, tr.fin, endAt)

		newKill, oldKill := vNone, l.killed
		var newAt time.Time
		if len(hk) > 0 {
			newKill, newAt = hk[0].v.Kind, hk[0].at
		}
		// Конец соединения рядом с вердиктом: разница тиков решает, успел ли
		// сторож, — не сравниваем.
		near := func(at time.Time) bool {
			return !at.IsZero() && at.Sub(endAt) > -ms(300) && at.Sub(endAt) < ms(300)
		}
		if near(newAt) || near(l.killAt) {
			skipped++
			continue
		}
		runs++
		ctx := fmt.Sprintf("итерация %d [%s, strict=%v d2=%v конец +%v rst=%v fin=%v]", iter, tr.desc, tr.strict, tr.d2,
			tr.end, tr.rst, tr.fin)
		kills[newKill]++
		ends[newEnd]++
		if newKill != oldKill {
			t.Fatalf("%s: RST сторожа %v (в %v), прежний %v (в %v)", ctx, newKill, newAt.Sub(epT0), oldKill, l.killAt.Sub(epT0))
		}
		if newKill != vNone {
			// Новый судит в точный срок; прежний — на тике (до 50 мс позже); D1 —
			// перепроверка раз в 200 мс (до 200 мс позже прежнего).
			diff := l.killAt.Sub(newAt)
			if diff < -d1Recheck || diff > watchTick {
				t.Fatalf("%s: %v в %v, прежний в %v", ctx, newKill, newAt.Sub(epT0), l.killAt.Sub(epT0))
			}
		}
		if h.confirmed != l.confirmed && newKill == vNone {
			t.Fatalf("%s: подтверждение %v, прежнее %v", ctx, h.confirmed, l.confirmed)
		}
		if newEnd != oldEnd {
			t.Fatalf("%s: итог %v, прежний %v", ctx, newEnd, oldEnd)
		}
		if l.ttfb >= 0 && len(h.served) > 0 {
			if diff := l.ttfb - h.served[0].TTFB; diff < 0 || diff > watchTick {
				t.Fatalf("%s: ttfb %v, прежний %v", ctx, h.served[0].TTFB, l.ttfb)
			}
		}
		if (l.ttfb >= 0) != (len(h.served) > 0) && newKill == vNone && !h.confirmed {
			t.Fatalf("%s: ttfb %v, прежний %v", ctx, h.served, l.ttfb)
		}
	}
	if skipped > runs/10 {
		t.Fatalf("пропущено %d из %d", skipped, runs+skipped)
	}
	t.Logf("сравнено %d потоков, пропущено %d; RST сторожа %v; итог %v", runs, skipped, kills, ends)
	for _, k := range []verdictKind{vD1, vD2None, vD2Hdr, vD3} {
		if kills[k] == 0 || (k != vD1 && ends[k] == 0) {
			t.Errorf("случаи %v не покрыты: %v %v", k, kills, ends)
		}
	}
}

const confirmOtherT = 32 << 10

// Первый кусок ответа кончился посреди записи: быстрая проверка заголовков всё
// равно должна сработать в срок (кусок, дочитавший запись, сторожа не будит).
func TestEpisodeHeadersSplitChunk(t *testing.T) {
	p := videoParams()
	p.HeadersKill = ModeObserve
	h := newEpHarness(p, tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	var all []byte
	for _, l := range []int{19, 20, 28, 19} {
		all = append(all, tlsRec(l)...)
	}
	h.down(all[:30], epAt(600))
	h.down(all[30:], epAt(650))
	h.advance(epAt(10000))
	if len(h.verdicts) != 2 || h.verdicts[0].v.Kind != vD2Hdr || h.verdicts[0].v.Act != actShadow ||
		!h.verdicts[0].at.Before(epAt(1800)) || h.verdicts[1].v.Act != actKill {
		t.Fatalf("тень около 1,7 с, затем RST по сроку: %+v", h.verdicts)
	}
}

// Точность тени: «убил бы» поздний запрос, а данные потом пришли — ошибка;
// следующий запрос заменил неотвеченный — тень права; конец соединения без
// данных — права.
func TestEpisodeShadowAccuracy(t *testing.T) {
	p := videoParams()
	p.Lifetime = true // Episodes: observe
	h := newEpHarness(p, tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	// №2: тень в 1,2 с, данные потом пришли — ошибка.
	h.up(3500, epAt(5000))
	h.advance(epAt(7000))
	h.down(recs(16000), epAt(7100))
	if r, w := h.tr.TakeShadow(); r != 0 || w != 1 {
		t.Fatalf("ошибка тени: right %d wrong %d", r, w)
	}
	// №3: тень, затем новый запрос №4 без данных на №3 — права.
	h.up(3500, epAt(10000))
	h.advance(epAt(12000))
	h.up(3500, epAt(12500))
	if r, w := h.tr.TakeShadow(); r != 0 || w != 0 {
		t.Fatalf("заменённый с тенью ждёт ответа до 5 с: right %d wrong %d", r, w)
	}
	h.advance(epAt(17000)) // 5 с после тени №3 без данных — права
	if r, w := h.tr.TakeShadow(); r != 1 || w != 0 {
		t.Fatalf("тень права (заменён, ответа нет): right %d wrong %d", r, w)
	}
	// №4: тень, конец соединения без данных спустя 5 с — права.
	h.tr.End(false, false, epAt(19000))
	if r, w := h.tr.TakeShadow(); r != 1 || w != 0 {
		t.Fatalf("тень права (конец): right %d wrong %d", r, w)
	}
}

func TestD2LaterFrom(t *testing.T) {
	if d := d2LaterFrom(nil); d != d2Max {
		t.Fatal(d)
	}
	r := &ttfbRing{}
	for i := 0; i < 20; i++ {
		r.add(ms(600 + 30*i)) // до 1170 мс
	}
	if d := d2LaterFrom(r); d != ms(1170)*3/2 {
		t.Fatalf("p99 1170 × 1,5 = 1755 мс, а не %v", d)
	}
	r = &ttfbRing{}
	for i := 0; i < 20; i++ {
		r.add(ms(200))
	}
	if d := d2LaterFrom(r); d != d2LaterMin {
		t.Fatalf("не короче %v: %v", d2LaterMin, d)
	}
}

// Точность тени быстрого D2-заголовки: обрыв по сроку без данных — верна;
// данные после тени до срока — ошибка.
func TestEpisodeHdrShadowAccuracy(t *testing.T) {
	p := videoParams()
	p.HeadersKill = ModeObserve
	h := newEpHarness(p, tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	for i, l := range []int{19, 20, 28, 19} {
		h.down(tlsRec(l), epAt(600+i*20))
	}
	h.advance(epAt(10000)) // тень в 1,7 с, RST по сроку в 2,0 с
	h.tr.End(false, false, epAt(10000))
	if r, w := h.tr.TakeHdrShadow(); r != 1 || w != 0 {
		t.Fatalf("тень права: right %d wrong %d", r, w)
	}

	h = newEpHarness(p, tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	for i, l := range []int{19, 20, 28, 19} {
		h.down(tlsRec(l), epAt(600+i*20))
	}
	h.advance(epAt(1800))           // тень в 1,7 с
	h.down(recs(16000), epAt(1900)) // данные до срока D2
	if r, w := h.tr.TakeHdrShadow(); r != 0 || w != 1 {
		t.Fatalf("тень ошиблась: right %d wrong %d", r, w)
	}
}

// Мелкая запись встала посередине на позднем запросе: сторож не должен крутиться
// вхолостую (таймер на прошлое) — пробуждений немного.
func TestEpisodeHdrNoSpin(t *testing.T) {
	p := videoParams()
	p.Lifetime = true
	h := newEpHarness(p, tcpHealthy(epAt(0)))
	handshake(h)
	h.up(4100, epAt(300))
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	w0 := h.wakes
	h.up(8500, epAt(5000))
	h.down(tlsRec(500)[:200], epAt(5100))
	h.advance(epAt(60000))
	if n := h.wakes - w0; n > 20 {
		t.Fatalf("пробуждений %d — сторож крутится", n)
	}
}
