package tunnel

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

func onesieParams(m Mode, lifetime bool) epParams {
	p := videoParams()
	p.Lifetime = lifetime
	p.OnesieCut = m
	return p
}

// onesieStream — запрос Onesie 8,5 КБ в +500 мс и ответ записями по 16000 Б
// каждые 250 мс с +700 мс до lastAt; closeAt (не ноль) — close_notify.
func onesieStream(h *epHarness, lastAt, closeAt int) {
	handshake(h)
	h.up(8500, epAt(500))
	for at := 700; at <= lastAt; at += 250 {
		h.down(recs(16000), epAt(at))
	}
	if closeAt > 0 {
		h.down(tlsRec(onesieCloseRec), epAt(closeAt))
	}
}

const rec16k = 16000 + 5

// Кандидат: только первый запрос 6–16 КиБ; профиль байт к отметкам, конец
// сервером, «обрезал бы» с экономией и запоминание узла.
func TestOnesieProfileObserve(t *testing.T) {
	for _, lifetime := range []bool{false, true} {
		h := newEpHarness(onesieParams(ModeObserve, lifetime), tcpHealthy(epAt(500)))
		onesieStream(h, 4450, 4650)
		h.advance(epAt(4700))
		if v := h.tr.End(false, true, epAt(4700)); v.Kind != vNone {
			t.Fatalf("итог: %+v", v)
		}
		if ks := h.kills(); len(ks) != 0 {
			t.Fatalf("тень обрывает: %+v", ks)
		}
		r := h.tr.OnesieResult()
		want := OnesieResult{Cand: true, WouldCut: true, SaveMs: 4150 - 2000, Learn: true}
		if r != want {
			t.Fatalf("lifetime=%v: %+v, want %+v", lifetime, r, want)
		}
		// +1000 (=1500): куски 700, 950, 1200, 1450; +1500 (=2000): ещё 1700, 1950; …
		wantMarks := [len(onesieMarks)]int64{4 * rec16k, 6 * rec16k, 8 * rec16k, 10 * rec16k, 12 * rec16k}
		if h.tr.os.marks != wantMarks {
			t.Fatalf("отметки %v, want %v", h.tr.os.marks, wantMarks)
		}
		s := h.tr.OnesieSummary()
		re := regexp.MustCompile(`^onesie: ↑8\.3 КБ, первый байт 200 мс, данные 200 мс, к1с 62\.5 КБ, к1\.5с 93\.8 КБ, к2с 125\.0 КБ, ` +
			`к2\.5с 156\.3 КБ, к3с 187\.6 КБ, ↓250\.1 КБ, конец сервером 4150 мс \(close_notify\), новый, срок 2000 мс: ` +
			`обрезал бы, экономия 2150 мс$`)
		if !re.MatchString(s) {
			t.Fatalf("журнал: %s", s)
		}
	}
}

// Не кандидаты: запрос мельче 6 КиБ, крупнее 16 КиБ, режим off.
func TestOnesieNotCandidate(t *testing.T) {
	for _, c := range []struct {
		up int
		m  Mode
	}{{4100, ModeObserve}, {20000, ModeObserve}, {8500, ModeOff}} {
		h := newEpHarness(onesieParams(c.m, true), tcpHealthy(epAt(500)))
		handshake(h)
		h.up(c.up, epAt(500))
		h.down(recs(16000), epAt(700))
		h.tr.End(false, true, epAt(4700))
		if r := h.tr.OnesieResult(); r.Cand || h.tr.OnesieSummary() != "" {
			t.Fatalf("%+v: кандидат %+v", c, r)
		}
	}
	// Запрос кусками: 3 + 5,5 КБ одним всплеском — кандидат.
	h := newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(3000, epAt(500))
	h.up(5500, epAt(520))
	h.down(recs(16000), epAt(700))
	h.tr.End(false, false, epAt(1000))
	if r := h.tr.OnesieResult(); !r.Cand || h.tr.os.up != 8500 {
		t.Fatalf("кусками: %+v up %d", r, h.tr.os.up)
	}
}

// Тень Onesie не будит сторожа сверх обычного.
func TestOnesieObserveNoWakes(t *testing.T) {
	var wakes [2]int
	for i, m := range []Mode{ModeOff, ModeObserve} {
		h := newEpHarness(onesieParams(m, true), tcpHealthy(epAt(500)))
		onesieStream(h, 4450, 4650)
		h.advance(epAt(60000))
		wakes[i] = h.wakes
	}
	if wakes[0] != wakes[1] {
		t.Fatalf("пробуждений off %d, observe %d", wakes[0], wakes[1])
	}
}

// Режим on: в запрос+T ответ идёт с данными — RST с вердиктом vOnesieCut;
// итог соединения — не смерть.
func TestOnesieCutOn(t *testing.T) {
	for _, lifetime := range []bool{false, true} {
		p := onesieParams(ModeOn, lifetime)
		p.OnesieKnown = true
		h := newEpHarness(p, tcpHealthy(epAt(500)))
		onesieStream(h, 4450, 4650)
		ks := h.kills()
		if len(ks) != 1 || ks[0].v.Kind != vOnesieCut || !ks[0].at.Equal(epAt(2500)) || ks[0].v.Pos != 1 {
			t.Fatalf("lifetime=%v: обрывы %+v", lifetime, ks)
		}
		if ks[0].v.Kind.String() != "Onesie по сроку" || !strings.Contains(ks[0].v.Detail, "обрыв по сроку 2000 мс") {
			t.Fatalf("вердикт %+v", ks[0].v)
		}
		// После обрыва relay закрывается: итог без смерти, без событий для узла.
		if v := h.tr.End(true, false, epAt(2510)); v.Kind != vNone || v.Act != actNone {
			t.Fatalf("итог после обрыва: %+v", v)
		}
		if r, w := h.tr.TakeShadow(); r != 0 || w != 0 {
			t.Fatalf("тень D1/D2 тронута: %d %d", r, w)
		}
		r := h.tr.OnesieResult()
		want := OnesieResult{Cand: true, Known: true, WouldCut: true, Cut: true, SaveMs: -1}
		if r != want {
			t.Fatalf("итог %+v, want %+v", r, want)
		}
		s := h.tr.OnesieSummary()
		if !strings.Contains(s, ", обрезан 2000 мс, известный, срок 2000 мс: обрезан") ||
			!strings.Contains(s, "к2с 125.0 КБ") || strings.Contains(s, "к2.5с") {
			t.Fatalf("журнал: %s", s)
		}
		if !strings.Contains(h.tr.Summary(), "убит на №1 Onesie по сроку") {
			t.Fatal(h.tr.Summary())
		}
	}
	// Иной срок.
	p := onesieParams(ModeOn, true)
	p.OnesieCutAt = ms(3000)
	h := newEpHarness(p, tcpHealthy(epAt(500)))
	onesieStream(h, 4450, 4650)
	if ks := h.kills(); len(ks) != 1 || !ks[0].at.Equal(epAt(3500)) {
		t.Fatalf("срок 3000: %+v", ks)
	}
}

// Режим on не режет: сервер закончил до срока; данных к сроку нет (заголовки);
// второй запрос до срока; сторож проснулся сильно позже срока.
func TestOnesieCutOnSkips(t *testing.T) {
	// Сам до срока.
	h := newEpHarness(onesieParams(ModeOn, true), tcpHealthy(epAt(500)))
	onesieStream(h, 1450, 1600)
	h.advance(epAt(6000))
	h.tr.End(false, true, epAt(6000))
	if len(h.kills()) != 0 {
		t.Fatalf("обрыв после конца сервером: %+v", h.kills())
	}
	if r := h.tr.OnesieResult(); !r.SelfEnd || r.WouldCut || r.Learn || r.SaveMs != -1 {
		t.Fatalf("сам до срока: %+v", r)
	}
	if s := h.tr.OnesieSummary(); !strings.HasSuffix(s, "срок 2000 мс: сам до срока") || !strings.Contains(s, "конец сервером 1100 мс") {
		t.Fatal(s)
	}

	// Только заголовки к сроку — дело правил D2, не Onesie.
	h = newEpHarness(onesieParams(ModeOn, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	h.down(recs(300, 280), epAt(650))
	h.advance(epAt(6000))
	for _, k := range h.kills() {
		if k.v.Kind == vOnesieCut {
			t.Fatalf("обрезаны заголовки: %+v", k)
		}
	}
	h.tr.End(false, false, epAt(6000))
	if s := h.tr.OnesieSummary(); !strings.Contains(s, "данных нет") || !strings.HasSuffix(s, "данных к сроку нет") {
		t.Fatal(s)
	}

	// Второй запрос до срока.
	h = newEpHarness(onesieParams(ModeOn, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	h.down(recs(16000), epAt(700))
	h.up(2000, epAt(1500))
	h.down(recs(16000), epAt(1700))
	h.advance(epAt(6000))
	for _, k := range h.kills() {
		if k.v.Kind == vOnesieCut {
			t.Fatalf("обрезан при втором запросе: %+v", k)
		}
	}
	h.tr.End(false, true, epAt(4650))
	if r := h.tr.OnesieResult(); r.WouldCut || r.Learn || r.Cut {
		t.Fatalf("второй запрос: %+v", r)
	}
	if s := h.tr.OnesieSummary(); !strings.Contains(s, "второй запрос 1000 мс") || !strings.HasSuffix(s, "второй запрос до срока") ||
		!strings.Contains(s, "↓15.6 КБ") {
		t.Fatal(s)
	}

	// Проснулся на 600 мс позже срока — не режем.
	tr := newEpisodeTracker(onesieParams(ModeOn, true), epT0)
	tr.Up(8500, epAt(500))
	tr.Down(recs(16000), epAt(700))
	if v, next := tr.Check(epAt(700), tcpView{}); v.Kind != vNone || !next.Equal(epAt(2500)) {
		t.Fatalf("срок: %+v %v", v, next)
	}
	if v, _ := tr.Check(epAt(3100), tcpView{}); v.Kind == vOnesieCut {
		t.Fatalf("обрыв с опозданием: %+v", v)
	}
	if tr.OnesieArmed() {
		t.Fatal("после срока всё ещё взведён")
	}
}

// Приложение закрыло раньше сервера после срока: «обрезал бы» без экономии;
// сброс сервером — конец сервером, но в стартовые не годится.
func TestOnesieAppClosedAndRST(t *testing.T) {
	h := newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	onesieStream(h, 2950, 0)
	h.tr.End(false, false, epAt(3500))
	r := h.tr.OnesieResult()
	if !r.WouldCut || r.SaveMs != -1 || r.Learn || r.SelfEnd {
		t.Fatalf("приложение: %+v", r)
	}
	if s := h.tr.OnesieSummary(); !strings.Contains(s, "закрыло приложение 3000 мс") || !strings.HasSuffix(s, "обрезал бы") {
		t.Fatal(s)
	}

	h = newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	onesieStream(h, 4450, 0)
	h.tr.End(true, false, epAt(4600))
	if r := h.tr.OnesieResult(); !r.WouldCut || r.SaveMs != 2100 || r.Learn {
		t.Fatalf("RST: %+v", r)
	}
	if s := h.tr.OnesieSummary(); !strings.Contains(s, "конец сервером 4100 мс (RST)") {
		t.Fatal(s)
	}
	// FIN без close_notify через 6 с — поздно для стартового узла.
	h = newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	onesieStream(h, 4450, 0)
	h.tr.End(false, true, epAt(6600))
	if r := h.tr.OnesieResult(); r.Learn || r.SaveMs != 4100 {
		t.Fatalf("FIN: %+v", r)
	}
}

// Запись длины 19 посреди ответа (за ней данные) — не конец.
func TestOnesieCloseRecMidStream(t *testing.T) {
	h := newEpHarness(onesieParams(ModeOn, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	h.down(recs(16000, onesieCloseRec), epAt(700))
	h.down(recs(16000), epAt(900))
	h.down(recs(16000), epAt(2400))
	h.advance(epAt(2600))
	if ks := h.kills(); len(ks) != 1 || ks[0].v.Kind != vOnesieCut {
		t.Fatalf("обрывы %+v", ks)
	}
}

// Память стартовых узлов: не больше onesieHostsPerNet на сеть (вытесняется
// давно не встречавшийся), сети раздельно, сверх onesieNetsMax — очистка.
func TestOnesieHostsBounds(t *testing.T) {
	var h onesieHosts
	at := func(n int) time.Time { return epAt(n * 1000) }
	if h.known("wifi", "rr3---sn-a.googlevideo.com", at(0)) || h.learn("wifi", "", at(0)) {
		t.Fatal("пустая память")
	}
	for i := range onesieHostsPerNet {
		if !h.learn("wifi", fmt.Sprintf("rr%d---sn-a.googlevideo.com", i), at(i)) {
			t.Fatalf("узел %d не новый", i)
		}
	}
	if h.learn("wifi", "rr3---sn-a.googlevideo.com", at(100)) {
		t.Fatal("повтор — не новый")
	}
	// rr0 встречен (known обновляет время) — вытеснится rr1.
	if !h.known("wifi", "rr0---sn-a.googlevideo.com", at(101)) {
		t.Fatal("rr0 забыт")
	}
	h.learn("wifi", "rr99---sn-a.googlevideo.com", at(102))
	if h.count("wifi") != onesieHostsPerNet {
		t.Fatalf("узлов %d", h.count("wifi"))
	}
	if h.known("wifi", "rr1---sn-a.googlevideo.com", at(103)) || !h.known("wifi", "rr0---sn-a.googlevideo.com", at(103)) ||
		!h.known("wifi", "rr99---sn-a.googlevideo.com", at(103)) {
		t.Fatal("вытеснен не самый давний")
	}
	if h.known("tele2", "rr0---sn-a.googlevideo.com", at(104)) {
		t.Fatal("узел чужой сети")
	}
	for i := range onesieNetsMax - 1 {
		h.learn(fmt.Sprintf("net%d", i), "rr4---sn-b.googlevideo.com", at(200))
	}
	if !h.known("wifi", "rr0---sn-a.googlevideo.com", at(201)) {
		t.Fatal("очищено раньше предела")
	}
	h.learn("one-more", "rr4---sn-b.googlevideo.com", at(202))
	if h.known("wifi", "rr0---sn-a.googlevideo.com", at(203)) || !h.known("one-more", "rr4---sn-b.googlevideo.com", at(203)) {
		t.Fatal("сверх предела сетей память не очищена")
	}
}

// onesieGated — параметры с памятью узлов h (сеть wifi, узел rr3).
func onesieGated(m Mode, lifetime bool, hosts *onesieHosts) epParams {
	p := onesieParams(m, lifetime)
	p.OnesieKnown = true
	p.OnesieGate = func(at time.Time) (time.Time, time.Time) {
		return hosts.cand("wifi", "rr3---sn-a.googlevideo.com", at)
	}
	return p
}

// onesieStreamAt — onesieStream со сдвигом всех времён на off мс.
func onesieStreamAt(h *epHarness, off, lastAt, closeAt int) {
	h.down(recs(90, 4000, 300), epAt(off+20))
	h.up(80, epAt(off+60))
	h.down(recs(250), epAt(off+80))
	h.up(8500, epAt(off+500))
	for at := 700; at <= lastAt; at += 250 {
		h.down(recs(16000), epAt(off+at))
	}
	if closeAt > 0 {
		h.down(tlsRec(onesieCloseRec), epAt(off+closeAt))
	}
}

// Режется старт, а не узел: второй кандидат к узлу ближе onesieStartGap (запрос
// после Onesie или соединение разом) — не режем ни в on, ни в тени.
func TestOnesieOnlyFirstOnHost(t *testing.T) {
	for _, m := range []Mode{ModeOn, ModeObserve} {
		var hosts onesieHosts
		a := newEpHarness(onesieGated(m, true, &hosts), tcpHealthy(epAt(500)))
		onesieStream(a, 4450, 4650)
		a.advance(epAt(4700))
		a.tr.End(false, true, epAt(4700))
		// Следующий запрос к узлу на новом соединении через 4,5 с.
		b := newEpHarness(onesieGated(m, true, &hosts), tcpHealthy(epAt(5000)))
		onesieStreamAt(b, 4500, 6000, 0)
		b.advance(epAt(12000))
		for _, k := range b.kills() {
			if k.v.Kind == vOnesieCut {
				t.Fatalf("%v: обрезан не первый на узле: %+v", m, k)
			}
		}
		b.tr.End(false, false, epAt(12000))
		r := b.tr.OnesieResult()
		if r.WouldCut || r.Cut || !r.Spared || !r.Repeat || r.AfterCut || r.SaveMs != -1 {
			t.Fatalf("%v: %+v", m, r)
		}
		s := b.tr.OnesieSummary()
		if !strings.Contains(s, "прошлый кандидат к узлу 4500 мс назад") ||
			!strings.HasSuffix(s, "срок 2000 мс: обрезал бы, но не режем: не первый на узле") {
			t.Fatalf("%v: %s", m, s)
		}
		// Через onesieStartGap — снова старт.
		c := newEpHarness(onesieGated(m, true, &hosts), tcpHealthy(epAt(20000)))
		onesieStreamAt(c, 19500, 23950, 24150)
		c.advance(epAt(24200))
		cut := len(c.kills()) == 1 && c.kills()[0].v.Kind == vOnesieCut
		if cut != (m == ModeOn) {
			t.Fatalf("%v: старт через 15 с: %+v", m, c.kills())
		}
	}
}

// Повтор приложения после обрыва не режется ещё раз (onesieRetryWin); счётчик
// повторов — для ABBA.
func TestOnesieRetryAfterCut(t *testing.T) {
	var hosts onesieHosts
	a := newEpHarness(onesieGated(ModeOn, true, &hosts), tcpHealthy(epAt(500)))
	onesieStream(a, 4450, 4650)
	if ks := a.kills(); len(ks) != 1 || ks[0].v.Kind != vOnesieCut {
		t.Fatalf("первый: %+v", ks)
	}
	hosts.cutNote("wifi", "rr3---sn-a.googlevideo.com", epAt(2500)) // как Tunnel.onesieCut
	a.tr.End(true, false, epAt(2510))
	// Повтор через 12 с после запроса (за onesieStartGap, но ближе onesieRetryWin к обрыву).
	b := newEpHarness(onesieGated(ModeOn, true, &hosts), tcpHealthy(epAt(13000)))
	onesieStreamAt(b, 12000, 16450, 16650)
	if ks := b.kills(); len(ks) != 0 {
		t.Fatalf("повтор обрезан: %+v", ks)
	}
	if b.tr.OnesieArmed() {
		t.Fatal("повтор взведён")
	}
	b.tr.End(false, true, epAt(16700))
	r := b.tr.OnesieResult()
	if !r.AfterCut || r.Repeat || !r.Spared || r.Cut || r.WouldCut {
		t.Fatalf("повтор: %+v", r)
	}
	if s := b.tr.OnesieSummary(); !strings.Contains(s, "обрыв на узле 10000 мс назад") ||
		!strings.HasSuffix(s, "обрезал бы, но не режем: повтор после обрыва") {
		t.Fatal(s)
	}
	// Позже onesieRetryWin — снова режем.
	c := newEpHarness(onesieGated(ModeOn, true, &hosts), tcpHealthy(epAt(40000)))
	onesieStreamAt(c, 40000, 44450, 44650)
	if ks := c.kills(); len(ks) != 1 || ks[0].v.Kind != vOnesieCut {
		t.Fatalf("через 40 с: %+v", ks)
	}
}

// Запрос вне 8–11 КиБ — кандидат (профиль), но не режется.
func TestOnesieCutSizeWindow(t *testing.T) {
	for _, up := range []int{7000, 12000} {
		h := newEpHarness(onesieParams(ModeOn, true), tcpHealthy(epAt(500)))
		handshake(h)
		h.up(up, epAt(500))
		for at := 700; at <= 4450; at += 250 {
			h.down(recs(16000), epAt(at))
		}
		if ks := h.kills(); len(ks) != 0 {
			t.Fatalf("%d: обрезан %+v", up, ks)
		}
		h.tr.End(false, false, epAt(5000))
		if r := h.tr.OnesieResult(); !r.Cand || !r.Spared || r.WouldCut {
			t.Fatalf("%d: %+v", up, r)
		}
		if s := h.tr.OnesieSummary(); !strings.HasSuffix(s, "не режем: запрос вне 8–11 КиБ") {
			t.Fatal(s)
		}
	}
}

// Время FIN — чтение EOF сервера, а не итог соединения (relay ждёт приложение
// после FIN); FIN до срока снимает обрыв.
func TestOnesieFINTime(t *testing.T) {
	h := newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	onesieStream(h, 2450, 0)
	h.tr.EOF(true, epAt(2950))
	h.tr.End(false, true, epAt(6000))
	r := h.tr.OnesieResult()
	if !r.WouldCut || r.SaveMs != 450 || r.Learn {
		t.Fatalf("FIN: %+v", r)
	}
	if s := h.tr.OnesieSummary(); !strings.Contains(s, "конец сервером 2450 мс (FIN)") || !strings.HasSuffix(s, "экономия 450 мс") {
		t.Fatal(s)
	}
	// Приложение закрыло первым: время — его EOF.
	h = newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	onesieStream(h, 2950, 0)
	h.tr.EOF(false, epAt(3100))
	h.tr.End(false, false, epAt(9000))
	if s := h.tr.OnesieSummary(); !strings.Contains(s, "закрыло приложение 2600 мс") {
		t.Fatal(s)
	}
	// Режим on: FIN без close_notify до срока — не режем.
	for _, lifetime := range []bool{false, true} {
		h = newEpHarness(onesieParams(ModeOn, lifetime), tcpHealthy(epAt(500)))
		onesieStream(h, 1950, 0)
		h.tr.EOF(true, epAt(2000))
		h.advance(epAt(6000))
		if ks := h.kills(); len(ks) != 0 {
			t.Fatalf("lifetime=%v: обрыв после FIN: %+v", lifetime, ks)
		}
		h.tr.End(false, true, epAt(6000))
		if r := h.tr.OnesieResult(); !r.SelfEnd || r.WouldCut || r.Cut {
			t.Fatalf("lifetime=%v: %+v", lifetime, r)
		}
	}
	// Конец сервером позже onesieSaveMax — экономия не считается.
	h = newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	onesieStream(h, 4450, 0)
	h.tr.EOF(true, epAt(11000))
	h.tr.End(false, true, epAt(11000))
	if r := h.tr.OnesieResult(); !r.WouldCut || r.SaveMs != -1 {
		t.Fatalf("поздний FIN: %+v", r)
	}
}

// Малый второй запрос (HPACK, 300–1023 Б) после начала данных — второй запрос:
// не режем; WINDOW_UPDATE и прочая мелочь — нет.
func TestOnesieSmallSecondRequest(t *testing.T) {
	h := newEpHarness(onesieParams(ModeOn, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	h.down(recs(16000), epAt(700))
	h.up(400, epAt(900))
	for at := 950; at <= 3000; at += 250 {
		h.down(recs(16000), epAt(at))
	}
	h.advance(epAt(4000))
	if ks := h.kills(); len(ks) != 0 {
		t.Fatalf("обрезан при малом втором запросе: %+v", ks)
	}
	h.tr.End(false, false, epAt(4000))
	if s := h.tr.OnesieSummary(); !strings.Contains(s, "второй запрос 400 мс") || !strings.HasSuffix(s, "второй запрос до срока") {
		t.Fatal(s)
	}
	// Мелочь вверх (13 Б WINDOW_UPDATE, 50 Б) — не запрос.
	h = newEpHarness(onesieParams(ModeOn, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	h.down(recs(16000), epAt(700))
	h.up(13, epAt(900))
	h.down(recs(16000), epAt(950))
	h.up(50, epAt(1100))
	for at := 1200; at <= 3000; at += 250 {
		h.down(recs(16000), epAt(at))
	}
	if ks := h.kills(); len(ks) != 1 || ks[0].v.Kind != vOnesieCut {
		t.Fatalf("мелочь вверх: %+v", ks)
	}
}

// Кандидат — только первый запрос свежего соединения; ожидание кандидата
// (запрос ещё идёт) не держит сторожа.
func TestOnesieFreshOnly(t *testing.T) {
	// Малый всплеск до запроса.
	h := newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(500, epAt(200))
	h.down(recs(100), epAt(300))
	h.up(8500, epAt(500))
	h.down(recs(16000), epAt(700))
	h.tr.End(false, false, epAt(5000))
	if r := h.tr.OnesieResult(); r.Cand {
		t.Fatalf("после малого всплеска: %+v", r)
	}
	// №1 позже epIdleMax.
	h = newEpHarness(onesieParams(ModeObserve, true), tcpHealthy(epAt(500)))
	handshake(h)
	at := int((epIdleMax + time.Second) / time.Millisecond)
	h.up(8500, epAt(at))
	h.down(recs(16000), epAt(at+200))
	h.tr.End(false, false, epAt(at+5000))
	if r := h.tr.OnesieResult(); r.Cand {
		t.Fatalf("поздний №1: %+v", r)
	}
	// Ожидание (байтов вниз ещё нет) — не взведён.
	tr := newEpisodeTracker(onesieParams(ModeOn, false), epT0)
	tr.Up(8500, epAt(500))
	if tr.OnesieArmed() {
		t.Fatal("взведён до первого байта вниз")
	}
	tr.Down(recs(16000), epAt(700))
	if !tr.OnesieArmed() {
		t.Fatal("кандидат не взведён")
	}
}

// Запись длины 19 в конце куска без FIN — срок не снимает: данные после неё
// режутся в срок (и без Lifetime сторож не выходит).
func TestOnesieFalseCloseNoLifetime(t *testing.T) {
	p := onesieParams(ModeOn, false)
	p.ConfirmNeed = 64 << 10
	h := newEpHarness(p, tcpHealthy(epAt(500)))
	handshake(h)
	h.up(8500, epAt(500))
	h.down(recs(16000), epAt(700))
	h.down(recs(16000, 16000, 16000, 16000, onesieCloseRec), epAt(900)) // подтверждение здесь
	if !h.confirmed || h.stopped {
		t.Fatalf("confirmed=%v stopped=%v", h.confirmed, h.stopped)
	}
	h.down(recs(16000), epAt(1500))
	h.advance(epAt(3000))
	if ks := h.kills(); len(ks) != 1 || ks[0].v.Kind != vOnesieCut || !ks[0].at.Equal(epAt(2500)) {
		t.Fatalf("обрывы %+v", ks)
	}
	// close_notify последней записью к сроку — не режем.
	h = newEpHarness(onesieParams(ModeOn, true), tcpHealthy(epAt(500)))
	onesieStream(h, 2200, 2400)
	h.advance(epAt(3000))
	if ks := h.kills(); len(ks) != 0 {
		t.Fatalf("обрезан закрывающийся: %+v", ks)
	}
}

// Память недавних кандидатов и обрывов: прошлые времена, предел записей.
func TestOnesieHostsRecent(t *testing.T) {
	var h onesieHosts
	if c, k := h.cand("wifi", "a", epAt(0)); !c.IsZero() || !k.IsZero() {
		t.Fatal("пусто")
	}
	h.cutNote("wifi", "a", epAt(2000))
	if c, k := h.cand("wifi", "a", epAt(5000)); !c.Equal(epAt(0)) || !k.Equal(epAt(2000)) {
		t.Fatalf("прошлые %v %v", c, k)
	}
	// Кандидат с более ранним запросом не сдвигает время назад.
	h.cand("wifi", "a", epAt(4000))
	if c, _ := h.cand("wifi", "a", epAt(6000)); !c.Equal(epAt(5000)) {
		t.Fatalf("время сдвинуто назад: %v", c)
	}
	if c, _ := h.cand("tele2", "a", epAt(6000)); !c.IsZero() {
		t.Fatal("чужая сеть")
	}
	// Предел: сверх — выбрасываются старше onesieRetryWin, затем всё.
	var r onesieHosts
	for i := range onesieRecentMax {
		r.cand("wifi", fmt.Sprintf("n%d", i), epAt(0))
	}
	if len(r.recent) != onesieRecentMax {
		t.Fatalf("записей %d", len(r.recent))
	}
	late := epAt(0).Add(onesieRetryWin)
	r.cand("wifi", "fresh", late)
	if len(r.recent) != 1 {
		t.Fatalf("после очистки старых %d", len(r.recent))
	}
	for i := range onesieRecentMax - 1 {
		r.cutNote("wifi", fmt.Sprintf("c%d", i), late)
	}
	r.cand("wifi", "one-more", late)
	if len(r.recent) != 1 {
		t.Fatalf("сверх предела свежих %d", len(r.recent))
	}
}
