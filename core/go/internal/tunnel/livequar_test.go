package tunnel

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"dev.zvpn/core/internal/nodehealth"
)

// fakeLive — подставной узел соединения: уровень задан, предел RST — общий
// liveKillLimiter (как у туннеля).
type fakeLive struct {
	n     liveNode
	calls int
	lim   *liveKillLimiter
	key   nodehealth.Key
}

func (f *fakeLive) State() liveNode { f.calls++; return f.n }
func (f *fakeLive) TakeKill(now time.Time) bool {
	return f.lim.take(f.key, now, liveKillGap)
}

func newFakeLive(c liveClass, desc string) *fakeLive {
	return &fakeLive{n: liveNode{Class: c, Desc: desc}, lim: &liveKillLimiter{},
		key: nodehealth.Key{Net: "wifi:test", IP: netip.MustParseAddr("192.0.2.7")}}
}

func liveParams(m Mode, f *fakeLive) epParams {
	p := videoParams()
	p.Lifetime = true // Episodes: observe
	p.LiveQuar = m
	if f != nil {
		p.Nodes = f
	}
	return p
}

// liveSecond — №1 с ответом и подтверждением (окно №1 закрыто), затем №2 в 5 с.
func liveSecond(h *epHarness) {
	h.up(4100, epAt(300))
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	h.up(3500, epAt(5000))
}

// observe: №2 к узлу в карантине — тень на открытии запроса, данных нет — D2
// (1,2 с) делает её верной; экономия — ожидание до вердикта. Поведение сторожа
// то же, что без карантина открытого соединения.
func TestLiveQuarShadowRight(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин, осталось 25s")
	h := newEpHarness(liveParams(ModeObserve, f), tcpHealthy(epAt(300)))
	liveSecond(h)
	if len(h.live) != 1 || h.live[0].v.Act != actShadow || h.live[0].v.Pos != 2 || !h.live[0].at.Equal(epAt(5000)) {
		t.Fatalf("тень на открытии №2: %+v", h.live)
	}
	if d := h.live[0].v.Detail; !strings.Contains(d, "(узел карантин, осталось 25s): запрос 3.4 КБ, соединению 5.0 с") {
		t.Fatal(d)
	}
	h.advance(epAt(9000))
	if len(h.verdicts) != 1 || h.verdicts[0].v.Kind != vD2None || h.verdicts[0].v.Act != actShadow || h.stopped {
		t.Fatalf("%+v", h.verdicts)
	}
	c := h.tr.TakeLive()
	if c != (liveCounts{Seen: 1, QuarRight: 1, SaveMsSum: 1200, SaveN: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №2 карантин верно 1200 мс" {
		t.Fatal(s)
	}
	// Данные всё же пришли после вердикта — отметка «позже», исход не меняется.
	h.down(recs(16000), epAt(6700))
	if c := h.tr.TakeLive(); c != (liveCounts{LateData: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №2 карантин верно 1200 мс (данные позже, 1700 мс)" {
		t.Fatal(s)
	}

	// Тот же сценарий без карантина открытого соединения — те же вердикты и сроки.
	h0 := newEpHarness(liveParams(ModeObserve, nil), tcpHealthy(epAt(300)))
	liveSecond(h0)
	h0.advance(epAt(9000))
	h0.down(recs(16000), epAt(6700))
	if !reflect.DeepEqual(h0.verdicts, h.verdicts) || !reflect.DeepEqual(h0.served, h.served) || h0.stopped != h.stopped {
		t.Fatalf("observe меняет поведение:\n%+v\n%+v", h0.verdicts, h.verdicts)
	}
	if h0.tr.LiveSummary() != "" || len(h0.live) != 0 {
		t.Fatal("без узлов — без кандидатов")
	}
}

// Данные на запрос пришли — тень ошиблась; ожидание — до первых данных.
func TestLiveQuarShadowWrong(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин")
	h := newEpHarness(liveParams(ModeObserve, f), tcpHealthy(epAt(300)))
	liveSecond(h)
	h.down(recs(19, 16000), epAt(5240))
	h.advance(epAt(9000))
	if c := h.tr.TakeLive(); c != (liveCounts{Seen: 1, QuarWrong: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №2 карантин ошибка данные 240 мс" {
		t.Fatal(s)
	}
	if len(h.verdicts) != 0 {
		t.Fatalf("%+v", h.verdicts)
	}
}

// Подозрение — отдельные счётчики, без экономии; в режиме on — только тень.
func TestLiveQuarSuspect(t *testing.T) {
	for _, m := range []Mode{ModeObserve, ModeOn} {
		f := newFakeLive(lqSuspect, "подозрение, осталось 20s")
		h := newEpHarness(liveParams(m, f), tcpHealthy(epAt(300)))
		liveSecond(h)
		if len(h.live) != 1 || h.live[0].v.Act != actShadow || h.stopped {
			t.Fatalf("%v: %+v", m, h.live)
		}
		h.advance(epAt(9000))
		h.up(3500, epAt(20000)) // №3: ответ за 300 мс
		h.down(recs(16000), epAt(20300))
		if c := h.tr.TakeLive(); c != (liveCounts{Seen: 2, SuspRight: 1, SuspWrong: 1}) {
			t.Fatalf("%v: %+v", m, c)
		}
		if s := h.tr.LiveSummary(); s != "карантин-тень: №2 подозрение верно 1200 мс, №3 подозрение ошибка данные 300 мс" {
			t.Fatalf("%v: %s", m, s)
		}
		if len(h.kills()) != 0 {
			t.Fatalf("%v: %+v", m, h.verdicts)
		}
	}
}

// Здоров и испытание — не кандидаты, но в знаменателе; исключение — не судится.
func TestLiveQuarNotCandidate(t *testing.T) {
	for _, tc := range []struct {
		c    liveClass
		want liveCounts
	}{
		{lqHealthy, liveCounts{ReqHealthy: 1}},
		{lqProbation, liveCounts{ReqProbation: 1}},
		{lqSkip, liveCounts{}},
	} {
		f := newFakeLive(tc.c, "")
		h := newEpHarness(liveParams(ModeOn, f), tcpHealthy(epAt(300)))
		liveSecond(h)
		h.advance(epAt(9000))
		if f.calls != 1 || len(h.live) != 0 || len(h.kills()) != 0 {
			t.Fatalf("%v: вызовов %d, %+v %+v", tc.c, f.calls, h.live, h.verdicts)
		}
		if c := h.tr.TakeLive(); c != tc.want {
			t.Fatalf("%v: %+v", tc.c, c)
		}
		if s := h.tr.LiveSummary(); s != "" {
			t.Fatal(s)
		}
	}
}

// Первый запрос свежего соединения (моложе 1 с) — не кандидат: уровень узла не
// спрашивается. №1 заранее открытого соединения (запрос через 2 с) — кандидат;
// D2 по №1 — RST сторожа, исход «верно (RST)».
func TestLiveQuarFirstRequest(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин")
	h := newEpHarness(liveParams(ModeObserve, f), tcpHealthy(epAt(300)))
	h.up(4100, epAt(300))
	h.advance(epAt(5000))
	if f.calls != 0 || len(h.live) != 0 {
		t.Fatalf("свежий №1: вызовов %d, %+v", f.calls, h.live)
	}
	f = newFakeLive(lqQuar, "карантин")
	h = newEpHarness(liveParams(ModeObserve, f), tcpHealthy(epAt(2000)))
	h.up(4100, epAt(2000))
	if f.calls != 1 || len(h.live) != 1 || h.live[0].v.Pos != 1 {
		t.Fatalf("простоявший №1: %+v", h.live)
	}
	h.advance(epAt(9000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD2None || !k[0].at.Equal(epAt(3500)) {
		t.Fatalf("%+v", h.verdicts)
	}
	if c := h.tr.TakeLive(); c != (liveCounts{Seen: 1, QuarRight: 1, SaveMsSum: 1500, SaveN: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №1 карантин верно 1500 мс (RST)" {
		t.Fatal(s)
	}
}

// on: запрос к узлу в карантине — RST сразу на открытии; не чаще раза в 2 с
// на узел (дальше — тень с пометкой); защита узла (Hold) — тоже тень.
func TestLiveQuarOnKills(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин, осталось 25s")
	h := newEpHarness(liveParams(ModeOn, f), tcpHealthy(epAt(300)))
	liveSecond(h)
	if len(h.live) != 1 || h.live[0].v.Act != actKill || h.live[0].v.Kind != vLiveQuar || !h.live[0].at.Equal(epAt(5000)) || !h.stopped {
		t.Fatalf("%+v", h.live)
	}
	if !h.tr.Done() || len(h.verdicts) != 0 {
		t.Fatalf("после RST трекер молчит: %+v", h.verdicts)
	}
	if v := h.tr.End(false, false, epAt(5100)); v.Kind != vNone {
		t.Fatalf("итог после RST: %+v", v)
	}
	if s := h.tr.Summary(); !strings.Contains(s, "убит на №2 карантин открытого соединения") {
		t.Fatal(s)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №2 карантин RST" {
		t.Fatal(s)
	}
	if c := h.tr.TakeLive(); c != (liveCounts{Seen: 1, Killed: 1}) {
		t.Fatalf("%+v", c)
	}
	// Второе соединение к тому же узлу через 1 с — предел: тень, исход судится.
	h2 := newEpHarness(liveParams(ModeOn, f), tcpHealthy(epAt(300)))
	h2.up(4100, epAt(300))
	h2.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	h2.up(3500, epAt(6000))
	if len(h2.live) != 1 || h2.live[0].v.Act != actShadow || !strings.HasSuffix(h2.live[0].v.Detail, "; не рвём: предел RST узла") {
		t.Fatalf("%+v", h2.live)
	}
	h2.advance(epAt(9000))
	if c := h2.tr.TakeLive(); c != (liveCounts{Seen: 1, QuarRight: 1, SaveMsSum: 1200, SaveN: 1, Limited: 1}) {
		t.Fatalf("%+v", c)
	}
	// Через 2 с после прошлого RST — снова можно.
	h3 := newEpHarness(liveParams(ModeOn, f), tcpHealthy(epAt(300)))
	h3.up(4100, epAt(300))
	h3.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	h3.up(3500, epAt(7000))
	if len(h3.live) != 1 || h3.live[0].v.Act != actKill {
		t.Fatalf("%+v", h3.live)
	}
	// Защита узла (живой поток) — без RST.
	g := newFakeLive(lqQuar, "карантин")
	g.n.Hold = "живой поток"
	h4 := newEpHarness(liveParams(ModeOn, g), tcpHealthy(epAt(300)))
	liveSecond(h4)
	if len(h4.live) != 1 || h4.live[0].v.Act != actShadow || !strings.HasSuffix(h4.live[0].v.Detail, "; не рвём: живой поток") {
		t.Fatalf("%+v", h4.live)
	}
}

// Сервер закрыл соединение без данных — верно, ожидание до конца; закрыло
// приложение раньше срока D2 — неясно (ответ мог ещё прийти); 10 с без
// вердикта — проверка срока.
func TestLiveQuarEndAndWindow(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин")
	h := newEpHarness(liveParams(ModeObserve, f), tcpHealthy(epAt(300)))
	liveSecond(h)
	h.advance(epAt(5500))
	h.tr.End(false, true, epAt(5500))
	if c := h.tr.TakeLive(); c != (liveCounts{Seen: 1, QuarRight: 1, SaveMsSum: 500, SaveN: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №2 карантин верно 500 мс (конец)" {
		t.Fatal(s)
	}
	// Закрыло приложение через 80 мс после запроса — неясно, без экономии.
	h = newEpHarness(liveParams(ModeObserve, f), tcpHealthy(epAt(300)))
	liveSecond(h)
	if v := h.tr.End(false, false, epAt(5080)); v.Kind != vNone {
		t.Fatalf("%+v", v)
	}
	if c := h.tr.TakeLive(); c != (liveCounts{Seen: 1, QuarUnknown: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №2 карантин неясно 80 мс (закрыло приложение)" {
		t.Fatal(s)
	}
	// Срок 10 с: D2 далеко (d2Later больше окна) — исход по сроку, ожидание 10 с.
	p := liveParams(ModeObserve, f)
	p.D2Later = 15 * time.Second
	h = newEpHarness(p, tcpHealthy(epAt(300)))
	liveSecond(h)
	h.advance(epAt(16000))
	if c := h.tr.TakeLive(); c != (liveCounts{Seen: 1, QuarRight: 1, SaveMsSum: 10000, SaveN: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №2 карантин верно 10000 мс (10 с)" {
		t.Fatal(s)
	}
}

// Режим off — уровень узла не спрашивается.
func TestLiveQuarOff(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин")
	h := newEpHarness(liveParams(ModeOff, f), tcpHealthy(epAt(300)))
	liveSecond(h)
	h.advance(epAt(9000))
	if f.calls != 0 || len(h.live) != 0 || h.tr.TakeLive() != (liveCounts{}) {
		t.Fatalf("off: вызовов %d, %+v", f.calls, h.live)
	}
}

func TestClassifyLive(t *testing.T) {
	for _, tc := range []struct {
		v       nodehealth.NodeView
		chronic nodehealth.Mode
		class   liveClass
		desc    string
		hold    string
	}{
		{nodehealth.NodeView{}, nodehealth.Off, lqHealthy, "здоров", ""},
		{nodehealth.NodeView{Known: true, State: nodehealth.Quarantined, Left: 25400 * time.Millisecond}, nodehealth.Off, lqQuar, "карантин, осталось 25s", ""},
		{nodehealth.NodeView{Known: true, State: nodehealth.Quarantined, Exempt: true}, nodehealth.On, lqSkip, "в списке исключений", ""},
		{nodehealth.NodeView{Known: true, State: nodehealth.Quarantined, Breaker: true}, nodehealth.On, lqQuar, "карантин", "предохранитель сети"},
		{nodehealth.NodeView{Known: true, State: nodehealth.Quarantined, OverCap: true, Active: true}, nodehealth.On, lqQuar, "карантин", "сверх лимита сети"},
		{nodehealth.NodeView{Known: true, State: nodehealth.Chronic, Level: 2, Left: time.Hour}, nodehealth.On, lqQuar, "хронический, осталось 1h0m0s, L2", ""},
		{nodehealth.NodeView{Known: true, State: nodehealth.Chronic, Level: 2}, nodehealth.Off, lqProbation, "испытание", ""},
		{nodehealth.NodeView{Known: true, State: nodehealth.Suspect, Left: 3 * time.Second}, nodehealth.Off, lqSuspect, "подозрение, осталось 3s", ""},
		{nodehealth.NodeView{Known: true, State: nodehealth.Probation}, nodehealth.Off, lqProbation, "испытание", ""},
		{nodehealth.NodeView{Known: true, State: nodehealth.Healthy}, nodehealth.Off, lqHealthy, "здоров", ""},
	} {
		n := classifyLive(tc.v, nodehealth.On, tc.chronic, false)
		if n.Class != tc.class || n.Desc != tc.desc || n.Hold != tc.hold {
			t.Errorf("%+v: %+v", tc.v, n)
		}
	}
}

func TestLiveKillLimiter(t *testing.T) {
	var l liveKillLimiter
	a := nodehealth.Key{Net: "n", IP: netip.MustParseAddr("192.0.2.1")}
	b := nodehealth.Key{Net: "n", IP: netip.MustParseAddr("192.0.2.2")}
	if !l.take(a, epAt(0), liveKillGap) || l.take(a, epAt(1999), liveKillGap) || !l.take(b, epAt(1000), liveKillGap) ||
		!l.take(a, epAt(2000), liveKillGap) {
		t.Fatal("предел на узел")
	}
}

// Горячий путь: открытие эпизода по старому соединению, снимок уровня
// здорового узла (частый случай) и ответ — без аллокаций.
func TestLiveQuarHotPathAllocs(t *testing.T) {
	f := newFakeLive(lqHealthy, "здоров")
	tr := newEpisodeTracker(liveParams(ModeObserve, f), epT0)
	tr.Up(4100, epAt(300))
	tr.Down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	chunk := recs(16000)
	at := epAt(5000)
	n := testing.AllocsPerRun(100, func() {
		at = at.Add(5 * time.Second)
		tr.Up(3500, at)
		tr.LiveQuar(at) // снимок уровня — горутина сторожа
		tr.Down(chunk, at.Add(100*time.Millisecond))
		select {
		case <-tr.Wake():
		default:
		}
	})
	if n != 0 {
		t.Fatalf("аллокаций на эпизод: %v", n)
	}
	if c := tr.TakeLive(); c.ReqHealthy < 100 {
		t.Fatalf("%+v", c)
	}
}

// Режимы уровня узла и проба: карантин при watch.quarantine=observe,
// хронический при chronic=observe, соединение-проба — класс «карантин», но с
// Hold (режим on не рвёт, как Admit не отказывает).
func TestClassifyLiveModes(t *testing.T) {
	q := nodehealth.NodeView{Known: true, State: nodehealth.Quarantined, Active: true}
	ch := nodehealth.NodeView{Known: true, State: nodehealth.ChronicProbe, Level: 1}
	for _, tc := range []struct {
		v     nodehealth.NodeView
		q, c  nodehealth.Mode
		probe bool
		hold  string
	}{
		{q, nodehealth.On, nodehealth.Off, false, "живой поток"},
		{q, nodehealth.Observe, nodehealth.Off, false, "карантин узла в тени"},
		{q, nodehealth.On, nodehealth.Off, true, "проба узла"},
		{ch, nodehealth.On, nodehealth.On, false, ""},
		{ch, nodehealth.On, nodehealth.Observe, false, "хронический в тени"},
		{ch, nodehealth.Observe, nodehealth.On, false, ""},
		{ch, nodehealth.On, nodehealth.On, true, "проба узла"},
	} {
		n := classifyLive(tc.v, tc.q, tc.c, tc.probe)
		if n.Class != lqQuar || n.Hold != tc.hold {
			t.Errorf("%+v q=%v c=%v проба=%v: %+v", tc.v, tc.q, tc.c, tc.probe, n)
		}
	}
}

// Короткий ответ (1,5 КБ служебных записей через 100 мс) и вердикт D2 по
// сроку — не «верно»: неясно, без экономии. RST сторожа при заголовках — верно.
func TestLiveQuarShortReply(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин")
	h := newEpHarness(liveParams(ModeObserve, f), tcpHealthy(epAt(300)))
	liveSecond(h)
	h.down(recs(600, 900), epAt(5100))
	h.advance(epAt(9000))
	if c := h.tr.TakeLive(); c != (liveCounts{Seen: 1, QuarUnknown: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := h.tr.LiveSummary(); !strings.HasPrefix(s, "карантин-тень: №2 карантин неясно 1200 мс (короткий ответ 1.") {
		t.Fatal(s)
	}
	// №1 заранее открытого соединения: заголовки и тишина — RST сторожа (D2 №1).
	h = newEpHarness(liveParams(ModeObserve, f), tcpHealthy(epAt(2000)))
	h.up(4100, epAt(2000))
	h.down(recs(600), epAt(2100))
	h.advance(epAt(9000))
	if k := h.kills(); len(k) != 1 {
		t.Fatalf("%+v", h.verdicts)
	}
	if c := h.tr.TakeLive(); c.QuarRight != 1 || c.QuarUnknown != 0 {
		t.Fatalf("%+v", c)
	}
}

// Ответ начался до снимка уровня узла — не судится: ни строки, ни счёта.
func TestLiveQuarServedBeforePeek(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин")
	tr := newEpisodeTracker(liveParams(ModeOn, f), epT0)
	tr.Up(4100, epAt(300))
	tr.Down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	tr.Up(3500, epAt(5000))
	tr.Down(recs(16000), epAt(5050))
	if v := tr.LiveQuar(epAt(5060)); v.Kind != vNone || tr.Done() {
		t.Fatalf("%+v", v)
	}
	if c := tr.TakeLive(); c != (liveCounts{}) || tr.LiveSummary() != "" {
		t.Fatalf("%+v %q", c, tr.LiveSummary())
	}
}

// Кандидат, оказавшийся выгрузкой, — исход «неясно (выгрузка)»: Seen не висит
// без исхода; индекс исхода по умолчанию — -1 (не чужой res[0]).
func TestLiveQuarUpload(t *testing.T) {
	f := newFakeLive(lqQuar, "карантин")
	tr := newEpisodeTracker(liveParams(ModeObserve, f), epT0)
	tr.Up(4100, epAt(300))
	tr.Down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
	tr.Up(3500, epAt(5000))
	if tr.cur.lqIdx != -1 {
		t.Fatalf("lqIdx %d", tr.cur.lqIdx)
	}
	tr.LiveQuar(epAt(5000))
	tr.Up(epReqMax, epAt(5010)) // всплеск продолжился — выгрузка
	tr.End(false, false, epAt(5100))
	if c := tr.TakeLive(); c != (liveCounts{Seen: 1, QuarUnknown: 1}) {
		t.Fatalf("%+v", c)
	}
	if s := tr.LiveSummary(); s != "карантин-тень: №2 карантин неясно 100 мс (выгрузка)" {
		t.Fatal(s)
	}
}

// watch.liveQuarSuspect: в on подозрение получает RST, как карантин (строка —
// «(узел подозрение…)» с пометкой, в строке потока — «№2 подозрение RST»,
// счётчик KilledSusp); без флага или в observe — только тень; защита узла
// (Hold) — тень.
func TestLiveQuarSuspectKill(t *testing.T) {
	susp := func(m Mode, flag bool, hold string) *epHarness {
		f := newFakeLive(lqSuspect, "подозрение, осталось 20s")
		f.n.Hold = hold
		p := liveParams(m, f)
		p.LiveQuarSuspect = flag
		h := newEpHarness(p, tcpHealthy(epAt(300)))
		liveSecond(h)
		return h
	}
	h := susp(ModeOn, true, "")
	if len(h.live) != 1 || h.live[0].v.Act != actKill || h.live[0].v.Kind != vLiveQuar || !h.stopped || !h.tr.Done() {
		t.Fatalf("%+v", h.live)
	}
	if d := h.live[0].v.Detail; !strings.HasPrefix(d, "(узел подозрение, осталось 20s): ") ||
		!strings.HasSuffix(d, "; подозрение (liveQuarSuspect)") {
		t.Fatal(d)
	}
	if s := h.tr.LiveSummary(); s != "карантин-тень: №2 подозрение RST" {
		t.Fatal(s)
	}
	if c := h.tr.TakeLive(); c != (liveCounts{Seen: 1, Killed: 1, KilledSusp: 1}) {
		t.Fatalf("%+v", c)
	}
	for _, tc := range []struct {
		m    Mode
		flag bool
		hold string
	}{
		{ModeOn, false, ""},
		{ModeObserve, true, ""},
		{ModeOn, true, "карантин узла в тени"},
		{ModeOn, true, "живой поток"},
	} {
		h := susp(tc.m, tc.flag, tc.hold)
		if len(h.live) != 1 || h.live[0].v.Act != actShadow || h.stopped {
			t.Fatalf("%+v: %+v", tc, h.live)
		}
		if tc.hold != "" && !strings.HasSuffix(h.live[0].v.Detail, "; не рвём: "+tc.hold) {
			t.Fatalf("%+v: %s", tc, h.live[0].v.Detail)
		}
		h.advance(epAt(9000))
		want := liveCounts{Seen: 1, SuspRight: 1}
		if tc.hold != "" {
			want.Limited = 1
		}
		if c := h.tr.TakeLive(); c != want {
			t.Fatalf("%+v: %+v", tc, c)
		}
	}
	// Карантин узла с liveQuarSuspect — по-прежнему RST, без KilledSusp.
	f := newFakeLive(lqQuar, "карантин")
	p := liveParams(ModeOn, f)
	p.LiveQuarSuspect = true
	hq := newEpHarness(p, tcpHealthy(epAt(300)))
	liveSecond(hq)
	if c := hq.tr.TakeLive(); len(hq.live) != 1 || hq.live[0].v.Act != actKill || c != (liveCounts{Seen: 1, Killed: 1}) ||
		strings.Contains(hq.live[0].v.Detail, "liveQuarSuspect") {
		t.Fatalf("%+v %+v", hq.live, c)
	}
}

// Предел RST на узел общий для карантина и подозрения: узел перешёл из
// карантина в подозрение (или наоборот) — второй RST не раньше чем через 2 с.
func TestLiveQuarSuspectLimiterShared(t *testing.T) {
	lim := &liveKillLimiter{}
	run := func(c liveClass, at int) *epHarness {
		f := newFakeLive(c, c.String())
		f.lim = lim
		p := liveParams(ModeOn, f)
		p.LiveQuarSuspect = true
		h := newEpHarness(p, tcpHealthy(epAt(300)))
		h.up(4100, epAt(300))
		h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(500))
		h.up(3500, epAt(at))
		return h
	}
	if h := run(lqQuar, 5000); len(h.live) != 1 || h.live[0].v.Act != actKill {
		t.Fatalf("карантин: %+v", h.live)
	}
	h := run(lqSuspect, 6000)
	if len(h.live) != 1 || h.live[0].v.Act != actShadow || !strings.HasSuffix(h.live[0].v.Detail, "; не рвём: предел RST узла") {
		t.Fatalf("подозрение в пределе: %+v", h.live)
	}
	if h := run(lqSuspect, 7000); len(h.live) != 1 || h.live[0].v.Act != actKill {
		t.Fatalf("подозрение после предела: %+v", h.live)
	}
	if h := run(lqQuar, 8000); len(h.live) != 1 || h.live[0].v.Act != actShadow {
		t.Fatalf("карантин в пределе после подозрения: %+v", h.live)
	}
}

// У подозрения Hold — как у карантина: проба узла, карантин узла не on,
// сверх лимита, предохранитель, живой поток.
func TestClassifyLiveSuspectHold(t *testing.T) {
	s := nodehealth.NodeView{Known: true, State: nodehealth.Suspect}
	act := s
	act.Active = true
	brk := s
	brk.Breaker, brk.Active = true, true
	for _, tc := range []struct {
		v     nodehealth.NodeView
		q     nodehealth.Mode
		probe bool
		hold  string
	}{
		{s, nodehealth.On, false, ""},
		{s, nodehealth.Observe, false, "карантин узла в тени"},
		{s, nodehealth.Off, false, "карантин узла в тени"},
		{s, nodehealth.On, true, "проба узла"},
		{act, nodehealth.On, false, "живой поток"},
		{brk, nodehealth.On, false, "предохранитель сети"},
	} {
		n := classifyLive(tc.v, tc.q, nodehealth.On, tc.probe)
		if n.Class != lqSuspect || n.Hold != tc.hold {
			t.Errorf("%+v q=%v probe=%v: %+v", tc.v, tc.q, tc.probe, n)
		}
	}
}
