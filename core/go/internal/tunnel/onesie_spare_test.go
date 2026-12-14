package tunnel

import (
	"strings"
	"testing"
)

// spareParams — строгое видео, быстрый D2-заголовки и поздние эпизоды в режиме
// on (чтобы было что «не рвать»), Onesie не рвём — по spare.
func spareParams(spare, lifetime bool) epParams {
	p := videoParams()
	p.Lifetime, p.Episodes, p.HeadersKill, p.OnesieSpare = lifetime, ModeOn, ModeOn, spare
	return p
}

// Кандидат Onesie (9 КиБ первым запросом), только служебные записи, тишина:
// off — RST быстрым D2-заголовки; on — тень (Spared) и быстрого, и D2 по сроку,
// RST нет. Конец соединения сервером — итог по №1 как прежде.
func TestOnesieSpareHeadersOnly(t *testing.T) {
	for _, lifetime := range []bool{false, true} {
		for _, spare := range []bool{false, true} {
			h := newEpHarness(spareParams(spare, lifetime), tcpHealthy(epAt(500)))
			handshake(h)
			h.up(9000, epAt(500))
			for i, l := range []int{19, 20, 28, 19} {
				h.down(tlsRec(l), epAt(600+i*20))
			}
			h.advance(epAt(10000))
			if !spare {
				if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD2Hdr || !k[0].v.Fast || k[0].v.Spared ||
					!k[0].at.Equal(epAt(1700)) {
					t.Fatalf("lifetime=%v off: RST быстрым D2-заголовки в 1,2 с: %+v", lifetime, h.verdicts)
				}
				continue
			}
			if len(h.kills()) != 0 || h.stopped {
				t.Fatalf("lifetime=%v on: RST по Onesie: %+v", lifetime, h.verdicts)
			}
			if len(h.verdicts) != 2 {
				t.Fatalf("lifetime=%v on: %+v", lifetime, h.verdicts)
			}
			fast, d2 := h.verdicts[0], h.verdicts[1]
			if fast.v.Kind != vD2Hdr || fast.v.Act != actShadow || !fast.v.Spared || !fast.v.Fast || fast.v.Pos != 1 ||
				!fast.at.Equal(epAt(1700)) {
				t.Fatalf("lifetime=%v on: быстрый — тень: %+v", lifetime, fast)
			}
			if d2.v.Kind != vD2Hdr || d2.v.Act != actShadow || !d2.v.Spared || d2.v.Fast || !d2.at.Equal(epAt(2000)) {
				t.Fatalf("lifetime=%v on: D2 по сроку — тень: %+v", lifetime, d2)
			}
			if s := h.tr.Summary(); !strings.Contains(s, "тень 2") || !strings.Contains(s, "Onesie не рвём 2") ||
				strings.Contains(s, "убит") {
				t.Fatalf("lifetime=%v: %s", lifetime, s)
			}
			// Сервер закрыл сам без данных — итог по №1, как без опыта (смерть учитывает afterBypass).
			if v := h.tr.End(false, true, epAt(9000)); v.Kind != vD2Hdr || v.Act != actKill || v.Pos != 1 {
				t.Fatalf("lifetime=%v: итог %+v", lifetime, v)
			}
			// Пощажённые вердикты не смешиваются с точностью теней observe.
			r, w := h.tr.TakeShadow()
			hr, hw := h.tr.TakeHdrShadow()
			if r+w+hr+hw != 0 || h.tr.SpareOutcome() != spareSilent ||
				!strings.Contains(h.tr.Summary(), "Onesie не рвём 2 — данных нет") {
				t.Fatalf("lifetime=%v: точность %d/%d %d/%d, исход %d, %s", lifetime, r, w, hr, hw, h.tr.SpareOutcome(), h.tr.Summary())
			}
		}
	}
}

// D1 (без единого байта вниз) и D2-пусто по Onesie — тень; данные после тени —
// Served. Точность пощажённых — не в EpShadow* (там тени режима observe), а в
// исходе SpareOutcome: данные пошли / данных нет.
func TestOnesieSpareD1D2None(t *testing.T) {
	h := newEpHarness(spareParams(true, true), tcpDead(epAt(750), ms(200)))
	handshake(h)
	h.up(9000, epAt(500))
	h.advance(epAt(10000))
	if len(h.kills()) != 0 || len(h.verdicts) != 1 || h.verdicts[0].v.Kind != vD1 || !h.verdicts[0].v.Spared ||
		h.verdicts[0].v.Act != actShadow || !h.verdicts[0].at.Equal(epAt(800)) {
		t.Fatalf("D1: %+v", h.verdicts)
	}
	h = newEpHarness(spareParams(true, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(9000, epAt(500))
	h.advance(epAt(3000))
	if len(h.kills()) != 0 || len(h.verdicts) != 1 || h.verdicts[0].v.Kind != vD2None || !h.verdicts[0].v.Spared ||
		!h.verdicts[0].at.Equal(epAt(2000)) {
		t.Fatalf("D2-пусто: %+v", h.verdicts)
	}
	h.down(recs(16000), epAt(4000)) // ответ всё же пришёл
	if len(h.served) != 1 || h.served[0].Pos != 1 {
		t.Fatalf("served %+v", h.served)
	}
	if right, wrong := h.tr.TakeShadow(); right != 0 || wrong != 0 {
		t.Fatalf("пощажённый Onesie в точности тени %d/%d", right, wrong)
	}
	h.tr.End(false, true, epAt(9000))
	if o := h.tr.SpareOutcome(); o != spareServed {
		t.Fatalf("исход %d", o)
	}
	if s := h.tr.Summary(); !strings.Contains(s, "Onesie не рвём 1 — данные пошли") {
		t.Fatal(s)
	}
}

// Не кандидаты — рвутся и при on: первый запрос SABR 3,7 КиБ, запрос 12 КиБ,
// не первый запрос свежего соединения (до него малый всплеск), не узел видео.
func TestOnesieSpareNotCandidate(t *testing.T) {
	cases := map[string]func(h *epHarness){
		"SABR 3,7 КиБ": func(h *epHarness) { h.up(3800, epAt(500)) },
		"12 КиБ":       func(h *epHarness) { h.up(12<<10, epAt(500)) },
		"не первый": func(h *epHarness) {
			h.up(600, epAt(200))
			h.down(recs(300), epAt(300))
			h.up(9000, epAt(500))
		},
	}
	for name, req := range cases {
		h := newEpHarness(spareParams(true, true), tcpHealthy(epAt(500)))
		handshake(h)
		req(h)
		h.advance(epAt(10000))
		if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD2None || k[0].v.Spared || k[0].v.Pos != 1 {
			t.Fatalf("%s: %+v", name, h.verdicts)
		}
	}
	p := spareParams(true, true)
	p.Strict = false
	h := newEpHarness(p, tcpHealthy(epAt(500)))
	h.up(9000, epAt(500))
	h.advance(epAt(10000))
	if k := h.kills(); len(k) != 1 || k[0].v.Spared {
		t.Fatalf("не видео: %+v", h.verdicts)
	}
}

// №2 на том же соединении рвётся как прежде: и после тени по Onesie (в окне №1
// без подтверждения — новый эпизод открывается), и после обычного ответа Onesie.
func TestOnesieSpareLaterStillKilled(t *testing.T) {
	h := newEpHarness(spareParams(true, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(9000, epAt(500))
	h.advance(epAt(3000))
	if len(h.verdicts) != 1 || !h.verdicts[0].v.Spared || h.stopped {
		t.Fatalf("№1: %+v", h.verdicts)
	}
	h.tcp = tcpHealthy(epAt(4000))
	h.up(3500, epAt(4000))
	if h.tr.Episodes() != 2 {
		t.Fatal("после тени Onesie №2 не открылся", h.tr.Episodes())
	}
	h.advance(epAt(10000))
	if k := h.kills(); len(k) != 1 || k[0].v.Kind != vD2None || k[0].v.Pos != 2 || k[0].v.Spared ||
		!k[0].at.Equal(epAt(4000).Add(h.tr.p.D2Later)) {
		t.Fatalf("№2: %+v", h.verdicts)
	}

	// Onesie с ответом (данные, подтверждение) — №2 без ответа: RST.
	h = newEpHarness(spareParams(true, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(9000, epAt(500))
	h.down(recs(16000, 16000, 16000, 16000, 16000), epAt(900))
	h.tcp = tcpHealthy(epAt(30000))
	h.up(3500, epAt(30000))
	h.advance(epAt(40000))
	if k := h.kills(); len(k) != 1 || k[0].v.Pos != 2 || k[0].v.Spared || len(h.verdicts) != 1 {
		t.Fatalf("№2 после ответа: %+v", h.verdicts)
	}
	// Без опыта окно №1 (20 с без подтверждения) по-прежнему держит №2 закрытым.
	h = newEpHarness(spareParams(false, true), tcpHealthy(epAt(500)))
	handshake(h)
	h.up(3800, epAt(500))
	h.down(recs(19, 20), epAt(600))
	h.up(3500, epAt(700))
	if h.tr.Episodes() != 1 {
		t.Fatal("окно №1 открыло №2", h.tr.Episodes())
	}
}
