package tunnel

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"dev.zvpn/core/internal/desync"
	"dev.zvpn/core/internal/policy"
)

var ppT0 = time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)

func ppAt(ms int) time.Time { return ppT0.Add(time.Duration(ms) * time.Millisecond) }

func msd(ms int) time.Duration { return time.Duration(ms) * time.Millisecond }

// snapAt — снимок установленного соединения в ms (от ppT0).
func snapAt(ms int, f func(*desync.TCPInfo)) pathSnap {
	s := pathSnap{OK: true, At: ppAt(ms), TCPInfo: desync.TCPInfo{
		State: desync.TCPEstablished, RTO: msd(204), RTT: msd(20),
		HasAcked: true, HasReceived: true, BytesAcked: 30000, BytesReceived: 20000,
		LastDataSent: msd(1500), LastAckRecv: msd(1480), LastDataRecv: msd(1490),
	}}
	if f != nil {
		f(&s.TCPInfo)
	}
	return s
}

// later — тот же сокет через w мс без событий (часы last_* идут).
func later(a pathSnap, w int, f func(*desync.TCPInfo)) pathSnap {
	b := a
	b.At = a.At.Add(msd(w))
	b.LastDataSent += msd(w)
	b.LastAckRecv += msd(w)
	b.LastDataRecv += msd(w)
	if f != nil {
		f(&b.TCPInfo)
	}
	return b
}

func TestClassifyPath(t *testing.T) {
	ka := kaProbe{Tried: true, Set: true, At: ppAt(1)}
	// Как на ядре: KEEPINTVL=1 — ответ на каждую пробу, last_ack_recv в конце —
	// от последней (~990 мс назад); первый ACK — по снимкам run через 10 мс.
	kaAck := ka
	kaAck.FirstAck = ppAt(11)
	idle := snapAt(0, nil) // всё подтверждено, тишина ~1,5 с
	hanging := snapAt(0, func(i *desync.TCPInfo) { i.Unacked, i.Retransmits, i.Backoff, i.TotalRetrans = 3, 1, 1, 2 })
	cases := []struct {
		name   string
		a, b   pathSnap
		ka     kaProbe
		killed bool
		want   pathVerdict
		note   string
		kaStr  string
	}{
		{name: "keepalive отвечен — сервер жив и молчит (время до первого ACK)", a: idle, ka: kaAck,
			b:    later(idle, 2000, func(i *desync.TCPInfo) { i.LastAckRecv = msd(990) }),
			want: pvAliveSilent, kaStr: "keepalive ответ через 10 мс"},
		{name: "keepalive отвечен, первого снимка нет — до последнего ACK", a: idle, ka: ka,
			b:    later(idle, 2000, func(i *desync.TCPInfo) { i.LastAckRecv = msd(1950) }),
			want: pvAliveSilent, kaStr: "keepalive ответ через 49 мс"},
		{name: "keepalive без ответа — входящий путь встал", a: idle, ka: ka,
			b:    later(idle, 2000, func(i *desync.TCPInfo) { i.Probes = 2 }),
			want: pvNoKAAck, kaStr: "keepalive нет (проб 2)"},
		{name: "keepalive не ушёл", a: idle, ka: ka, b: later(idle, 2000, nil), note: "keepalive не ушёл", kaStr: "keepalive нет"},
		{name: "keepalive не включился", a: idle, ka: kaProbe{Tried: true}, b: later(idle, 2000, nil), note: "keepalive не включился"},
		{name: "keepalive недоступен", a: idle, b: later(idle, 2000, nil), note: "keepalive недоступен"},
		{name: "данные пошли", a: idle, ka: ka,
			b:    later(idle, 2000, func(i *desync.TCPInfo) { i.BytesReceived += 16000; i.LastDataRecv = msd(300); i.LastAckRecv = msd(300) }),
			want: pvAliveData},
		{name: "данные пошли без bytes_received — по last_data_recv", ka: ka,
			a: snapAt(0, func(i *desync.TCPInfo) { i.HasReceived = false }),
			b: later(snapAt(0, func(i *desync.TCPInfo) { i.HasReceived = false }), 2000, func(i *desync.TCPInfo) {
				i.LastDataRecv = msd(100)
			}),
			want: pvAliveData},
		{name: "висит, повторы, ACK нет — мёртв", a: hanging,
			b: later(hanging, 2000, func(i *desync.TCPInfo) { i.TotalRetrans, i.Retransmits, i.Backoff = 4, 3, 3 }), want: pvDead},
		{name: "висит, но ACK пришёл — сервер жив", a: hanging,
			b:    later(hanging, 2000, func(i *desync.TCPInfo) { i.Unacked, i.BytesAcked, i.LastAckRecv = 0, i.BytesAcked+3000, msd(900) }),
			want: pvAliveSilent},
		{name: "новые данные перед концом пробы — мало времени", a: idle,
			b:    later(idle, 2000, func(i *desync.TCPInfo) { i.Unacked, i.LastDataSent = 2, msd(50) }),
			note: "мало времени"},
		{name: "новые данные перед концом, keepalive без ответа — путь встал", a: idle, ka: ka,
			b:    later(idle, 2000, func(i *desync.TCPInfo) { i.Unacked, i.LastDataSent, i.Probes = 2, msd(50), 1 }),
			want: pvNoKAAck, kaStr: "keepalive нет (проб 1)"},
		{name: "прежние байты висят без повторов, новые свежие — мёртв",
			a: snapAt(0, func(i *desync.TCPInfo) { i.Unacked = 2 }),
			b: later(snapAt(0, func(i *desync.TCPInfo) { i.Unacked = 2 }), 2000, func(i *desync.TCPInfo) {
				i.Unacked, i.LastDataSent = 3, msd(50)
			}),
			want: pvDead},
		{name: "всё подтверждено, новые данные без ACK — мёртв", a: idle, ka: ka,
			b:    later(idle, 2000, func(i *desync.TCPInfo) { i.Unacked, i.LastDataSent, i.TotalRetrans = 2, msd(1200), 1 }),
			want: pvDead},
		{name: "ACK на новые данные", a: idle, ka: ka,
			b: later(idle, 2000, func(i *desync.TCPInfo) {
				i.LastDataSent, i.LastAckRecv, i.BytesAcked = msd(800), msd(780), i.BytesAcked+4000
			}),
			want: pvAliveSilent, kaStr: "ACK на новые данные через 1219 мс"},
		{name: "соединение кончилось рано без ACK — мало времени", a: idle, ka: ka,
			b: later(idle, 400, func(i *desync.TCPInfo) { i.Probes = 1 }), note: "мало времени"},
		{name: "соединение кончилось рано, ACK уже был", a: idle, ka: ka,
			b: later(idle, 400, func(i *desync.TCPInfo) { i.LastAckRecv = msd(350) }), want: pvAliveSilent},
		{name: "закрыто до конца пробы", a: idle, ka: ka, b: pathSnap{At: ppAt(2000)}, note: "соединение закрыто", kaStr: "keepalive не проверен"},
		{name: "закрыто после ответа на keepalive", a: idle, ka: kaAck, b: pathSnap{At: ppAt(2000)}, note: "соединение закрыто", kaStr: "keepalive ответ через 10 мс"},
		{name: "сброс: CLOSE", a: idle, ka: ka, b: later(idle, 2000, func(i *desync.TCPInfo) { i.State = 7 }),
			note: "состояние CLOSE, ACK не было", kaStr: "keepalive не проверен"},
		{name: "сброс после ACK", a: idle, ka: ka, b: later(idle, 2000, func(i *desync.TCPInfo) { i.State, i.LastAckRecv = 7, msd(1500) }),
			note: "состояние CLOSE, ACK был", kaStr: "keepalive ответ через 499 мс"},
		{name: "FIN сервера с данными", a: idle, b: later(idle, 2000, func(i *desync.TCPInfo) { i.State, i.BytesReceived = 8, i.BytesReceived+500 }),
			note: "состояние CLOSE_WAIT, данные были", kaStr: "keepalive не слали"},
		{name: "нет TCP_INFO", a: pathSnap{At: ppAt(0)}, note: "нет TCP_INFO"},
		{name: "убит, висит с повторами — мёртв по снимку", a: snapAt(0, func(i *desync.TCPInfo) {
			i.Unacked, i.Retransmits, i.LastAckRecv = 2, 2, msd(900)
		}), killed: true, want: pvDead, note: "по снимку, убит"},
		{name: "убит, всё подтверждено — нет данных", a: idle, killed: true, note: "убит"},
		{name: "убит, ACK свежее RTO — нет данных", a: snapAt(0, func(i *desync.TCPInfo) {
			i.Unacked, i.Retransmits, i.LastAckRecv = 2, 1, msd(100)
		}), killed: true, note: "убит"},
	}
	for _, c := range cases {
		r := classifyPath(c.a, c.b, c.ka, c.killed)
		if r.V != c.want || r.Note != c.note || (c.kaStr != "" && r.KA != c.kaStr) {
			t.Errorf("%s: %v / %q / %q, want %v / %q / %q", c.name, r.V, r.Note, r.KA, c.want, c.note, c.kaStr)
		}
	}
}

// Строка журнала: точный формат (только числа TCP_INFO и времена).
func TestPathResultString(t *testing.T) {
	ka := kaProbe{Tried: true, Set: true, At: ppAt(1), FirstAck: ppAt(11)}
	a := snapAt(0, nil)
	r := classifyPath(a, later(a, 2000, func(i *desync.TCPInfo) { i.LastAckRecv = msd(990) }), ka, false)
	want := "жив, сервер молчит (unacked 0, retrans 0, rto 204 мс, ack назад 990 мс, данные назад 3490 мс, keepalive ответ через 10 мс, проба 2000 мс)"
	if r.String() != want {
		t.Fatalf("\n got %s\nwant %s", r, want)
	}
	r = classifyPath(a, later(a, 2000, func(i *desync.TCPInfo) { i.Probes = 2 }), ka.only(), false)
	want = "путь встал, keepalive без ответа (unacked 0, retrans 0, rto 204 мс, ack назад 3480 мс, данные назад 3490 мс, keepalive нет (проб 2), проба 2000 мс)"
	if r.String() != want {
		t.Fatalf("\n got %s\nwant %s", r, want)
	}
	h := snapAt(0, func(i *desync.TCPInfo) { i.Unacked, i.Retransmits, i.TotalRetrans = 3, 1, 2 })
	r = classifyPath(h, later(h, 2000, func(i *desync.TCPInfo) { i.TotalRetrans = 5 }), kaProbe{}, false)
	want = "мёртв (unacked 3, retrans 5 +3 за пробу, rto 204 мс, ack назад 3480 мс, данные назад 3490 мс, keepalive не слали, проба 2000 мс)"
	if r.String() != want {
		t.Fatalf("\n got %s\nwant %s", r, want)
	}
	r = classifyPath(a, pathSnap{}, kaProbe{}, true)
	want = "нет данных: убит (unacked 0, retrans 0, rto 204 мс, ack назад 1480 мс, данные назад 1490 мс, keepalive не слали)"
	if r.String() != want {
		t.Fatalf("\n got %s\nwant %s", r, want)
	}
	if s := classifyPath(pathSnap{}, pathSnap{}, kaProbe{}, false).String(); s != "нет данных: нет TCP_INFO" {
		t.Fatalf("got %s", s)
	}
}

// only — тот же keepalive без первого ACK.
func (k kaProbe) only() kaProbe { k.FirstAck = time.Time{}; return k }

// Снимки посреди пробы: время ответа — до первого ACK, а не до последнего
// (ядро при KEEPINTVL=1 шлёт пробу каждую секунду, и каждая отвечена).
func TestPathProbePollFirstAck(t *testing.T) {
	a := snapAt(0, nil)
	noAck := later(a, 100, nil).TCPInfo
	ack := later(a, 200, func(i *desync.TCPInfo) { i.LastAckRecv = msd(60) }).TCPInfo    // ACK в 140 мс
	last := later(a, 2000, func(i *desync.TCPInfo) { i.LastAckRecv = msd(990) }).TCPInfo // последний ответ
	s := &fakeKASock{infos: []desync.TCPInfo{a.TCPInfo, noAck, ack, last}}
	var got []pathResult
	p := startPathProbe(s, verdict{Kind: vD2None, Act: actShadow, Pos: 4}, false, ppAt(0), func(_ *pathProbe, r pathResult) { got = append(got, r) })
	if !p.kp.Set {
		t.Fatal("keepalive не включён")
	}
	p.kp.At = ppAt(1)
	if p.pollAck(ppAt(100)) {
		t.Fatal("ACK без ACK")
	}
	if !p.pollAck(ppAt(200)) || !p.kp.FirstAck.Equal(ppAt(140)) {
		t.Fatalf("первый ACK %v", p.kp.FirstAck.Sub(ppT0))
	}
	p.finish(ppAt(2000))
	if len(got) != 1 || got[0].V != pvAliveSilent || got[0].KA != "keepalive ответ через 139 мс" {
		t.Fatalf("%+v", got)
	}
	if !p.pollAck(ppAt(2100)) || s.n != 4 {
		t.Fatalf("снимок после конца пробы: %d", s.n)
	}
	// Сокет закрыт посреди пробы — снимки кончаются, вывод — по finish.
	s = &fakeKASock{infos: []desync.TCPInfo{a.TCPInfo}}
	p = startPathProbe(s, verdict{Kind: vD2None, Act: actShadow, Pos: 1}, false, ppAt(0), nil)
	s.err = errors.New("use of closed network connection")
	if !p.pollAck(ppAt(100)) || !p.kp.FirstAck.IsZero() {
		t.Fatal("снимок закрытого сокета")
	}
}

func TestPathLimiter(t *testing.T) {
	var l pathLimiter
	for i := range pathProbeMax {
		if !l.allow(ppAt(i * 10)) {
			t.Fatalf("проба %d не пропущена", i)
		}
	}
	if l.allow(ppAt(9000)) {
		t.Fatal("21-я за 10 с пропущена")
	}
	if !l.allow(ppAt(10000)) || l.allow(ppAt(10005)) || !l.allow(ppAt(10010)) {
		t.Fatal("окно не сдвигается")
	}
}

// fakeKASock — сокет с TCP_INFO по сценарию и keepalive.
type fakeKASock struct {
	mu    sync.Mutex
	infos []desync.TCPInfo // по одному на Info; последний повторяется
	n     int
	ka    desync.Keepalive
	sets  []desync.Keepalive
	err   error // Info
	kaErr error // SetKeepalive
}

func (f *fakeKASock) Write(b []byte) (int, error)                  { return len(b), nil }
func (f *fakeKASock) WriteOOB(b []byte) (int, error)               { return len(b), nil }
func (f *fakeKASock) SetTTL(int) error                             { return nil }
func (f *fakeKASock) WriteFake(_, _ []byte, _ int) (func(), error) { return func() {}, nil }
func (f *fakeKASock) Info() (desync.TCPInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return desync.TCPInfo{}, f.err
	}
	i := f.infos[min(f.n, len(f.infos)-1)]
	f.n++
	return i, nil
}
func (f *fakeKASock) Keepalive() (desync.Keepalive, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ka, nil
}
func (f *fakeKASock) SetKeepalive(k desync.Keepalive) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets = append(f.sets, k)
	if f.kaErr != nil {
		return f.kaErr
	}
	f.ka = k
	return nil
}

func TestPathProbeKeepaliveRestored(t *testing.T) {
	orig := desync.Keepalive{On: true, Idle: 30, Intvl: 15, Cnt: 9} // как у net.Dialer KeepAlive 30 с
	a := snapAt(0, nil).TCPInfo
	b := later(snapAt(0, nil), 2000, func(i *desync.TCPInfo) { i.Probes = 2 }).TCPInfo
	s := &fakeKASock{infos: []desync.TCPInfo{a, b}, ka: orig}
	var mu sync.Mutex
	var reports []pathResult
	p := startPathProbe(s, verdict{Kind: vD2None, Act: actShadow, Pos: 3}, false, time.Now(), func(_ *pathProbe, r pathResult) {
		mu.Lock()
		reports = append(reports, r)
		mu.Unlock()
	})
	if !p.kp.Set || s.ka != pathProbeKA {
		t.Fatalf("keepalive пробы не включён: %+v %+v", p.kp, s.ka)
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() { p.run(time.Hour, stop); close(finished) }()
	// Конец соединения (BeforeClose) и закрытие done — вместе: вывод один.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); p.finish(time.Now()) }()
	}
	close(stop)
	wg.Wait()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("горутина пробы не вышла")
	}
	if s.ka != orig || len(s.sets) != 2 {
		t.Fatalf("keepalive не возвращён: %+v, установок %d", s.ka, len(s.sets))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 1 || reports[0].V != pvNoKAAck && reports[0].V != pvNoData {
		t.Fatalf("выводы %+v", reports)
	}
	if !strings.HasPrefix(p.summary(0), "проба пути №3 D2-пусто: ") {
		t.Fatalf("summary %q", p.summary(0))
	}
}

// Убит — только снимок: keepalive не трогается, вывод сразу.
func TestPathProbeKilledSnapshotOnly(t *testing.T) {
	a := snapAt(0, func(i *desync.TCPInfo) { i.Unacked, i.Retransmits, i.LastAckRecv = 2, 2, msd(900) }).TCPInfo
	s := &fakeKASock{infos: []desync.TCPInfo{a}}
	var got []pathResult
	p := startPathProbe(s, verdict{Kind: vD1, Act: actKill, Pos: 1}, true, time.Now(), func(_ *pathProbe, r pathResult) { got = append(got, r) })
	if r, ok := p.result(); !ok || r.V != pvDead || len(got) != 1 || len(s.sets) != 0 {
		t.Fatalf("result %+v ok=%v reports %d sets %d", r, ok, len(got), len(s.sets))
	}
	p.finish(time.Now()) // BeforeClose после обрыва — без второго вывода
	if len(got) != 1 || len(s.sets) != 0 {
		t.Fatal("второй вывод после обрыва")
	}
	if p.summary(0) != "проба пути №1 D1 запрос не доставлен: мёртв (по снимку, убит)" {
		t.Fatalf("summary %q", p.summary(0))
	}
}

// Данные в полёте — keepalive не включается; срок пробы — вывод по ACK.
// Нет сокета (не Linux) — «нет данных» сразу.
func TestPathProbeUnackedAndNoSock(t *testing.T) {
	a := snapAt(0, func(i *desync.TCPInfo) { i.Unacked = 2 }).TCPInfo
	b := a
	b.LastAckRecv += 50 * time.Millisecond // ACK за пробу не было (часы шли)
	b.LastDataSent += 50 * time.Millisecond
	b.LastDataRecv += 50 * time.Millisecond
	s := &fakeKASock{infos: []desync.TCPInfo{a, b}}
	p := startPathProbe(s, verdict{Kind: vD2None, Act: actShadow, Pos: 2}, false, time.Now(), nil)
	if p.kp.Tried || len(s.sets) != 0 {
		t.Fatal("keepalive при данных в полёте")
	}
	p.run(20 * time.Millisecond)
	if r, ok := p.result(); !ok || r.V != pvNoData || r.Note != "мало времени" {
		t.Fatalf("result %+v ok=%v", r, ok)
	}
	p = startPathProbe(nil, verdict{Kind: vD2Hdr, Act: actShadow, Pos: 2}, false, time.Now(), nil)
	if r, ok := p.result(); !ok || r.Note != "нет TCP_INFO" {
		t.Fatalf("без сокета: %+v ok=%v", r, ok)
	}
	// Keepalive не ставится — настройки возвращаются, вывод «не включился».
	s = &fakeKASock{infos: []desync.TCPInfo{snapAt(0, nil).TCPInfo}, ka: desync.Keepalive{Idle: 7200, Intvl: 75, Cnt: 9}, kaErr: errors.New("EPERM")}
	p = startPathProbe(s, verdict{Kind: vD2None, Act: actShadow, Pos: 2}, false, time.Now(), nil)
	if !p.kp.Tried || p.kp.Set || len(s.sets) != 2 || s.sets[1] != (desync.Keepalive{Idle: 7200, Intvl: 75, Cnt: 9}) {
		t.Fatalf("kp %+v sets %+v", p.kp, s.sets)
	}
	p.finish(time.Now())
	if len(s.sets) != 2 {
		t.Fatal("возврат keepalive без включения")
	}
}

// Режим: только строгие узлы видео; "" — observe, on — как observe, off — выключено.
func TestPathProbeMode(t *testing.T) {
	for _, c := range []struct {
		mode   string
		strict bool
		want   Mode
	}{
		{"", true, ModeObserve},
		{policy.WatchObserve, true, ModeObserve},
		{policy.WatchOn, true, ModeObserve},
		{policy.WatchOff, true, ModeOff},
		{"bad", true, ModeObserve},
		{"", false, ModeOff},
		{policy.WatchObserve, false, ModeOff},
	} {
		if m := pathProbeMode(c.mode, c.strict); m != c.want {
			t.Errorf("%+v: %v", c, m)
		}
	}
	for _, k := range []verdictKind{vD1, vD2None, vD2Hdr, vD3, vLateStall} {
		if !silenceKind(k) {
			t.Errorf("%v не тишина", k)
		}
	}
	for _, k := range []verdictKind{vNone, vServed, vOnesieCut} {
		if silenceKind(k) {
			t.Errorf("%v — тишина", k)
		}
	}
}
