package bypass

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dev.zvpn/core/internal/desync"
	"dev.zvpn/core/internal/sniff"
)

// connSock — desync.Sock поверх любого net.Conn (без TCP_INFO: пауза между частями).
type connSock struct{ c net.Conn }

func (s connSock) Write(b []byte) (int, error)    { return s.c.Write(b) }
func (s connSock) WriteOOB(b []byte) (int, error) { return s.c.Write(b) }
func (s connSock) Info() (desync.TCPInfo, error)  { return desync.TCPInfo{}, errors.New("no info") }
func (s connSock) SetTTL(int) error               { return nil }

// WriteFake: на loopback подделка «теряется», до сервера доходят настоящие байты.
func (s connSock) WriteFake(_, real []byte, _ int) (func(), error) {
	_, err := s.c.Write(real)
	return func() {}, err
}

func newConnSock(c net.Conn) (desync.Sock, error) { return connSock{c}, nil }

// serverHello — минимальный ServerHello в одной записи.
func serverHello() []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0x13, 0x01, 0, 0, 0)
	msg := append([]byte{2, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 3, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

// fakeDPI — сервер на loopback. behaviour решает, что ответить на первое чтение.
type fakeDPI struct {
	ln    net.Listener
	conns chan []byte // первое чтение каждого соединения
}

func startFakeDPI(t *testing.T, behaviour func(first []byte, c net.Conn)) *fakeDPI {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDPI{ln: ln, conns: make(chan []byte, 16)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 8192)
				n, _ := c.Read(buf)
				f.conns <- append([]byte(nil), buf[:n]...)
				behaviour(buf[:n], c)
			}()
		}
	}()
	return f
}

func (f *fakeDPI) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", f.ln.Addr().String())
}

func hello(t *testing.T) ([]byte, sniff.Hello) {
	t.Helper()
	raw, err := os.ReadFile("../sniff/testdata/tls_clienthello_www_google_com.bin")
	if err != nil {
		t.Fatal(err)
	}
	h, err := sniff.ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, h
}

func strategies(t *testing.T, ids ...string) []desync.Strategy {
	t.Helper()
	var out []desync.Strategy
	for _, id := range ids {
		s, err := desync.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func params(t *testing.T, f *fakeDPI, cands []desync.Strategy) Params {
	raw, h := hello(t)
	c, err := f.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return Params{First: raw, Hello: h, Conn: c, Redial: f.dial, Candidates: cands,
		Budget: 3 * time.Second, MaxAttempts: 3, NewSock: newConnSock}
}

// «DPI» молчит, если в первом прочитанном куске есть имя сайта целиком.
func sniDPI(first []byte, c net.Conn) {
	if bytes.Contains(first, []byte("www.google.com")) {
		time.Sleep(3 * time.Second) // ClientHello «съеден»
		return
	}
	c.Write(serverHello())
	time.Sleep(time.Second)
}

func TestEstablishFallsThroughToWorkingStrategy(t *testing.T) {
	f := startFakeDPI(t, sniDPI)
	// Первая стратегия режет после имени (DPI видит его целиком), вторая — внутри имени.
	p := params(t, f, strategies(t, "split(endhost+1)", "tlsrec(s+1)+split(s+1)"))
	res, err := Establish(context.Background(), p)
	if err != nil {
		t.Fatalf("err %v, attempts %+v", err, res.Attempts)
	}
	if res.Winner != "tlsrec(s+1)+split(s+1)" || len(res.Attempts) != 2 || res.Attempts[0].Outcome != FailTimeout {
		t.Fatalf("attempts %+v", res.Attempts)
	}
	if _, err := sniff.ParseServerHello(res.Pending); err != nil {
		t.Fatal("pending is not the ServerHello")
	}
	// Повтор отправил тот же ClientHello (по частям) на новое соединение.
	<-f.conns
	second := <-f.conns
	if bytes.Contains(second, []byte("www.google.com")) {
		t.Fatal("second attempt was not split")
	}
	res.Conn.Close()
}

func TestEstablishOutcomes(t *testing.T) {
	cases := []struct {
		name string
		srv  func([]byte, net.Conn)
		want Outcome
	}{
		{"alert", func(_ []byte, c net.Conn) { c.Write([]byte{0x15, 3, 3, 0, 2, 2, 40}); time.Sleep(time.Second) }, FailAlert},
		{"bad hello", func(_ []byte, c net.Conn) { c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n")); time.Sleep(time.Second) }, FailBadHello},
		{"reset", func(_ []byte, c net.Conn) { c.(*net.TCPConn).SetLinger(0) }, FailRST},
		{"silent", func(_ []byte, c net.Conn) { time.Sleep(3 * time.Second) }, FailTimeout},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := startFakeDPI(t, c.srv)
			p := params(t, f, strategies(t, "split(1)"))
			p.MaxAttempts = 1
			res, err := Establish(context.Background(), p)
			if !errors.Is(err, ErrExhausted) || len(res.Attempts) != 1 || res.Attempts[0].Outcome != c.want {
				t.Fatalf("err %v attempts %+v", err, res.Attempts)
			}
		})
	}
}

func TestEstablishBudgetAndNotApplicable(t *testing.T) {
	f := startFakeDPI(t, func(_ []byte, c net.Conn) { time.Sleep(5 * time.Second) })
	p := params(t, f, strategies(t, "split(100000)", "split(1)", "split(2)", "split(3)", "split(4)"))
	p.Budget = 1500 * time.Millisecond
	start := time.Now()
	res, err := Establish(context.Background(), p)
	if !errors.Is(err, ErrExhausted) {
		t.Fatal("expected failure")
	}
	if el := time.Since(start); el > 2500*time.Millisecond {
		t.Fatalf("budget exceeded: %v", el)
	}
	if res.Attempts[0].Outcome != NotApplicable {
		t.Fatalf("first %+v", res.Attempts[0])
	}
}

func TestEstablishRedialFailureIsNotDPI(t *testing.T) {
	f := startFakeDPI(t, func(_ []byte, c net.Conn) { c.(*net.TCPConn).SetLinger(0) })
	p := params(t, f, strategies(t, "split(1)", "split(2)"))
	p.Redial = func(ctx context.Context) (net.Conn, error) { return nil, errors.New("connection refused") }
	res, _ := Establish(context.Background(), p)
	if len(res.Attempts) != 2 || res.Attempts[1].Outcome != NoTCP {
		t.Fatalf("attempts %+v", res.Attempts)
	}
}

func TestSelectorFlow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "strategies.json")
	s := NewSelector(path)
	cands := strategies(t, "split(1)", "split(2)", "split(3)")
	k := Key{"wifi:test", "youtube", "video"}

	// Без рабочей: каждое соединение начинает перебор с другой стратегии.
	p1 := s.Pick(k, cands, "")
	p2 := s.Pick(k, cands, "")
	if p1[0].ID == p2[0].ID {
		t.Fatal("no rotation while exploring")
	}
	// Неудача понижает, успех делает рабочей (предварительно), данные — подтверждают.
	s.Report(k, "split(1)", FailUnacked)
	s.Report(k, "split(2)", OK)
	if got := s.Pick(k, cands, ""); got[0].ID != "split(2)" || got[len(got)-1].ID != "split(1)" {
		t.Fatalf("order %v", ids(got))
	}
	if !strings.HasPrefix(s.State(k), "предварительно") {
		t.Fatal(s.State(k))
	}
	s.Confirm(k, "split(2)")
	if s.Flush() != nil {
		t.Fatal("flush")
	}
	// После «перезапуска» подтверждённая стратегия на месте.
	s2 := NewSelector(path)
	if got := s2.Pick(k, cands, ""); got[0].ID != "split(2)" {
		t.Fatalf("not restored: %v", ids(got))
	}
	// Другая сеть — своя история.
	if s2.State(Key{"cell:МТС", "youtube", "video"}) != "подбор" {
		t.Fatal("key leak across networks")
	}
	// После перезапуска (фора — один успех): три неудачи подряд снимают, две — нет.
	for i := 0; i < 2; i++ {
		s2.Report(k, "split(2)", FailTimeout)
	}
	if !strings.HasPrefix(s2.State(k), "подтверждена") {
		t.Fatal("dropped after two failures")
	}
	s2.Report(k, "split(2)", FailRST)
	if s2.State(k) != "подбор" {
		t.Fatalf("not dropped: %s", s2.State(k))
	}
	// Отладка: принудительная стратегия.
	if got := s2.Pick(k, cands, "tlsrec(s+1)"); len(got) != 1 || got[0].ID != "tlsrec(s+1)" {
		t.Fatal("force")
	}
}

func TestSelectorCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "strategies.json")
	os.WriteFile(path, []byte("{broken"), 0o600)
	s := NewSelector(path)
	if s.State(Key{"n", "s", "g"}) != "подбор" {
		t.Fatal("state")
	}
	if _, err := os.Stat(path + ".bad"); err != nil {
		t.Fatal("corrupt file not moved aside")
	}
}

func ids(s []desync.Strategy) []string {
	var out []string
	for _, x := range s {
		out = append(out, x.ID)
	}
	return out
}

// Подтверждённая стратегия после одной неудачи остаётся первой.
func TestConfirmedStaysFirstAfterOneFailure(t *testing.T) {
	s := NewSelector("")
	cands := strategies(t, "split(1)", "split(2)", "split(3)", "split(4)", "longsplit")
	k := Key{"wifi:x", "youtube", "video"}
	s.Confirm(k, "longsplit")
	s.Report(k, "longsplit", FailUnacked)
	if got := s.Pick(k, cands, ""); got[0].ID != "longsplit" {
		t.Fatalf("order %v", ids(got))
	}
}

// «Ни байта» — тоже неудача стратегии (DPI может держать поток целиком), HRR — нет.
func TestOutcomeClasses(t *testing.T) {
	if !FailUnacked.Failure() || !SuspectBan.Failure() || !FailFakeLeak.Failure() || HRR.Failure() {
		t.Fatal("outcome classes")
	}
}

// HelloRetryRequest: соединение отдаётся, но успехом стратегии не считается.
func TestEstablishHRR(t *testing.T) {
	hrr := serverHello()
	copy(hrr[5+4+2:], []byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
		0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c})
	f := startFakeDPI(t, func(_ []byte, c net.Conn) { c.Write(hrr); time.Sleep(time.Second) })
	res, err := Establish(context.Background(), params(t, f, strategies(t, "split(1)")))
	if err != nil || res.Attempts[0].Outcome != HRR || res.Conn == nil {
		t.Fatalf("err %v attempts %+v", err, res.Attempts)
	}
	res.Conn.Close()
}

func TestFindHops(t *testing.T) {
	for _, want := range []int{1, 2, 6, 10, 23, MaxHops} {
		n := 0
		got := FindHops(context.Background(), func(_ context.Context, ttl int) bool { n++; return ttl >= want })
		if got != want || n > 6 {
			t.Fatalf("want %d got %d probes %d", want, got, n)
		}
	}
	if got := FindHops(context.Background(), func(context.Context, int) bool { return false }); got != 0 {
		t.Fatalf("unreachable: %d", got)
	}
}

// Подделка дошла до сервера: он вернул её session id — это неудача стратегии.
func TestFakeLeakDetected(t *testing.T) {
	f := startFakeDPI(t, func(first []byte, c net.Conn) {
		// Ответ с session id из полученного ClientHello — как настоящий сервер.
		sid := first[44 : 44+int(first[43])]
		body := append([]byte{3, 3}, make([]byte, 32)...)
		body = append(append(append(body, byte(len(sid))), sid...), 0x13, 0x01, 0, 0, 0)
		msg := append([]byte{2, 0, byte(len(body) >> 8), byte(len(body))}, body...)
		c.Write(append([]byte{0x16, 3, 3, byte(len(msg) >> 8), byte(len(msg))}, msg...))
		time.Sleep(time.Second)
	})
	p := params(t, f, strategies(t, "fake(-1,ttl=3)"))
	if p.Hello.SessionIDLen == 0 {
		t.Skip("в образце нет session id")
	}
	p.NewSock = func(c net.Conn) (desync.Sock, error) { return leakSock{connSock{c}}, nil }
	res, err := Establish(context.Background(), p)
	if err == nil || res.Attempts[0].Outcome != FailFakeLeak {
		t.Fatalf("err %v attempts %+v", err, res.Attempts)
	}
	// А без утечки — успех.
	p2 := params(t, f, strategies(t, "fake(-1,ttl=3)"))
	if res, err := Establish(context.Background(), p2); err != nil || res.Attempts[0].Outcome != OK {
		t.Fatalf("err %v attempts %+v", err, res.Attempts)
	}
}

// leakSock: подделка доходит до сервера вместо настоящих байтов.
type leakSock struct{ connSock }

func (s leakSock) WriteFake(fake, _ []byte, _ int) (func(), error) {
	_, err := s.c.Write(fake)
	return func() {}, err
}

// Нет числа хопов — стратегии с относительным TTL неприменимы, остальные идут.
func TestFakeWithoutHops(t *testing.T) {
	f := startFakeDPI(t, sniDPI)
	p := params(t, f, strategies(t, "fake(-1)", "tlsrec(s+1)+split(s+1)"))
	p.Hops = func(context.Context) int { return 0 }
	res, err := Establish(context.Background(), p)
	if err != nil || res.Attempts[0].Outcome != NotApplicable || res.Winner != "tlsrec(s+1)+split(s+1)" {
		t.Fatalf("err %v attempts %+v", err, res.Attempts)
	}
	res.Conn.Close()
}

// «Ни байта» с одного адреса не снимает подтверждённую стратегию; с двух — снимает.
func TestSuspectBanSameAddress(t *testing.T) {
	s := NewSelector("")
	k := Key{"wifi:x", "youtube", "video"}
	s.Confirm(k, "longsplit")
	s.ReportAt(k, "longsplit", SuspectBan, "1.1.1.1")
	s.ReportAt(k, "longsplit", SuspectBan, "1.1.1.1")
	if st := s.State(k); !strings.Contains(st, "подтверждена") {
		t.Fatalf("dropped after one address: %s", st)
	}
	for _, ip := range []string{"2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5", "6.6.6.6", "7.7.7.7", "8.8.8.8"} {
		s.ReportAt(k, "longsplit", SuspectBan, ip)
	}
	if st := s.State(k); strings.Contains(st, "подтверждена") {
		t.Fatalf("kept after two addresses: %s", st)
	}
}

// Ответ не успел до конца бюджета — это не неудача стратегии.
func TestOutOfBudgetNeutral(t *testing.T) {
	f := startFakeDPI(t, func(_ []byte, c net.Conn) {
		time.Sleep(900 * time.Millisecond)
		c.Write(serverHello())
		time.Sleep(time.Second)
	})
	p := params(t, f, strategies(t, "split(1)"))
	p.Budget = 350 * time.Millisecond // срок ответа (400 мс) упрётся в бюджет
	res, err := Establish(context.Background(), p)
	if err == nil || res.Attempts[0].Outcome != OutOfBudget || OutOfBudget.Failure() {
		t.Fatalf("err %v attempts %+v", err, res.Attempts)
	}
}

// Неудачи на фоне успехов рабочую не снимают; прошедшие недавно идут раньше непроверенных.
func TestSelectorRatioAndProven(t *testing.T) {
	s := NewSelector("")
	// Свои часы: на Windows соседние вызовы time.Now() часто равны.
	clock := time.Unix(1000, 0)
	s.now = func() time.Time { clock = clock.Add(time.Second); return clock }
	cands := strategies(t, "split(1)", "split(2)", "split(3)", "split(4)")
	k := Key{"wifi:x", "youtube", "video"}
	s.Confirm(k, "split(3)")
	// Данные идут вперемешку с неудачами — рабочую не снимаем.
	for i := 0; i < 6; i++ {
		s.Confirm(k, "split(3)")
		s.Report(k, "split(3)", FailTimeout)
	}
	if st := s.State(k); !strings.HasPrefix(st, "подтверждена") {
		t.Fatalf("dropped despite successes: %s", st)
	}
	// Подтверждённая данными раньше (не рабочая сейчас) идёт сразу за рабочей,
	// раньше непроверенных; ServerHello без данных очков не даёт.
	s2 := NewSelector("")
	s2.Report(k, "split(1)", OK)
	s2.Confirm(k, "split(4)")
	s2.Confirm(k, "split(2)")
	// Рабочая split(4) жива — подтверждение split(2) её не вытесняет, но
	// split(2) идёт второй, раньше непроверенных.
	got := s2.Pick(k, cands, "")
	if got[0].ID != "split(4)" || got[1].ID != "split(2)" {
		t.Fatalf("proven not first: %v", ids(got))
	}
}

func TestFindHopsGuess(t *testing.T) {
	for _, c := range []struct{ want, guess, maxProbes int }{
		{6, 6, 2}, {6, 9, 8}, {9, 6, 8}, {1, 1, 6}, {6, 0, 6}, {24, 23, 8},
	} {
		var mu sync.Mutex
		n := 0
		got := FindHopsGuess(context.Background(), func(_ context.Context, ttl int) bool {
			mu.Lock()
			n++
			mu.Unlock()
			return ttl >= c.want
		}, c.guess)
		if got != c.want || n > c.maxProbes {
			t.Fatalf("want %d guess %d: got %d probes %d", c.want, c.guess, got, n)
		}
	}
}

// Умершая рабочая (после последнего успеха — 4 неудачи) уступает другой
// подтверждённой, даже если раньше успехов было много; рабочая не из списка — забывается.
func TestSelectorDeadAndStale(t *testing.T) {
	s := NewSelector("")
	k := Key{"wifi:x", "youtube", "video"}
	for i := 0; i < 30; i++ {
		s.Confirm(k, "split(1)")
	}
	for i := 0; i < 3; i++ {
		s.Report(k, "split(1)", FailTimeout)
	}
	s.Confirm(k, "split(2)")
	if id, ok := s.Known(k); id != "split(2)" || !ok {
		t.Fatalf("dead strategy kept: %s %v", id, ok)
	}
	got := s.Pick(k, strategies(t, "split(3)", "split(4)"), "")
	if id, _ := s.Known(k); id != "" || got[0].ID == "split(2)" {
		t.Fatalf("stale known kept: %q %v", id, ids(got))
	}
}

// Все кандидаты неприменимы (нет числа хопов): попыток не было — первое
// соединение не рвётся, а возвращается для запасного захода.
func TestAllNotApplicableKeepsConn(t *testing.T) {
	f := startFakeDPI(t, sniDPI)
	p := params(t, f, strategies(t, "fake(-1)", "tlsrec(sld+3)+fake(-1,tpl)"))
	p.Hops = func(context.Context) int { return 0 }
	res, err := Establish(context.Background(), p)
	if err == nil || res.Conn != p.Conn || len(res.Attempts) != 2 {
		t.Fatalf("err %v conn %v attempts %+v", err, res.Conn != nil, res.Attempts)
	}
	p2 := p
	p2.Conn, p2.Candidates = res.Conn, strategies(t, "tlsrec(s+1)+split(s+1)")
	res2, err := Establish(context.Background(), p2)
	if err != nil || res2.Conn == nil {
		t.Fatalf("fallback on kept conn: %v", err)
	}
	res2.Conn.Close()
}

// Заморозка посреди записи весит треть: две — рабочую не трогают, девять — снимают.
func TestSelectorStallWeight(t *testing.T) {
	s := NewSelector("")
	k := Key{"wifi:x", "youtube", "video"}
	s.Confirm(k, "split(1)")
	for i := 0; i < 8; i++ {
		s.Report(k, "split(1)", FailStall)
	}
	if id, ok := s.Known(k); id != "split(1)" || !ok {
		t.Fatalf("dropped after 8 stalls: %s", id)
	}
	s.Report(k, "split(1)", FailStall)
	if id, _ := s.Known(k); id != "" {
		t.Fatalf("kept after 9 stalls: %s", id)
	}
}

// scriptSock: TCP_INFO по сценарию — подтверждения нет, повторы растут со временем.
type scriptSock struct {
	connSock
	start time.Time
}

func (s *scriptSock) Info() (desync.TCPInfo, error) {
	el := time.Since(s.start)
	var retr uint32
	switch {
	case el > 250*time.Millisecond: // повтор по RTO
		retr = 2
	case el > 60*time.Millisecond: // пробный повтор (TLP)
		retr = 1
	}
	return desync.TCPInfo{RTT: 20 * time.Millisecond, RTO: 200 * time.Millisecond, TotalRetrans: retr,
		BytesAcked: 1, HasAcked: true, HasNotSent: true}, nil
}

// B′: повтор дыры по RTO не подтверждён — отказ раньше срока ответа и не на пробном повторе.
func TestBPrimeEarlyVerdict(t *testing.T) {
	f := startFakeDPI(t, func([]byte, net.Conn) { time.Sleep(3 * time.Second) })
	p := params(t, f, strategies(t, "fake(-1,ttl=3)"))
	p.NewSock = func(c net.Conn) (desync.Sock, error) { return &scriptSock{connSock{c}, time.Now()}, nil }
	start := time.Now()
	res, err := Establish(context.Background(), p)
	took := time.Since(start)
	if err == nil || len(res.Attempts) != 1 || res.Attempts[0].Outcome != FailUnacked ||
		!strings.Contains(res.Attempts[0].Acked, "повтор не подтверждён") {
		t.Fatalf("err %v attempts %+v", err, res.Attempts)
	}
	if took < 300*time.Millisecond || took > 900*time.Millisecond {
		t.Fatalf("verdict after %v (want after RTO-retransmit, well before response wait)", took)
	}
}

// Сайт самообучения: «none» первой у каждого соединения (без сдвига перебора),
// пока она не понижена неудачей.
func TestSelectorLearnKeepsNoneFirst(t *testing.T) {
	s := NewSelector("")
	var all []desync.Strategy
	for _, id := range []string{"none", "tlsrec(s+1)", "longsplit"} {
		st, err := desync.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, st)
	}
	k := Key{Net: "wifi:x", Service: LearnService, Group: "example.com"}
	for i := 0; i < 3; i++ {
		if got := s.Pick(k, all, ""); got[0].ID != "none" {
			t.Fatalf("соединение %d: первой %s", i, got[0].ID)
		}
	}
	s.Report(k, "none", FailUnacked)
	if got := s.Pick(k, all, ""); got[0].ID == "none" {
		t.Fatal("после неудачи «none» всё ещё первая")
	}
	// Для групп сервисов сдвиг перебора остаётся.
	g := Key{Net: "wifi:x", Service: "youtube", Group: "api"}
	if a, b := s.Pick(g, all, ""), s.Pick(g, all, ""); a[0].ID == b[0].ID {
		t.Fatal("у группы сервиса перебор без сдвига")
	}
}
