package tunnel

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

var errBlocked = errors.New("timeout")
var errNoRoute = errors.New("unreachable")

// fakeConn — соединение, которое помнит, закрыли ли его.
type fakeConn struct {
	net.Conn
	name   string
	closed atomic.Bool
}

func (c *fakeConn) Close() error { c.closed.Store(true); return nil }

// dialAfter — подключение через d или ошибка err через d; ждёт ctx.
func dialAfter(d time.Duration, err error, name string, got *[]*fakeConn) dialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		select {
		case <-time.After(d):
			if err != nil {
				return nil, err
			}
			c := &fakeConn{name: name}
			*got = append(*got, c)
			return c, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func block(err error) bool {
	return errors.Is(err, errBlocked) || errors.Is(err, context.DeadlineExceeded)
}

const rms = time.Millisecond

// Прямой путь быстрый — сервер даже не стартует.
func TestRaceDirectFast(t *testing.T) {
	var d, s []*fakeConn
	res, err := raceDial(context.Background(), 300*rms, 2500*rms, dialAfter(20*rms, nil, "direct", &d), dialAfter(10*rms, nil, "server", &s), block)
	if err != nil || res.Server || res.ServerAt != 0 || res.Conn.(*fakeConn).name != "direct" {
		t.Fatalf("res %+v err %v", res, err)
	}
	if res.Late != nil {
		t.Fatal("direct finished — no late result")
	}
}

// SYN без ответа (блокировка по IP): через hedge стартует сервер и побеждает;
// итог прямого пути приходит позже в Late (таймаут — неудача для памяти).
func TestRaceBlockedDirect(t *testing.T) {
	var d, s []*fakeConn
	start := time.Now()
	res, err := raceDial(context.Background(), 300*rms, 1*time.Second, dialAfter(time.Hour, nil, "direct", &d), dialAfter(50*rms, nil, "server", &s), block)
	took := time.Since(start)
	if err != nil || !res.Server || res.Conn.(*fakeConn).name != "server" {
		t.Fatalf("res %+v err %v", res, err)
	}
	if took > 500*rms || res.ServerAt < 290*rms || res.ServerDur < 40*rms {
		t.Fatalf("switch must take ~hedge+server: took %s, %+v", took, res)
	}
	select {
	case l := <-res.Late:
		if !errors.Is(l.Err, context.DeadlineExceeded) || l.After < 990*rms {
			t.Fatalf("late direct: %+v", l)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late result of direct must arrive")
	}
}

// Подложный RST (refused) раньше hedge — сервер сразу, без ожидания.
func TestRaceRefusedStartsServerAtOnce(t *testing.T) {
	var d, s []*fakeConn
	res, err := raceDial(context.Background(), time.Second, 2500*rms, dialAfter(30*rms, errBlocked, "direct", &d), dialAfter(20*rms, nil, "server", &s), block)
	if err != nil || !res.Server || res.ServerAt > 100*rms || res.Total > 200*rms || res.DirectErr == nil {
		t.Fatalf("res %+v err %v", res, err)
	}
}

// «Нет маршрута» — не блокировка: ошибка сразу, сервер не трогаем.
func TestRaceNoRouteIsNotFallback(t *testing.T) {
	var d, s []*fakeConn
	res, err := raceDial(context.Background(), 300*rms, 2500*rms, dialAfter(5*rms, errNoRoute, "direct", &d), dialAfter(5*rms, nil, "server", &s), block)
	if !errors.Is(err, errNoRoute) || res.Server || res.ServerAt != 0 {
		t.Fatalf("res %+v err %v", res, err)
	}
}

// Медленная сеть: прямой путь подключился после старта сервера, но раньше
// него — берём прямой, соединение сервера закрываем.
func TestRaceSlowDirectStillWins(t *testing.T) {
	var d, s []*fakeConn
	res, err := raceDial(context.Background(), 100*rms, 2500*rms, dialAfter(150*rms, nil, "direct", &d), dialAfter(300*rms, nil, "server", &s), block)
	if err != nil || res.Server || res.ServerAt == 0 {
		t.Fatalf("res %+v err %v", res, err)
	}
	time.Sleep(400 * rms)
	for _, c := range s {
		if !c.closed.Load() {
			t.Fatal("server conn must be cancelled or closed once direct won")
		}
	}
}

// Сервер победил, а прямой подключился позже: прямое закрыто, Late = nil
// (не блокировка — память неудач не трогаем).
func TestRaceLateDirectSuccessClosed(t *testing.T) {
	var d, s []*fakeConn
	res, err := raceDial(context.Background(), 50*rms, 2500*rms, dialAfter(200*rms, nil, "direct", &d), dialAfter(10*rms, nil, "server", &s), block)
	if err != nil || !res.Server {
		t.Fatalf("res %+v err %v", res, err)
	}
	l := <-res.Late
	if l.Err != nil || len(d) != 1 || !d[0].closed.Load() {
		t.Fatalf("late direct success must be closed: %+v", l)
	}
}

// Сервер недоступен: ждём прямой путь до предела; оба не смогли — ошибка прямого.
func TestRaceServerDownWaitsDirect(t *testing.T) {
	var d, s []*fakeConn
	res, err := raceDial(context.Background(), 50*rms, 2500*rms, dialAfter(300*rms, nil, "direct", &d), dialAfter(10*rms, errors.New("wg down"), "server", &s), block)
	if err != nil || res.Server || res.Conn.(*fakeConn).name != "direct" {
		t.Fatalf("server down → still direct: %+v %v", res, err)
	}
	_, err = raceDial(context.Background(), 50*rms, 200*rms, dialAfter(time.Hour, nil, "direct", &d), dialAfter(10*rms, errors.New("wg down"), "server", &s), block)
	if err == nil {
		t.Fatal("both failed → error")
	}
}

// Сервер не смог, затем прямой — блокировка: второго подключения к серверу нет.
func TestRaceNoSecondServerDial(t *testing.T) {
	var d []*fakeConn
	var calls atomic.Int32
	server := func(ctx context.Context) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("wg down")
	}
	_, err := raceDial(context.Background(), 20*rms, 300*rms, dialAfter(100*rms, errBlocked, "direct", &d), server, block)
	if err == nil {
		t.Fatal("both failed → error")
	}
	time.Sleep(50 * rms)
	if calls.Load() != 1 {
		t.Fatalf("server dialed %d times", calls.Load())
	}
}

func TestRaceCanceled(t *testing.T) {
	var d, s []*fakeConn
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * rms); cancel() }()
	_, err := raceDial(ctx, time.Second, 2500*rms, dialAfter(time.Hour, nil, "direct", &d), dialAfter(time.Hour, nil, "server", &s), block)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

// Подключение с ошибкой, вернувшее интерфейс с нулевым указателем внутри
// (как gonet при неудаче), не закрывается — иначе падение процесса.
func TestRaceTypedNilOnError(t *testing.T) {
	var d []*fakeConn
	server := func(ctx context.Context) (net.Conn, error) {
		var c *fakeConn
		return c, errors.New("wg dial failed") // net.Conn(nil *fakeConn) != nil
	}
	direct := dialAfter(400*rms, nil, "direct", &d)
	res, err := raceDial(context.Background(), 20*rms, 2*time.Second, direct, server, block)
	if err != nil || res.Server {
		t.Fatalf("direct must win after server error: %+v %v", res, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * rms); cancel() }()
	_, _ = raceDial(ctx, 10*rms, time.Second, dialAfter(time.Hour, nil, "direct", &d), server, block)
	time.Sleep(100 * rms) // drain-горутины не должны паниковать
}
