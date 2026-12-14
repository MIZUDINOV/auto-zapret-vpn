package relay

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// tcpPair возвращает два конца настоящего TCP-соединения через loopback.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

func TestTCPHalfClose(t *testing.T) {
	app, client := tcpPair(t)    // приложение ↔ стек
	remote, server := tcpPair(t) // ядро ↔ сервер
	var up, down atomic.Int64
	flow := &Flow{}

	done := make(chan Result, 1)
	go func() {
		done <- TCP(client, remote, Opts{Flow: flow, Up: []*atomic.Int64{&up}, Down: []*atomic.Int64{&down}})
	}()

	// Приложение отправляет запрос и закрывает запись (как HTTP/1.0-клиент).
	app.Write([]byte("hello"))
	app.CloseWrite()

	got, err := io.ReadAll(server)
	if err != nil || string(got) != "hello" {
		t.Fatalf("server got %q, %v", got, err)
	}
	// Сервер отвечает уже после полузакрытия со стороны приложения.
	server.Write([]byte("world!"))
	server.CloseWrite()

	got, err = io.ReadAll(app)
	if err != nil || string(got) != "world!" {
		t.Fatalf("app got %q, %v", got, err)
	}

	select {
	case res := <-done:
		if res.Err != nil || res.Up != 5 || res.Down != 6 || res.FirstEOF != SideApp {
			t.Fatalf("result %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not finish")
	}
	if up.Load() != 5 || down.Load() != 6 || flow.Up.Load() != 5 {
		t.Fatalf("counters up=%d down=%d flow=%d", up.Load(), down.Load(), flow.Up.Load())
	}
}

// Сброс со стороны сервера должен дойти до приложения сбросом, а не тихим FIN.
func TestTCPServerResetIsPropagated(t *testing.T) {
	app, client := tcpPair(t)
	remote, server := tcpPair(t)
	done := make(chan Result, 1)
	go func() { done <- TCP(client, remote, Opts{}) }()

	app.Write([]byte("x"))
	buf := make([]byte, 1)
	io.ReadFull(server, buf)
	server.SetLinger(0)
	server.Close() // RST от сервера

	var res Result
	select {
	case res = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not finish after remote reset")
	}
	if res.ErrSide != SideServer || res.Err == nil {
		t.Fatalf("result %+v", res)
	}
	app.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := app.Read(buf)
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("app must see a reset, got %v", err)
	}
}

func TestTCPHalfCloseIdle(t *testing.T) {
	app, client := tcpPair(t)
	remote, server := tcpPair(t)
	_ = server
	done := make(chan Result, 1)
	go func() { done <- TCP(client, remote, Opts{HalfCloseIdle: 300 * time.Millisecond}) }()

	app.CloseWrite() // приложение закончило, сервер молчит и не закрывается
	select {
	case res := <-done:
		if !errors.Is(res.Err, ErrHalfCloseIdle) {
			t.Fatalf("result %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("half-closed idle connection was not closed")
	}
}

func TestUDPIdleTimeout(t *testing.T) {
	appSide, client := net.Pipe()
	remote, serverSide := net.Pipe()
	defer appSide.Close()
	defer serverSide.Close()
	var up, down atomic.Int64

	done := make(chan Result, 1)
	start := time.Now()
	go func() {
		done <- UDP(client, remote, 200*time.Millisecond, Opts{Up: []*atomic.Int64{&up}, Down: []*atomic.Int64{&down}})
	}()

	go func() {
		buf := make([]byte, 64)
		n, _ := serverSide.Read(buf)
		serverSide.Write(buf[:n]) // эхо
	}()
	appSide.Write([]byte("ping"))
	buf := make([]byte, 64)
	n, _ := appSide.Read(buf)
	if string(buf[:n]) != "ping" {
		t.Fatalf("echo %q", buf[:n])
	}

	select {
	case res := <-done:
		if res.Err != nil {
			t.Fatalf("unexpected error %v", res.Err)
		}
		if el := time.Since(start); el < 200*time.Millisecond || el > 2*time.Second {
			t.Fatalf("idle close after %v", el)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("udp relay did not stop on idle")
	}
	if up.Load() != 4 || down.Load() != 4 {
		t.Fatalf("counters up=%d down=%d", up.Load(), down.Load())
	}
}

// Байты, прочитанные до relay, уходят первыми и учитываются в счётчиках.
func TestTCPPrefixes(t *testing.T) {
	app, client := tcpPair(t)
	remote, server := tcpPair(t)
	var up, down atomic.Int64
	done := make(chan Result, 1)
	go func() {
		done <- TCP(client, remote, Opts{PrefixUp: []byte("HEL"), PrefixDown: []byte("SRV:"),
			Up: []*atomic.Int64{&up}, Down: []*atomic.Int64{&down}})
	}()
	app.Write([]byte("LO"))
	app.CloseWrite()
	got, _ := io.ReadAll(server)
	if string(got) != "HELLO" {
		t.Fatalf("server got %q", got)
	}
	server.Write([]byte("ok"))
	server.CloseWrite()
	got, _ = io.ReadAll(app)
	if string(got) != "SRV:ok" {
		t.Fatalf("app got %q", got)
	}
	res := <-done
	if res.Up != 5 || res.Down != 6 || up.Load() != 5 || down.Load() != 6 {
		t.Fatalf("res %+v up %d down %d", res, up.Load(), down.Load())
	}
}

// waitFor ждёт выполнения условия до 2 с.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("не дождались: %s", what)
}

// DownWriteAt ненулевой, пока запись приложению висит (приложение не читает),
// и 0 после её завершения и после конца relay.
func TestTCPDownWriteAt(t *testing.T) {
	app, client := net.Pipe()    // net.Pipe: запись ждёт, пока другая сторона прочтёт
	remote, server := net.Pipe() // ядро ↔ сервер
	defer app.Close()
	defer server.Close()
	flow := &Flow{}
	start := time.Now().UnixNano()
	done := make(chan Result, 1)
	go func() { done <- TCP(client, remote, Opts{Flow: flow, PrefixDown: []byte("SRV:")}) }()

	read := func(want string) {
		t.Helper()
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(app, buf); err != nil || string(buf) != want {
			t.Fatalf("app got %q, %v", buf, err)
		}
	}
	busy := func() bool { return flow.DownWriteAt.Load() != 0 }
	idle := func() bool { return flow.DownWriteAt.Load() == 0 }

	// PrefixDown: приложение не читает — запись висит.
	waitFor(t, "запись PrefixDown", busy)
	if at := flow.DownWriteAt.Load(); at < start || at > time.Now().UnixNano() {
		t.Fatalf("DownWriteAt %d вне [%d, now]", at, start)
	}
	read("SRV:")
	waitFor(t, "сброс после PrefixDown", idle)

	// Кусок сервера: то же в copyCounting.
	go server.Write([]byte("data"))
	waitFor(t, "запись куска сервера", busy)
	time.Sleep(20 * time.Millisecond)
	if !busy() {
		t.Fatal("DownWriteAt сброшен, хотя запись ещё висит")
	}
	read("data")
	waitFor(t, "сброс после куска", idle)

	// Запись висит, приложение закрылось: relay завершается, отметка снята.
	go server.Write([]byte("more"))
	waitFor(t, "вторая запись", busy)
	app.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not finish")
	}
	if !idle() {
		t.Fatalf("DownWriteAt после конца relay = %d", flow.DownWriteAt.Load())
	}
	if flow.Up.Load() != 0 {
		t.Fatalf("вверх ничего не шло, а Up=%d", flow.Up.Load())
	}
}

// ObserveEOF видит штатный конец передачи каждой стороны в момент чтения EOF,
// а не в конце всего соединения (после FIN сервера приложение ещё может писать).
func TestTCPObserveEOF(t *testing.T) {
	app, client := tcpPair(t)
	remote, server := tcpPair(t)
	var mu sync.Mutex
	var sides []string
	eof := make(chan string, 2)
	done := make(chan Result, 1)
	go func() {
		done <- TCP(client, remote, Opts{ObserveEOF: func(side string) {
			mu.Lock()
			sides = append(sides, side)
			mu.Unlock()
			eof <- side
		}})
	}()
	server.Write([]byte("onesie"))
	server.CloseWrite()
	select {
	case s := <-eof:
		if s != SideServer {
			t.Fatalf("первым %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("нет EOF сервера")
	}
	if got, err := io.ReadAll(app); err != nil || string(got) != "onesie" {
		t.Fatalf("app got %q, %v", got, err)
	}
	app.Write([]byte("bye"))
	app.CloseWrite()
	io.ReadAll(server)
	select {
	case res := <-done:
		if res.Err != nil || res.FirstEOF != SideServer {
			t.Fatalf("result %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not finish")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sides) != 2 || sides[1] != SideApp {
		t.Fatalf("стороны %v", sides)
	}
}

// BeforeClose — один раз и пока сокет сервера ещё открыт: при ошибке (сброс
// приложением), при штатном конце обеих сторон.
func TestTCPBeforeClose(t *testing.T) {
	run := func(t *testing.T, finish func(app, server *net.TCPConn)) {
		app, client := tcpPair(t)
		remote, server := tcpPair(t)
		var calls atomic.Int32
		var openAt atomic.Bool
		done := make(chan Result, 1)
		go func() {
			done <- TCP(client, remote, Opts{BeforeClose: func() {
				calls.Add(1)
				// Сокет сервера ещё открыт: чтение его параметров удаётся.
				rc, err := remote.SyscallConn()
				openAt.Store(err == nil && rc.Control(func(uintptr) {}) == nil)
			}})
		}()
		app.Write([]byte("x"))
		buf := make([]byte, 1)
		io.ReadFull(server, buf)
		finish(app, server)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("relay did not finish")
		}
		if calls.Load() != 1 || !openAt.Load() {
			t.Fatalf("вызовов %d, сокет открыт %v", calls.Load(), openAt.Load())
		}
	}
	t.Run("сброс приложением", func(t *testing.T) {
		run(t, func(app, _ *net.TCPConn) { app.SetLinger(0); app.Close() })
	})
	t.Run("штатный конец", func(t *testing.T) {
		run(t, func(app, server *net.TCPConn) {
			app.CloseWrite()
			server.CloseWrite()
			io.ReadAll(app)
		})
	})
	t.Run("сброс сервером", func(t *testing.T) {
		run(t, func(_, server *net.TCPConn) { server.SetLinger(0); server.Close() })
	})
}
