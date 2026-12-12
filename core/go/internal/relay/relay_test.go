package relay

import (
	"io"
	"net"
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
	app, client := tcpPair(t)   // приложение ↔ стек
	remote, server := tcpPair(t) // ядро ↔ сервер
	var up, down atomic.Int64

	done := make(chan Result, 1)
	go func() { done <- TCP(client, remote, &up, &down) }()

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
		if res.Err != nil || res.Up != 5 || res.Down != 6 {
			t.Fatalf("result %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not finish")
	}
	if up.Load() != 5 || down.Load() != 6 {
		t.Fatalf("counters up=%d down=%d", up.Load(), down.Load())
	}
}

func TestTCPResetClosesBoth(t *testing.T) {
	app, client := tcpPair(t)
	remote, server := tcpPair(t)
	done := make(chan Result, 1)
	go func() { done <- TCP(client, remote, nil, nil) }()

	app.Write([]byte("x"))
	buf := make([]byte, 1)
	io.ReadFull(server, buf)
	server.SetLinger(0)
	server.Close() // RST от сервера

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not finish after remote reset")
	}
	app.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := app.Read(buf); err == nil {
		t.Fatal("app connection should be closed")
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
	go func() { done <- UDP(client, remote, 200*time.Millisecond, &up, &down) }()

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
