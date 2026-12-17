//go:build linux

package tunnel

import (
	"net"
	"testing"
	"time"
)

// После фильтра соединение «глохнет»: отправленное сервером не доходит.
func TestBlackhole(t *testing.T) {
	ln, accepted := listen(t)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := <-accepted
	defer srv.Close()
	srv.Write([]byte("before"))
	buf := make([]byte, 16)
	c.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := c.Read(buf); err != nil || string(buf[:n]) != "before" {
		t.Fatalf("before filter: %q %v", buf[:n], err)
	}
	if err := blackhole(c); err != nil {
		t.Fatal(err)
	}
	srv.Write([]byte("after"))
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("data passed the filter: %q", buf[:n])
	}
}
