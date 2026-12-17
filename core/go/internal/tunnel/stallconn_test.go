package tunnel

import (
	"net"
	"sync/atomic"
	"testing"
)

func TestAfterBytes(t *testing.T) {
	a, b := net.Pipe()
	go func() {
		for range 4 {
			b.Write(make([]byte, 100))
		}
	}()
	var fired atomic.Int32
	c := newAfterBytes(a, 150, func() { fired.Add(1) })
	buf := make([]byte, 100)
	c.Read(buf)
	if fired.Load() != 0 {
		t.Fatal("hook before the limit")
	}
	c.Read(buf)
	c.Read(buf)
	if fired.Load() != 1 {
		t.Fatalf("hook must fire exactly once, fired %d", fired.Load())
	}
}
