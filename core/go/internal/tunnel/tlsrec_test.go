package tunnel

import "testing"

func TestTLSTracker(t *testing.T) {
	var tr tlsTracker
	rec := func(n int) []byte { return append([]byte{0x17, 3, 3, byte(n >> 8), byte(n)}, make([]byte, n)...) }
	tr.Feed(rec(100)[:50]) // запись начата
	if !tr.Incomplete() {
		t.Fatal("mid-record not detected")
	}
	tr.Feed(rec(100)[50:])
	if tr.Incomplete() {
		t.Fatal("complete record reported incomplete")
	}
	tr.Feed(rec(10)[:3]) // заголовок разорван
	if !tr.Incomplete() {
		t.Fatal("split header")
	}
	var bad tlsTracker
	bad.Feed([]byte("HTTP/1.1 200 OK\r\n"))
	if bad.Incomplete() {
		t.Fatal("non-TLS tracked")
	}
}

func TestTLSTrackerBig(t *testing.T) {
	var tr tlsTracker
	tr.Feed(tlsRec(250))
	tr.Feed(tlsRec(40))
	if tr.Big() != 0 || tr.Records() != 2 {
		t.Fatal(tr.Big(), tr.Records())
	}
	b := tlsRec(16000)
	tr.Feed(b[:10]) // заголовок уже виден
	if tr.Big() != 1 || !tr.Incomplete() {
		t.Fatal(tr.Big())
	}
}
