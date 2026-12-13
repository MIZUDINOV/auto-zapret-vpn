package dns

import (
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"dev.zvpn/core/internal/logx"
)

// DNS через TCP: ответы, пришедшие кусками, учат кэш имён; данные не меняются.
func TestTCPLearner(t *testing.T) {
	f, _ := newForwarder()
	srv, cli := net.Pipe()
	defer srv.Close()
	w := f.WrapTCP(cli)
	m1 := response(t, "a.example.", dnsmessage.TypeA, rr{"a.example.", dnsmessage.TypeA, "1.1.1.1", 300})
	m2 := response(t, "b.example.", dnsmessage.TypeA, rr{"b.example.", dnsmessage.TypeA, "2.2.2.2", 300})
	var stream []byte
	for _, m := range [][]byte{m1, m2} {
		stream = append(stream, byte(len(m)>>8), byte(len(m)))
		stream = append(stream, m...)
	}
	go func() {
		for i := 0; i < len(stream); i += 7 {
			srv.Write(stream[i:min(i+7, len(stream))])
		}
		srv.Close()
	}()
	got, _ := io.ReadAll(w)
	if string(got) != string(stream) {
		t.Fatal("data changed")
	}
	if f.Names().Lookup(netip.MustParseAddr("1.1.1.1")) != "a.example" || f.Names().Lookup(netip.MustParseAddr("2.2.2.2")) != "b.example" {
		t.Fatal("TCP answers not learned")
	}
}

// Поток подменённых ответов на разные имена даёт ограниченное число строк журнала.
func TestSpoofLogBounded(t *testing.T) {
	logx.ResetLimits()
	var lines []string
	logx.SetSinks(func(e logx.Entry) { lines = append(lines, e.Msg) })
	f, st := newForwarder()
	for i := 0; i < 50; i++ {
		q := strings.Repeat("x", i%5+1) + string(rune('a'+i%26)) + ".example."
		f.learn(response(t, q, dnsmessage.TypeA, rr{q, dnsmessage.TypeA, "127.0.0.1", 300}))
	}
	if len(lines) != 1 || st.DNSSuspicious.Load() != 50 {
		t.Fatalf("lines %d suspicious %d", len(lines), st.DNSSuspicious.Load())
	}
	_ = time.Second
}
