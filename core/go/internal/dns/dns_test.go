package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"dev.zvpn/core/internal/dialer"
	"dev.zvpn/core/internal/stats"
)

func query(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// fakeServer отвечает на A-запросы адресом 142.250.1.1 через CNAME.
func fakeServer(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, _ := p.Start(buf[:n])
			q, _ := p.Question()
			h.Response = true
			b := dnsmessage.NewBuilder(nil, h)
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			cname := dnsmessage.MustNewName("edge.example.net.")
			b.CNAMEResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.CNAMEResource{CNAME: cname})
			b.AResource(dnsmessage.ResourceHeader{Name: cname, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{142, 250, 1, 1}})
			out, _ := b.Finish()
			pc.WriteTo(out, from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func newForwarder() (*Forwarder, *stats.Counters) {
	st := &stats.Counters{}
	return NewForwarder(dialer.New(func(int) bool { return true }), st), st
}

func TestExchangeFailoverAndNames(t *testing.T) {
	good := fakeServer(t)
	// Порт без сервера: ответа не будет (или будет ICMP «порт закрыт»).
	dead := netip.MustParseAddrPort("127.0.0.1:9")
	f, st := newForwarder()
	f.SetUpstreams([]netip.AddrPort{dead, good})

	resp, err := f.Exchange(context.Background(), query(t, "www.youtube.com."))
	if err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0x12 || resp[1] != 0x34 {
		t.Fatal("wrong id")
	}
	if got := f.Names().Lookup(netip.MustParseAddr("142.250.1.1")); got != "www.youtube.com" {
		t.Fatalf("name %q", got)
	}
	// Следующий запрос сразу идёт на ответивший сервер.
	start := time.Now()
	if _, err := f.Exchange(context.Background(), query(t, "a.example.")); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("preferred server was not used first")
	}
	if st.DNSQueries.Load() != 2 || st.DNSFailures.Load() != 0 {
		t.Fatalf("stats %+v", st.Snapshot())
	}
}

func TestNoUpstreams(t *testing.T) {
	f, st := newForwarder()
	if _, err := f.Exchange(context.Background(), query(t, "x.example.")); err == nil {
		t.Fatal("expected error")
	}
	if st.DNSFailures.Load() != 1 {
		t.Fatal("failure not counted")
	}
}

func TestServfail(t *testing.T) {
	q := query(t, "blocked.example.")
	r := servfail(q)
	var p dnsmessage.Parser
	h, err := p.Start(r)
	if err != nil || !h.Response || h.RCode != dnsmessage.RCodeServerFailure || h.ID != 0x1234 {
		t.Fatalf("header %+v err %v", h, err)
	}
	if x, err := p.Question(); err != nil || x.Name.String() != "blocked.example." {
		t.Fatalf("question %v %v", x, err)
	}
}

func TestParseServers(t *testing.T) {
	got := ParseServers(" 192.168.88.1, 2001:db8::1 ,bad,")
	if len(got) != 2 || got[0].String() != "192.168.88.1:53" || got[1].Port() != 53 {
		t.Fatalf("%v", got)
	}
}

func TestNamesEviction(t *testing.T) {
	n := NewNames(2)
	n.put(netip.MustParseAddr("1.1.1.1"), "a")
	n.put(netip.MustParseAddr("2.2.2.2"), "b")
	n.put(netip.MustParseAddr("3.3.3.3"), "c")
	if n.Lookup(netip.MustParseAddr("1.1.1.1")) != "" || n.Lookup(netip.MustParseAddr("3.3.3.3")) != "c" {
		t.Fatal("eviction")
	}
}
