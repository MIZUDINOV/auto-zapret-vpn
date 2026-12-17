package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestLookupIP(t *testing.T) {
	f, _ := newForwarder()
	f.SetUpstreams([]netip.AddrPort{fakeServer(t)})
	got, err := f.LookupIP(context.Background(), "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || got[0] != netip.MustParseAddr("142.250.1.1") {
		t.Fatalf("addrs %v", got)
	}
	// Адрес не спрашиваем у DNS.
	got, err = f.LookupIP(context.Background(), "::ffff:203.0.113.7")
	if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("literal: %v %v", got, err)
	}
}

// Режим WIREGUARD: запросы приложений — только через сервер, а адрес самого
// сервера (LookupIP) — через DNS сети.
func TestViaTunnel(t *testing.T) {
	f, _ := newForwarder()
	network := fakeServer(t)
	f.SetUpstreams([]netip.AddrPort{network})
	tunnelDNS := netip.MustParseAddrPort("10.9.0.1:53") // «DNS из конфига»
	inTunnel := fakeServer(t)
	var viaDials []netip.AddrPort
	f.SetVia(&Via{
		Servers: []netip.AddrPort{tunnelDNS},
		DialUDP: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			viaDials = append(viaDials, dst)
			var d net.Dialer
			return d.DialContext(ctx, "udp", inTunnel.String()) // «туннель» ведёт к своему серверу
		},
	})
	if _, err := f.Exchange(context.Background(), query(t, "rutracker.org.")); err != nil {
		t.Fatal(err)
	}
	if len(viaDials) != 1 || viaDials[0] != tunnelDNS {
		t.Fatalf("app query must go through the tunnel to %s, dials %v", tunnelDNS, viaDials)
	}
	if got := f.Names().Lookup(netip.MustParseAddr("142.250.1.1")); got != "rutracker.org" {
		t.Fatalf("names must be learned via tunnel too: %q", got)
	}
	if _, err := f.LookupIP(context.Background(), "vpn.example.com"); err != nil {
		t.Fatal(err)
	}
	if len(viaDials) != 1 {
		t.Fatal("LookupIP (server endpoint) must not go through the tunnel")
	}
	f.SetVia(nil)
	if _, err := f.Exchange(context.Background(), query(t, "a.example.")); err != nil || len(viaDials) != 1 {
		t.Fatalf("after SetVia(nil) queries go to the network: %v", err)
	}
}

func TestLookupIPNoUpstreams(t *testing.T) {
	f, _ := newForwarder()
	if _, err := f.LookupIP(context.Background(), "vpn.example.com"); err == nil {
		t.Fatal("expected error without DNS servers")
	}
}

// AUTO: через сервер — только имена, трафик к которым идёт через сервер;
// сервер не ответил — DNS сети.
func TestServerViaPerName(t *testing.T) {
	f, _ := newForwarder()
	network := fakeServer(t)
	f.SetUpstreams([]netip.AddrPort{network})
	inTunnel := fakeServer(t)
	var viaDials int
	up := true
	f.SetServerVia(&Via{
		Servers: []netip.AddrPort{netip.MustParseAddrPort("10.9.0.1:53")},
		DialUDP: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			viaDials++
			if !up {
				return nil, errors.New("wg down")
			}
			var d net.Dialer
			return d.DialContext(ctx, "udp", inTunnel.String())
		},
	}, func(name string) bool { return strings.HasSuffix(name, "instagram.com") })
	ctx := context.Background()
	if _, err := f.Exchange(ctx, query(t, "www.youtube.com.")); err != nil || viaDials != 0 {
		t.Fatalf("direct name must use network DNS: %v dials %d", err, viaDials)
	}
	if _, err := f.Exchange(ctx, query(t, "b.i.instagram.com.")); err != nil || viaDials != 1 {
		t.Fatalf("server-routed name must use server DNS: %v dials %d", err, viaDials)
	}
	up = false
	if _, err := f.Exchange(ctx, query(t, "i.instagram.com.")); err != nil {
		t.Fatalf("server DNS down → network DNS: %v", err)
	}
	f.SetServerVia(nil, nil)
	before := viaDials
	if _, err := f.Exchange(ctx, query(t, "www.instagram.com.")); err != nil || viaDials != before {
		t.Fatal("after SetServerVia(nil) — network DNS")
	}
}
