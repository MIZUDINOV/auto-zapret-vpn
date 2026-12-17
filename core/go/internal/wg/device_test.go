package wg

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"golang.org/x/crypto/curve25519"

	"dev.zvpn/core/internal/wg/netstack"
)

func keypair(t *testing.T) (priv, pub []byte) {
	t.Helper()
	priv = make([]byte, 32)
	rand.Read(priv)
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

// server — «сервер WireGuard» на 127.0.0.1 со своим стеком: HTTP на :80 и
// UDP-эхо на :7 по адресу 10.9.0.1 внутри туннеля.
func server(t *testing.T, clientPub []byte) (pub []byte, port int) {
	pub, port, _ = serverNet(t, clientPub)
	return pub, port
}

// serverNet — server и его стек внутри туннеля (для своих служб теста).
func serverNet(t *testing.T, clientPub []byte) (pub []byte, port int, tnet *netstack.Net) {
	t.Helper()
	priv, pub := keypair(t)
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	err = dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nallowed_ip=10.9.0.2/32\n", priv, clientPub))
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	dump, _ := dev.IpcGet()
	for line := range strings.SplitSeq(dump, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			fmt.Sscan(v, &port)
		}
	}
	if port == 0 {
		t.Fatal("server listen port unknown")
	}

	ln, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1024)
				c.Read(buf)
				io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\nhello через WireGuard")
			}()
		}
	}()
	pc, err := tnet.ListenUDP(&net.UDPAddr{Port: 7})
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
			pc.WriteTo(buf[:n], from)
		}
	}()
	return pub, port, tnet
}

// udpService — UDP-служба на 10.9.0.1:port внутри туннеля: отвечает эхом,
// пока answer истинно (nil — никогда), иначе молча принимает.
func udpService(t *testing.T, tnet *netstack.Net, port int, answer *atomic.Bool) {
	t.Helper()
	pc, err := tnet.ListenUDP(&net.UDPAddr{Port: port})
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
			if answer != nil && answer.Load() {
				if port == 53 && n > 2 {
					buf[2] |= 0x80 // ответ DNS (QR), как у настоящего резолвера
				}
				pc.WriteTo(buf[:n], from)
			}
		}
	}()
}

// livenessDevice — клиент к тестовому серверу с DNS 10.9.0.1 (ответчик —
// dnsOn) и молчащим портом 9.
func livenessDevice(t *testing.T, dnsOn *atomic.Bool) *Device {
	t.Helper()
	cPriv, cPub := keypair(t)
	sPub, port, tnet := serverNet(t, cPub)
	udpService(t, tnet, 53, dnsOn)
	udpService(t, tnet, 9, nil) // discard: принимает, не отвечает
	text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = localhost:%d\n",
		base64.StdEncoding.EncodeToString(cPriv), base64.StdEncoding.EncodeToString(sPub), port)
	cfg, issues := Parse(text)
	if cfg == nil {
		t.Fatalf("parse: %v", issues)
	}
	local := func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	d, err := Start(cfg, "тест", func(int) bool { return true }, local)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

func waitFor(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: не дождались за %s", what, limit)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Живость пути: проба при старте — «отвечает»; пакеты уходят без ответа →
// проба → без ответа probeTimeout — «не отвечает»; сервер ожил — повтор пробы
// возвращает «отвечает». Простой туннель после ответа пробы не шлёт новых проб.
func TestDeviceLiveness(t *testing.T) {
	if testing.Short() {
		t.Skip("секунды ожидания проб")
	}
	var dnsOn atomic.Bool
	dnsOn.Store(true)
	d := livenessDevice(t, &dnsOn)
	waitFor(t, "ответ на пробу при старте", 3*time.Second, func() bool { return d.live.proven.Load() && d.live.epStart.Load() == 0 })
	if !d.Healthy() {
		t.Fatal("probe answered → healthy")
	}
	// Простой туннель: ответ пробы не порождает новых проб (ICMP на закрытый порт).
	n := d.live.probes.Load()
	time.Sleep(probeQuiet + 2*watchTick + time.Second)
	if d.live.epStart.Load() != 0 || d.live.probes.Load() != n {
		t.Fatalf("idle tunnel keeps probing: probes %d → %d", n, d.live.probes.Load())
	}

	// Сервер замолчал: приложение шлёт — ответа нет.
	dnsOn.Store(false)
	u, err := d.DialUDP(context.Background(), netip.MustParseAddrPort("10.9.0.1:9"))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.Write([]byte("в пустоту"))
	t0 := time.Now()
	waitFor(t, "«не отвечает»", probeQuiet+probeTimeout+2*watchTick+time.Second, func() bool { return !d.Healthy() })
	if el := time.Since(t0); el < probeQuiet+probeTimeout-watchTick {
		t.Fatalf("«не отвечает» раньше пробы и её срока: %s", el)
	}

	// Сервер ожил: повтор пробы (первые — через секунду) получает ответ.
	dnsOn.Store(true)
	waitFor(t, "«снова отвечает»", kickEvery+2*watchTick+time.Second, d.Healthy)
}

// DNS из конфига молчит с самого начала, а сервер жив: проба не мерило
// (ни разу не ответила) — живость по рукопожатию, без ложного «не отвечает».
func TestDeviceLivenessSilentDNS(t *testing.T) {
	if testing.Short() {
		t.Skip("секунды ожидания проб")
	}
	var dnsOn atomic.Bool
	d := livenessDevice(t, &dnsOn)
	u, err := d.DialUDP(context.Background(), netip.MustParseAddrPort("10.9.0.1:9"))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.Write([]byte("в пустоту"))
	time.Sleep(probeQuiet + probeTimeout + 2*watchTick + time.Second)
	if d.live.proven.Load() || !d.Healthy() {
		t.Fatalf("silent config DNS, live server: proven=%v healthy=%v", d.live.proven.Load(), d.Healthy())
	}
}

func TestDeviceEndToEnd(t *testing.T) {
	cPriv, cPub := keypair(t)
	sPub, port := server(t, cPub)
	text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = localhost:%d\n",
		base64.StdEncoding.EncodeToString(cPriv), base64.StdEncoding.EncodeToString(sPub), port)
	cfg, issues := Parse(text)
	if cfg == nil {
		t.Fatalf("config: %+v", issues)
	}
	resolved := 0
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		resolved++
		if host != "localhost" {
			return nil, fmt.Errorf("unexpected host %s", host)
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	protected := 0
	d, err := Start(cfg, "тест", func(int) bool { protected++; return true }, resolve)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if resolved != 1 {
		t.Fatalf("endpoint name resolved %d times", resolved)
	}
	if st := d.Status(); !st.Up || st.Endpoint != fmt.Sprintf("localhost:%d (127.0.0.1:%d)", port, port) {
		t.Fatalf("status: %+v", st)
	}
	// Рукопожатие — само, без трафика приложений (толчок при старте): иначе UI
	// не смог бы показать «подключён», пока ничего не открыто.
	deadline := time.Now().Add(5 * time.Second)
	for d.Status().HandshakeAgeSec < 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if st := d.Status(); st.HandshakeAgeSec < 0 {
		t.Fatalf("no handshake without app traffic: %+v", st)
	}
	if !d.Healthy() {
		t.Fatal("fresh handshake → healthy")
	}
	if d.ServerHeard(time.Minute) {
		t.Fatal("handshake only, no data from the server yet → not heard")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := d.DialTCP(ctx, netip.MustParseAddrPort("10.9.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	body, _ := io.ReadAll(c)
	c.Close()
	if !strings.HasSuffix(string(body), "hello через WireGuard") {
		t.Fatalf("http over wg: %q", body)
	}

	u, err := d.DialUDP(ctx, netip.MustParseAddrPort("10.9.0.1:7"))
	if err != nil {
		t.Fatal(err)
	}
	u.Write([]byte("ping"))
	u.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	n, err := u.Read(buf)
	u.Close()
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("udp echo over wg: %q %v", buf[:n], err)
	}

	st := d.Status()
	if st.HandshakeAgeSec < 0 || st.HandshakeAgeSec > 10 || st.Rx == 0 || st.Tx == 0 {
		t.Fatalf("status after traffic: %+v", st)
	}
	if !d.ServerHeard(5 * time.Second) {
		t.Fatal("data came from the server just now → heard")
	}

	// Смена сети: тот же адрес — только пересоздание сокетов, туннель жив.
	d.Rebind()
	c, err = d.DialTCP(ctx, netip.MustParseAddrPort("10.9.0.1:80"))
	if err != nil {
		t.Fatalf("after rebind: %v", err)
	}
	c.Close()
	if resolved != 2 {
		t.Fatalf("rebind must re-resolve the endpoint name, resolved %d", resolved)
	}

	// Адрес, которого нет в туннеле (IPv6 без адреса v6), — быстрая ошибка, а не ожидание.
	start := time.Now()
	if _, err := d.DialTCP(ctx, netip.MustParseAddrPort("[2001:db8::1]:443")); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("ipv6 without v6 address: err=%v after %s", err, time.Since(start))
	}
}

func TestStartFailsOnUnresolvableEndpoint(t *testing.T) {
	text := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=vpn.example.com:51820\n", privKey, pubKey)
	cfg, _ := Parse(text)
	_, err := Start(cfg, "x", nil, func(context.Context, string) ([]netip.Addr, error) {
		return nil, fmt.Errorf("NXDOMAIN")
	})
	if err == nil || !strings.Contains(err.Error(), "vpn.example.com") {
		t.Fatalf("want resolve error naming the host, got %v", err)
	}
}

func TestRedactPeer(t *testing.T) {
	got := redact("%s - Sending handshake initiation", "peer(AbCd…WxYz)")
	if strings.Contains(got, "AbCd") || !strings.Contains(got, "сервер") {
		t.Fatalf("redact: %q", got)
	}
}

func TestTimingOf(t *testing.T) {
	wg := timingOf(&Config{})
	if wg.kickAfter != 120*time.Second || wg.staleAfter != 180*time.Second || wg.connectTimeout != 15*time.Second {
		t.Fatalf("plain WireGuard thresholds changed: %+v", wg)
	}
	// AmneziaWG 3 с долгими таймерами: здоровый туннель не должен краснеть
	// до того, как библиотека сама обновит ключи.
	awg := timingOf(&Config{AWG: AWG{RekeyAfterTime: Range{280, 300}, RejectAfterTime: Range{350, 400}, RekeyTimeout: Range{8, 10}}})
	if awg.kickAfter != 300*time.Second || awg.staleAfter != 360*time.Second || awg.connectTimeout != 30*time.Second {
		t.Fatalf("awg thresholds: %+v", awg)
	}
}

func TestKickTarget(t *testing.T) {
	mk := func(dns, allowed string) *Config {
		c := &Config{Peers: []Peer{{}}}
		if dns != "" {
			c.DNS = []netip.Addr{netip.MustParseAddr(dns)}
		}
		for _, a := range strings.Split(allowed, ",") {
			c.Peers[0].AllowedIPs = append(c.Peers[0].AllowedIPs, netip.MustParsePrefix(a))
		}
		return c
	}
	cases := []struct{ dns, allowed, want string }{
		{"10.8.0.1", "0.0.0.0/0", "10.8.0.1:53"}, // DNS из конфига
		{"", "0.0.0.0/0,::/0", "1.1.1.1:53"},     // полный туннель без DNS
		{"8.8.8.8", "10.0.0.0/8", "10.0.0.1:9"},  // DNS вне туннеля — первый адрес подсети
		{"", "192.168.5.7/32", "192.168.5.7:9"},  // /32: сам этот адрес
	}
	for _, tc := range cases {
		if got := kickTarget(mk(tc.dns, tc.allowed)).String(); got != tc.want {
			t.Errorf("kickTarget(dns=%q, allowed=%q) = %s, want %s", tc.dns, tc.allowed, got, tc.want)
		}
	}
	// Туннель только IPv4, DNS IPv6 первым (так выгружает Amnezia): проба —
	// на IPv4-DNS, иначе её некуда было бы отправить.
	c := mk("2606:4700:4700::1111", "0.0.0.0/0,::/0")
	c.DNS = append(c.DNS, netip.MustParseAddr("1.0.0.1"))
	c.Addresses = []netip.Prefix{netip.MustParsePrefix("10.30.0.5/32")}
	if got := kickTarget(c).String(); got != "1.0.0.1:53" {
		t.Errorf("IPv4-only tunnel, IPv6 DNS first: %s", got)
	}
	c.DNS = c.DNS[:1] // только IPv6-DNS — запасной 1.1.1.1
	if got := kickTarget(c).String(); got != "1.1.1.1:53" {
		t.Errorf("IPv4-only tunnel, only IPv6 DNS: %s", got)
	}
}
