package wg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"dev.zvpn/core/internal/wg/netstack"
)

var hpKey = testKey(150) // HeaderProtectionKey для тестов

// awgDevice — параметры [Interface] как у настоящего конфига AmneziaWG 3.1
// (структура — от провайдера, значения и ключи — тестовые).
const awgDevice = `Jc = 5
Jmin = 10
Jmax = 50
S1 = 74
S2 = 78
S3 = 38
S4 = 12
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = %s
ContentPaddingAddition = 10-100
RekeyAfterTime = 100-120
RekeyTimeout = 3-5
RejectAfterTime = 150-180
KeepaliveTimeout = 5-15
MaxHandshakeAttempts = 15-20
RandomTrailers = on
DisableCookies = on
I1 = <r 2><b 0x858000010001000000000000><t>
`

func awgConfig() string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.30.0.151/32\nDNS = 10.30.0.1, 8.8.4.4\nMTU = 1280\n"+awgDevice+
		"\n\n[Peer]\nPresharedKey = %s\nPublicKey = %s\nEndpoint = vpn.example.com:443\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25-35\n",
		privKey, hpKey, pskKey, pubKey)
}

func TestParseAWG(t *testing.T) {
	r := Check(awgConfig())
	if !r.OK {
		t.Fatalf("AmneziaWG 3.1 config rejected: %+v", r.Issues)
	}
	if len(r.Issues) != 0 {
		t.Fatalf("unexpected issues: %+v", r.Issues)
	}
	if r.Summary.Protocol != "AmneziaWG 3.1" || r.Summary.MTU != 1280 || !r.Summary.FullTunnel {
		t.Fatalf("summary: %+v", r.Summary)
	}
	c, _ := Parse(awgConfig())
	a := c.AWG
	if a.Jc != 5 || a.Jmin != 10 || a.Jmax != 50 || a.S != [4]uint32{74, 78, 38, 12} ||
		a.H != [4]Range{{1, 1}, {2, 2}, {3, 3}, {4, 4}} || a.HeaderProtection == nil ||
		a.ContentPadding != (Range{10, 100}) || a.MaxHandshakes != (Range{15, 20}) || !a.RandomTrailers || !a.DisableCookies {
		t.Fatalf("awg: %+v", a)
	}
	if c.Peers[0].Keepalive != (Range{25, 35}) {
		t.Fatalf("keepalive range: %+v", c.Peers[0].Keepalive)
	}
}

func TestAWGVersions(t *testing.T) {
	base := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\n%%s[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=1.2.3.4:1\n", privKey, pubKey)
	cases := []struct{ dev, want string }{
		{"", "WireGuard"},
		{"Jc=4\nJmin=40\nJmax=70\nS1=15\nS2=20\nH1=11\nH2=22\nH3=33\nH4=44\n", "AmneziaWG"},
		{"S3=10\nS4=4\n", "AmneziaWG 2"},
		{"I1=<b 0x01>\n", "AmneziaWG 1.5"},
		{"H1=100-200\nH2=300\nH3=400\nH4=500\n", "AmneziaWG 2"},
		{"H1=0\n", "AmneziaWG"},
		{"S1=12\nS2=12\nS3=12\nS4=12\nHeaderProtectionKey=" + hpKey + "\n", "AmneziaWG 3"},
		{"RejectAfterTime=150-180\n", "AmneziaWG 3"},
		{"DisableCookies=on\n", "AmneziaWG 3.1"},
	}
	for _, tc := range cases {
		r := Check(fmt.Sprintf(base, tc.dev))
		if !r.OK || r.Summary.Protocol != tc.want {
			t.Errorf("%q: ok=%v protocol=%v issues=%+v", tc.dev, r.OK, r.Summary, r.Issues)
		}
	}
}

func TestAWGUAPI(t *testing.T) {
	c, _ := Parse(awgConfig())
	got, err := c.UAPI([]netip.AddrPort{netip.MustParseAddrPort("203.0.113.7:443")})
	if err != nil {
		t.Fatal(err)
	}
	h := func(b64 string) string { b, _ := base64.StdEncoding.DecodeString(b64); return hex.EncodeToString(b) }
	want := "private_key=" + h(privKey) + "\n" +
		"jc=5\njmin=10\njmax=50\ns1=74\ns2=78\ns3=38\ns4=12\nh1=1\nh2=2\nh3=3\nh4=4\n" +
		"i1=<r 2><b 0x858000010001000000000000><t>\n" +
		"header_protection_key=" + h(hpKey) + "\n" +
		"content_padding_addition=10-100\nrekey_after_time=100-120\nrekey_timeout=3-5\nreject_after_time=150-180\n" +
		"keepalive_timeout=5-15\nmax_handshake_attempts=15-20\nrandom_trailers=true\ndisable_cookies=true\n" +
		"replace_peers=true\npublic_key=" + h(pubKey) + "\npreshared_key=" + h(pskKey) + "\n" +
		"endpoint=203.0.113.7:443\npersistent_keepalive_interval=25-35\nreplace_allowed_ips=true\n" +
		"allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n"
	if got != want {
		t.Fatalf("UAPI:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(got, "\n\n") {
		t.Fatal("blank line would end IpcSet early")
	}
}

func TestAWGErrors(t *testing.T) {
	mk := func(dev string) string {
		return fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\n%s[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=1.2.3.4:1\n", privKey, dev, pubKey)
	}
	cases := []struct {
		name, dev string
		line      int
		want      string
	}{
		{"jmin>jmax", "Jmin=60\nJmax=50\n", 4, "Jmin (60) больше Jmax (50)"},
		{"h overlap", "H1=100-200\nH2=150\n", 5, "H2 (150) пересекается с H1 (100-200)"},
		{"h vs default", "H1=3\n", 4, "H3 (3, по умолчанию) пересекается с H1 (3)"},
		{"hpk needs s>=12", "S1=12\nS2=12\nS3=12\nS4=8\nHeaderProtectionKey=" + hpKey + "\n", 8, "S4 = 8"},
		{"hpk without s", "HeaderProtectionKey=" + hpKey + "\n", 4, "S1 = 0"},
		{"bad hpk", "HeaderProtectionKey=abc\n", 4, "HeaderProtectionKey: неверный ключ"},
		{"bool", "RandomTrailers=maybe\n", 4, "нужно on или off"},
		{"range reversed", "ContentPaddingAddition=100-10\n", 4, "число или диапазон"},
		{"range text", "RekeyTimeout=soon\n", 4, "RekeyTimeout"},
		{"s too big", "S1=70000\n", 4, "от 0 до 65535"},
		{"jc negative", "Jc=-1\n", 4, "Jc"},
		{"tag unknown", "I1=<x 1>\n", 4, "неизвестный тег <x>"},
		{"tag odd hex", "I1=<b 0x123>\n", 4, "нечётное"},
		{"tag no len", "I1=<r>\n", 4, "нужна длина"},
		{"tag unclosed", "I1=<b 0x12\n", 4, "не закрыт"},
		{"dup", "Jc=1\nJc=2\n", 5, "повторно"},
		// Ниже — конфиги, которые проходили проверку библиотекой, но роняли
		// процесс или не давали рукопожатия при подключении.
		{"jc batch", "Jc=128\nJmax=10\n", 4, "больше 128"},
		{"jc with I", "Jc=123\nJmax=10\nI1=<b 0x01>\nI2=<b 0x01>\nI3=<b 0x01>\nI4=<b 0x01>\nI5=<b 0x01>\n", 4, "пакетами I (5)"},
		{"s4 huge", "S4=65520\n", 4, "S4 (65520) слишком велик"},
		{"s4 vs mtu", "S4=64300\n", 4, "не помещается"},
		{"s1 huge", "S1=65400\n", 4, "S1 (65400) слишком велик"},
		{"i huge", "I1=<r 65535>\n", 4, "больше предельного UDP"},
		{"jmax huge", "Jc=4\nJmax=65510\n", 5, "больше предельного UDP"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Check(mk(tc.dev))
			if r.OK {
				t.Fatalf("accepted: %+v", r.Issues)
			}
			for _, is := range r.Issues {
				if is.Severity == SevError && is.Line == tc.line && strings.Contains(is.Msg, tc.want) {
					return
				}
			}
			t.Fatalf("want error at line %d containing %q, got %+v", tc.line, tc.want, r.Issues)
		})
	}
	// Ключ защиты заголовков не попадает ни в одно сообщение.
	r := Check(mk("HeaderProtectionKey=" + hpKey + "\n"))
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), hpKey) || strings.Contains(string(b), hpKey[:20]) {
		t.Fatalf("header protection key leaked: %s", b)
	}
}

func TestAWGWarnings(t *testing.T) {
	mk := func(dev string) string {
		return fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\n%s[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=1.2.3.4:1\n", privKey, dev, pubKey)
	}
	cases := []struct{ dev, want string }{
		{"J1=<b 0x01>\nItime=60\n", "старой версии AmneziaWG"},
		{"RekeyTimeout=0-5\n", "начинается с 0"},
		{"Jc=50\nJmax=10\n", "замедлит подключение"},
		{"Jc=4\nJmin=1500\nJmax=1600\n", "Jmax (1600) больше 1500"},
		{"I1=<r 2000>\n", "I1: пакет 2000 байт больше 1500"},
		{"S1=1400\n", "S1 (1400): пакет рукопожатия 1548 байт"},
		{"S4=100\n", "S4 (100) при MTU 1420"},
		{"ExcludedApplications = com.bank.app\n", "список приложений"},
	}
	for _, tc := range cases {
		r := Check(mk(tc.dev))
		if !r.OK {
			t.Errorf("%q must be accepted with a warning: %+v", tc.dev, r.Issues)
			continue
		}
		found := false
		for _, is := range r.Issues {
			found = found || (is.Severity == SevWarning && strings.Contains(is.Msg, tc.want))
		}
		if !found {
			t.Errorf("%q: want warning %q, got %+v", tc.dev, tc.want, r.Issues)
		}
	}
	// Пробелы внутри диапазона (как у awg-quick) и off у keepalive — допустимы.
	c, issues := Parse(mk("ContentPaddingAddition = 10 - 100\n") + "PersistentKeepalive = off\n")
	if c == nil || c.AWG.ContentPadding != (Range{10, 100}) || !c.Peers[0].Keepalive.IsZero() {
		t.Fatalf("spaces in range / keepalive off: %v %+v", c != nil, issues)
	}
}

// Проверка библиотекой ловит то, что пропустили наши правила (здесь — конфиг,
// собранный в обход Parse), и не показывает ключей.
func TestLibraryCheck(t *testing.T) {
	c, _ := Parse(awgConfig())
	if err := libraryCheck(c); err != nil {
		t.Fatalf("library rejected a valid config: %v", err)
	}
	bad := *c
	bad.AWG.S = [4]uint32{} // защита заголовков без S1..S4 >= 12
	err := libraryCheck(&bad)
	if err == nil {
		t.Fatal("library accepted header protection with S=0")
	}
	if msg := libraryMessage(err); strings.Contains(msg, "IPC error") || !strings.Contains(msg, "header protection") {
		t.Fatalf("message: %q", msg)
	}
	if got := libraryMessage(errors.New("IPC error -22: bad key " + strings.Repeat("ab", 32))); strings.Contains(got, "abab") {
		t.Fatalf("hex key not hidden: %q", got)
	}
}

// Настоящий конфиг пользователя (не в репозитории): ZVPN_REAL_CONF=путь go test -run RealConfig
func TestRealConfig(t *testing.T) {
	path := os.Getenv("ZVPN_REAL_CONF")
	if path == "" {
		t.Skip("ZVPN_REAL_CONF не задан")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r := Check(string(b))
	if !r.OK {
		t.Fatalf("real config rejected: %+v", r.Issues)
	}
	t.Logf("протокол %s, сервер %s, замечаний %d: %+v", r.Summary.Protocol, r.Summary.Endpoint, len(r.Issues), r.Issues)
}

// awgServer — сервер AmneziaWG с теми же параметрами маскировки, что в awgDevice
// (hpk — ключ защиты заголовков сервера).
func awgServer(t *testing.T, clientPub []byte, hpk string) (pub []byte, port int) {
	t.Helper()
	priv, pub := keypair(t)
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	hb, _ := base64.StdEncoding.DecodeString(hpk)
	psk, _ := base64.StdEncoding.DecodeString(pskKey)
	uapi := fmt.Sprintf("private_key=%x\nlisten_port=0\njc=5\njmin=10\njmax=50\ns1=74\ns2=78\ns3=38\ns4=12\nh1=1\nh2=2\nh3=3\nh4=4\n"+
		"header_protection_key=%x\ncontent_padding_addition=10-100\nrandom_trailers=true\ndisable_cookies=true\n"+
		"public_key=%x\npreshared_key=%x\nallowed_ip=10.9.0.2/32\n", priv, hb, clientPub, psk)
	if err := dev.IpcSet(uapi); err != nil {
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
				io.WriteString(c, "HTTP/1.0 200 OK\r\n\r\nhello через AmneziaWG")
			}()
		}
	}()
	return pub, port
}

func awgClientConfig(cPriv, sPub []byte, port int) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\nMTU = 1280\n"+awgDevice+
		"[Peer]\nPresharedKey = %s\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25-35\n",
		base64.StdEncoding.EncodeToString(cPriv), hpKey, pskKey, base64.StdEncoding.EncodeToString(sPub), port)
}

// Туннель AmneziaWG 3.1 с теми же параметрами, что у провайдера: HTTP проходит.
// С другим ключом защиты заголовков рукопожатия нет — маскировка действует.
func TestAWGEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name      string
		serverHPK string
		works     bool
	}{
		{"same params", hpKey, true},
		{"other header key", testKey(200), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cPriv, cPub := keypair(t)
			sPub, port := awgServer(t, cPub, tc.serverHPK)
			cfg, issues := Parse(awgClientConfig(cPriv, sPub, port))
			if cfg == nil {
				t.Fatalf("config: %+v", issues)
			}
			d, err := Start(cfg, "awg", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			wait := 5 * time.Second
			if !tc.works {
				wait = 3 * time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), wait)
			defer cancel()
			c, err := d.DialTCP(ctx, netip.MustParseAddrPort("10.9.0.1:80"))
			if !tc.works {
				if err == nil {
					c.Close()
					t.Fatal("tunnel works with a different header protection key")
				}
				if st := d.Status(); st.HandshakeAgeSec >= 0 {
					t.Fatalf("handshake with mismatched key: %+v", st)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			body, _ := io.ReadAll(c)
			c.Close()
			if !strings.HasSuffix(string(body), "hello через AmneziaWG") {
				t.Fatalf("http over awg: %q", body)
			}
			if st := d.Status(); st.HandshakeAgeSec < 0 {
				t.Fatalf("no handshake: %+v", st)
			}
		})
	}
}

// Явный «H1 = 0» — тип пакета 0, как у официальных клиентов; не «по умолчанию».
func TestAWGExplicitZeroH(t *testing.T) {
	c, issues := Parse(fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\nH1=0\n[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=1.2.3.4:1\n", privKey, pubKey))
	if c == nil {
		t.Fatalf("H1=0 rejected: %+v", issues)
	}
	u, _ := c.UAPI([]netip.AddrPort{netip.MustParseAddrPort("1.2.3.4:1")})
	if !strings.Contains(u, "h1=0\nh2=2\nh3=3\nh4=4\n") {
		t.Fatalf("UAPI must carry h1=0 and defaults for the rest:\n%s", u)
	}
	if err := libraryCheck(c); err != nil {
		t.Fatalf("library: %v", err)
	}
	// H1=0 + H2=1 не пересекаются (H1 не «по умолчанию 1»).
	c, issues = Parse(fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\nH1=0\nH2=1\n[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=1.2.3.4:1\n", privKey, pubKey))
	if c == nil {
		t.Fatalf("H1=0,H2=1 rejected: %+v", issues)
	}
}
