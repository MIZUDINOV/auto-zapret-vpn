package wg

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// testKey — детерминированный ключ: 32 байта со значением seed+i.
func testKey(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

var (
	privKey = testKey(1)
	pubKey  = testKey(50)
	pskKey  = testKey(100)
)

// typical — конфиг, какой выдают wg-quick и типичные панели (wg-easy, 3x-ui).
func typical() string {
	return fmt.Sprintf(`# сгенерировано панелью
[Interface]
PrivateKey = %s
Address = 10.8.0.2/24, fd42:42:42::2/64
DNS = 1.1.1.1, 2606:4700:4700::1111
MTU = 1420
PostUp = iptables -A FORWARD -i wg0 -j ACCEPT

[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820   # сервер
PersistentKeepalive = 25
`, privKey, pubKey, pskKey)
}

func errorsOf(issues []Issue) []Issue {
	var out []Issue
	for _, is := range issues {
		if is.Severity == SevError {
			out = append(out, is)
		}
	}
	return out
}

func TestParseTypical(t *testing.T) {
	c, issues := Parse(typical())
	if c == nil {
		t.Fatalf("typical config rejected: %+v", issues)
	}
	if len(c.Addresses) != 2 || c.Addresses[0] != netip.MustParsePrefix("10.8.0.2/24") {
		t.Fatalf("addresses: %v", c.Addresses)
	}
	if len(c.DNS) != 2 || c.MTU != 1420 || len(c.Peers) != 1 {
		t.Fatalf("dns %v mtu %d peers %d", c.DNS, c.MTU, len(c.Peers))
	}
	p := c.Peers[0]
	if p.Host != "vpn.example.com" || p.Port != 51820 || p.Keepalive != (Range{25, 25}) || p.PresharedKey == nil {
		t.Fatalf("peer: %+v", p)
	}
	if len(p.AllowedIPs) != 2 {
		t.Fatalf("allowed: %v", p.AllowedIPs)
	}
	// PostUp — предупреждение, не ошибка.
	if len(issues) != 1 || issues[0].Severity != SevWarning || issues[0].Line != 7 || !strings.Contains(issues[0].Msg, "PostUp") {
		t.Fatalf("issues: %+v", issues)
	}
	s := c.Summary()
	if s.Endpoint != "vpn.example.com:51820" || !s.FullTunnel || s.Peers != 1 || s.MTU != 1420 {
		t.Fatalf("summary: %+v", s)
	}
}

func TestParseCRLFBOMAndCase(t *testing.T) {
	text := "\uFEFF" + strings.ReplaceAll(strings.ToLower(strings.ReplaceAll(typical(), "PostUp", "#PostUp")), "\n", "\r\n")
	// Ключи в нижнем регистре сломались бы — возвращаем их как были.
	text = strings.NewReplacer(strings.ToLower(privKey), privKey, strings.ToLower(pubKey), pubKey, strings.ToLower(pskKey), pskKey).Replace(text)
	c, issues := Parse(text)
	if c == nil || len(issues) != 0 {
		t.Fatalf("CRLF/BOM/lowercase config: %v %+v", c != nil, issues)
	}
}

func TestParseMinimalAndIPv6Endpoint(t *testing.T) {
	text := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2\n[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/1,128.0.0.0/1\nEndpoint=[2001:db8::1]:443\n", privKey, pubKey)
	c, issues := Parse(text)
	if c == nil || len(issues) != 0 {
		t.Fatalf("minimal: %+v", issues)
	}
	if c.Addresses[0] != netip.MustParsePrefix("10.0.0.2/32") {
		t.Fatalf("bare address must become /32: %v", c.Addresses)
	}
	if got := c.Peers[0].Endpoint(); got != "[2001:db8::1]:443" {
		t.Fatalf("endpoint %q", got)
	}
	if !c.FullTunnel() || c.Summary().MTU != DefaultMTU {
		t.Fatal("0/1 + 128/1 must be a full tunnel; default MTU expected")
	}
}

func TestParseErrors(t *testing.T) {
	iface := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n", privKey)
	peer := fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n", pubKey)
	cases := []struct {
		name, text string
		line       int
		want       string
	}{
		{"empty", "  \n\n", 0, "пустой"},
		{"binary", "\x89PNG\x00\x01", 0, "не текст"},
		{"too big", strings.Repeat("#", MaxConfigSize+1), 0, "64 КБ"},
		{"url qr", "https://example.com/promo", 1, "Параметр = значение"},
		{"no interface", peer, 0, "Нет секции [Interface]"},
		{"no peer", iface, 0, "Нет секции [Peer]"},
		{"unknown section", iface + peer + "[Foo]\nA = 1\n", 8, "Неизвестная секция [Foo]"},
		{"outside section", "Key = 1\n" + iface + peer, 1, "вне секции"},
		{"bad private key", "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n" + peer, 2, "PrivateKey: неверный ключ"},
		{"short public key", iface + "[Peer]\nPublicKey = " + base64.StdEncoding.EncodeToString(make([]byte, 31)) + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:1\n", 5, "PublicKey: неверный ключ"},
		{"dup private key", "[Interface]\nPrivateKey = " + privKey + "\nPrivateKey = " + privKey + "\nAddress = 10.0.0.2/32\n" + peer, 3, "повторно (первый раз — строка 2)"},
		{"no private key", "[Interface]\nAddress = 10.0.0.2/32\n" + peer, 1, "нет PrivateKey"},
		{"no address", "[Interface]\nPrivateKey = " + privKey + "\n" + peer, 1, "нет Address"},
		{"bad address", "[Interface]\nPrivateKey = " + privKey + "\nAddress = 10.0.0.300/32\n" + peer, 3, "Address: «10.0.0.300/32»"},
		{"bad mtu", iface + "MTU = 100\n" + peer, 4, "MTU"},
		{"no endpoint", iface + "[Peer]\nPublicKey = " + pubKey + "\nAllowedIPs = 0.0.0.0/0\n", 4, "нет Endpoint"},
		{"no port", iface + "[Peer]\nPublicKey = " + pubKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com\n", 7, "не указан порт"},
		{"bare ipv6", iface + "[Peer]\nPublicKey = " + pubKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 2001:db8::1:51820\n", 7, "в скобках"},
		{"bad port", iface + "[Peer]\nPublicKey = " + pubKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:70000\n", 7, "порт «70000»"},
		{"no allowed", iface + "[Peer]\nPublicKey = " + pubKey + "\nEndpoint = 1.2.3.4:1\n", 4, "нет AllowedIPs"},
		{"bad allowed", iface + "[Peer]\nPublicKey = " + pubKey + "\nAllowedIPs = all\nEndpoint = 1.2.3.4:1\n", 6, "AllowedIPs: «all»"},
		{"bad keepalive", iface + peer + "PersistentKeepalive = soon\n", 8, "PersistentKeepalive"},
		{"unknown iface key", iface + "Foo = 1\n" + peer, 4, "Неизвестный параметр Foo в [Interface]"},
		{"dup peer", iface + peer + peer, 8, "повторяет PublicKey пира со строки 4"},
		{"unclosed header", "[Interface\n", 1, "не закрыт"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, issues := Parse(tc.text)
			if c != nil {
				t.Fatalf("accepted, issues %+v", issues)
			}
			errs := errorsOf(issues)
			for _, is := range errs {
				if is.Line == tc.line && strings.Contains(is.Msg, tc.want) {
					return
				}
			}
			t.Fatalf("want error at line %d containing %q, got %+v", tc.line, tc.want, errs)
		})
	}
}

func TestWarnings(t *testing.T) {
	text := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\nDNS=1.1.1.1, corp.local\nTable=off\n[Peer]\nPublicKey=%s\nAllowedIPs=10.0.0.0/8\nEndpoint=1.2.3.4:1\n", privKey, pubKey)
	c, issues := Parse(text)
	if c == nil {
		t.Fatalf("warnings must not reject: %+v", issues)
	}
	var lines []int
	for _, is := range issues {
		if is.Severity != SevWarning {
			t.Fatalf("unexpected error %+v", is)
		}
		lines = append(lines, is.Line)
	}
	// DNS-имя (строка 4), Table (строка 5), неполный туннель (весь конфиг).
	if fmt.Sprint(lines) != "[4 5 0]" {
		t.Fatalf("warning lines %v: %+v", lines, issues)
	}
	if len(c.DNS) != 1 || c.FullTunnel() || c.Summary().FullTunnel {
		t.Fatal("DNS name must be skipped; 10/8 is not a full tunnel")
	}
}

// Ни ключи, ни их части не попадают в замечания и ответ UI — ни при
// правильном конфиге, ни при битых ключах.
func TestNoSecretsInOutput(t *testing.T) {
	broken := strings.Replace(typical(), pubKey, pubKey[:20]+"!!", 1)
	peer := "[Peer]\nPublicKey = " + pubKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:1\n"
	// Перепутанные и слипшиеся строки: ключ оказывается в имени параметра или значении.
	mangled := []string{
		"[Interface]\nPrivateKey " + privKey + "\nAddress = 10.0.0.2/32\n" + peer,
		"[Interface]\nPrivateKey: " + privKey + "\nAddress = 10.0.0.2/32\n" + peer,
		"[Interface]\n" + privKey + "\nAddress = 10.0.0.2/32\n" + peer,
		"[Interface]\nPrivateKey = " + privKey + "\nAddress = " + pskKey + "\n" + peer,
		"[" + privKey + "]\nPrivateKey = " + privKey + "\n",
		"[Interface]\nPrivateKey = " + privKey + "\nAddress = 10.0.0.2/32\nDNS = " + pskKey + "\nMTU = " + pskKey + "\n" +
			"[Peer]\nPublicKey = " + pubKey + "\nAllowedIPs = " + pskKey + "\nEndpoint = " + pskKey + "\nPersistentKeepalive = " + pskKey + "\n",
	}
	for _, text := range append([]string{typical(), broken}, mangled...) {
		r := Check(text)
		b, _ := json.Marshal(r)
		out := string(b)
		c, _ := Parse(text)
		if c != nil {
			out += fmt.Sprintf("%v %+v %#v", c, *c, c.PrivateKey)
		}
		for _, k := range []string{privKey, pubKey, pskKey, pubKey[:20], privKey[:12]} {
			if strings.Contains(out, k) {
				t.Fatalf("secret leaked into output: %s", out)
			}
		}
		if c != nil && !strings.Contains(fmt.Sprint(c.PrivateKey), "скрыт") {
			t.Fatal("Key.String must hide the key")
		}
	}
}

func TestCheckJSON(t *testing.T) {
	b, _ := json.Marshal(Check(typical()))
	var got map[string]any
	json.Unmarshal(b, &got)
	if got["ok"] != true || got["summary"].(map[string]any)["endpoint"] != "vpn.example.com:51820" {
		t.Fatalf("json: %s", b)
	}
	b, _ = json.Marshal(Check(""))
	if !strings.Contains(string(b), `"ok":false`) || strings.Contains(string(b), "summary") {
		t.Fatalf("json for bad config: %s", b)
	}
}

func TestUAPI(t *testing.T) {
	c, _ := Parse(typical())
	got, err := c.UAPI([]netip.AddrPort{netip.MustParseAddrPort("[::ffff:203.0.113.7]:51820")})
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := base64.StdEncoding.DecodeString(privKey)
	pub, _ := base64.StdEncoding.DecodeString(pubKey)
	psk, _ := base64.StdEncoding.DecodeString(pskKey)
	want := fmt.Sprintf("private_key=%x\nreplace_peers=true\npublic_key=%x\npreshared_key=%x\n"+
		"endpoint=203.0.113.7:51820\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\n"+
		"allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n", priv, pub, psk)
	if got != want {
		t.Fatalf("UAPI:\n%s\nwant:\n%s", got, want)
	}
	if _, err := c.UAPI(nil); err == nil {
		t.Fatal("endpoint count mismatch must fail")
	}
}

func TestCoversAllV4(t *testing.T) {
	p := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	cases := []struct {
		in   []netip.Prefix
		want bool
	}{
		{p("0.0.0.0/0"), true},
		{p("128.0.0.0/1", "0.0.0.0/1"), true},
		{p("0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"), true},
		{p("0.0.0.0/1", "192.0.0.0/2"), false},
		{p("::/0"), false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := coversAllV4(tc.in); got != tc.want {
			t.Errorf("coversAllV4(%v) = %v", tc.in, got)
		}
	}
}
