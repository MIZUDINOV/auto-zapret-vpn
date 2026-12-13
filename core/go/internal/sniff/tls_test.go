package sniff

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".bin")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checkSNIAt: в сыром потоке по SNIOff действительно лежит имя.
func checkSNIAt(t *testing.T, raw []byte, h Hello) {
	t.Helper()
	if h.SNIOff < 0 || h.SNIOff+h.SNILen > len(raw) {
		t.Fatalf("SNIOff %d out of range", h.SNIOff)
	}
	if got := strings.ToLower(string(raw[h.SNIOff : h.SNIOff+h.SNILen])); got != h.SNI {
		t.Fatalf("bytes at SNIOff = %q, SNI = %q", got, h.SNI)
	}
}

func TestFixtures(t *testing.T) {
	cases := []struct {
		file    string
		sni     string
		records int
		pq      bool
	}{
		{"tls_clienthello_iana_org", "iana.org", 1, false},
		{"tls_clienthello_www_google_com", "www.google.com", 1, false},
		{"tls_clienthello_google_com_tlsrec", "google.com", 2, false},
		{"tls_clienthello_rutracker_org_kyber", "rutracker.org", 1, true},
		{"tls_clienthello_vk_com_kyber", "vk.com", 1, true},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			raw := fixture(t, c.file)
			h, err := ParseClientHello(raw)
			if err != nil {
				t.Fatal(err)
			}
			if h.SNI != c.sni || h.Records != c.records || h.HasPQ != c.pq || !h.Complete {
				t.Fatalf("got %+v", h)
			}
			if h.FlightLen != len(raw) {
				t.Fatalf("FlightLen %d, raw %d", h.FlightLen, len(raw))
			}
			checkSNIAt(t, raw, h)
		})
	}
}

func TestBigsizeIsMalformed(t *testing.T) {
	if _, err := ParseClientHello(fixture(t, "tls_clienthello_iana_org_bigsize")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v", err)
	}
}

func TestNotTLS(t *testing.T) {
	for _, raw := range [][]byte{fixture(t, "http_iana_org"), fixture(t, "tls_alert"), {0x16, 0x02}, {}} {
		if _, err := ParseClientHello(raw); !errors.Is(err, ErrNotTLS) {
			t.Errorf("%x: err = %v", raw[:min(len(raw), 4)], err)
		}
	}
}

// Каждый префикс ClientHello — ErrIncomplete, а не ошибка формата или паника,
// и SNI находится, как только имя пришло целиком.
func TestPrefixes(t *testing.T) {
	for _, name := range []string{"tls_clienthello_www_google_com", "tls_clienthello_google_com_tlsrec", "tls_clienthello_vk_com_kyber"} {
		raw := fixture(t, name)
		full, _ := ParseClientHello(raw)
		for n := 1; n < len(raw); n++ {
			h, err := ParseClientHello(raw[:n])
			if !errors.Is(err, ErrIncomplete) {
				t.Fatalf("%s[:%d]: err = %v", name, n, err)
			}
			if n >= full.SNIOff+full.SNILen && h.SNI != full.SNI {
				t.Fatalf("%s[:%d]: SNI not found yet (%q)", name, n, h.SNI)
			}
		}
	}
}

// clientHelloFromGo — настоящий ClientHello клиента crypto/tls.
func clientHelloFromGo(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	cli, srv := net.Pipe()
	go func() {
		c := tls.Client(cli, cfg)
		c.Handshake()
		c.Close()
	}()
	var raw []byte
	buf := make([]byte, 4096)
	srv.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		n, err := srv.Read(buf)
		raw = append(raw, buf[:n]...)
		if _, perr := ParseClientHello(raw); perr == nil || err != nil {
			break
		}
	}
	srv.Close()
	return raw
}

func TestGoClientHelloPQ(t *testing.T) {
	raw := clientHelloFromGo(t, &tls.Config{ServerName: "www.youtube.com", NextProtos: []string{"h2", "http/1.1"}})
	h, err := ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	if h.SNI != "www.youtube.com" || !h.HasPQ || len(h.ALPN) != 2 || h.ALPN[0] != "h2" || h.HasECH {
		t.Fatalf("got %+v", h)
	}
	if h.SessionIDLen != 32 {
		t.Fatalf("session id len %d", h.SessionIDLen)
	}
	checkSNIAt(t, raw, h)
	t.Logf("Go ClientHello: %d bytes, SNI at %d", len(raw), h.SNIOff)
}

// echConfigList — ECHConfigList с одним ключом X25519 (RFC 9849, draft-ietf-tls-esni).
func echConfigList(t *testing.T, publicName string) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()
	var c []byte
	c = append(c, 7)                             // config_id
	c = binary.BigEndian.AppendUint16(c, 0x0020) // KEM: DHKEM(X25519, HKDF-SHA256)
	c = binary.BigEndian.AppendUint16(c, uint16(len(pub)))
	c = append(c, pub...)
	c = binary.BigEndian.AppendUint16(c, 4)
	c = binary.BigEndian.AppendUint16(c, 0x0001) // HKDF-SHA256
	c = binary.BigEndian.AppendUint16(c, 0x0001) // AES-128-GCM
	c = append(c, 0)                             // maximum_name_length
	c = append(c, byte(len(publicName)))
	c = append(c, publicName...)
	c = binary.BigEndian.AppendUint16(c, 0) // extensions
	var cfg []byte
	cfg = binary.BigEndian.AppendUint16(cfg, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(c)))
	cfg = append(cfg, c...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(cfg))), cfg...)
}

func TestGoClientHelloECH(t *testing.T) {
	raw := clientHelloFromGo(t, &tls.Config{
		ServerName:                     "www.youtube.com",
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: echConfigList(t, "public.example"),
	})
	h, err := ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Снаружи виден только public_name, настоящее имя спрятано.
	if !h.HasECH || h.SNI != "public.example" {
		t.Fatalf("got %+v", h)
	}
	if bytes.Contains(raw, []byte("youtube")) {
		t.Fatal("real name leaked into outer ClientHello")
	}
}

// buildHello собирает ClientHello с отступом (extension padding) перед SNI,
// чтобы имя оказалось после байта 1460 — как у больших постквантовых ClientHello.
func buildHello(sni string, padBefore int) []byte {
	var ext []byte
	if padBefore > 0 {
		ext = binary.BigEndian.AppendUint16(ext, 0x0015)
		ext = binary.BigEndian.AppendUint16(ext, uint16(padBefore))
		ext = append(ext, make([]byte, padBefore)...)
	}
	var sn []byte
	sn = binary.BigEndian.AppendUint16(sn, uint16(3+len(sni)))
	sn = append(sn, 0)
	sn = binary.BigEndian.AppendUint16(sn, uint16(len(sni)))
	sn = append(sn, sni...)
	ext = binary.BigEndian.AppendUint16(ext, 0x0000)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sn)))
	ext = append(ext, sn...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 32)
	body = append(body, bytes.Repeat([]byte{0xab}, 32)...)
	body = append(body, 0, 2, 0x13, 0x01, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	msg := []byte{hsClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	msg = append(msg, body...)
	return records(msg, len(msg))
}

// records режет handshake-сообщение на TLS-записи по size байт.
func records(msg []byte, size int) []byte {
	var out []byte
	for len(msg) > 0 {
		n := min(size, len(msg))
		out = append(out, contentHandshake, 3, 1, byte(n>>8), byte(n))
		out = append(out, msg[:n]...)
		msg = msg[n:]
	}
	return out
}

func TestSNIAfterFirstSegment(t *testing.T) {
	raw := buildHello("rr3---sn-abcd.googlevideo.com", 1500)
	h, err := ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	if h.SNIOff <= 1460 || h.SNI != "rr3---sn-abcd.googlevideo.com" || h.SessionIDLen != 32 {
		t.Fatalf("got %+v", h)
	}
	checkSNIAt(t, raw, h)
}

// ClientHello, разрезанный на много записей (в том числе посреди имени):
// смещение имени в сыром потоке должно учитывать заголовки записей.
func TestMultiRecordOffsets(t *testing.T) {
	single := buildHello("www.youtube.com", 300)
	msg := single[recordHeaderLen:]
	for _, size := range []int{1, 7, 100, 333, 350} {
		raw := records(msg, size)
		h, err := ParseClientHello(raw)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if h.SNI != "www.youtube.com" || h.Records != (len(msg)+size-1)/size {
			t.Fatalf("size %d: got %+v", size, h)
		}
		if size >= 333 {
			checkSNIAt(t, raw, h) // при мелких записях имя разорвано заголовками записей
		}
	}
}

func TestTrailingDataAfterHello(t *testing.T) {
	raw := append(fixture(t, "tls_clienthello_iana_org"), 0x14, 3, 3, 0, 1, 1) // + ChangeCipherSpec
	h, err := ParseClientHello(raw)
	if err != nil || h.FlightLen != 517 {
		t.Fatalf("h=%+v err=%v", h, err)
	}
}

func TestGarbageNoPanic(t *testing.T) {
	raw := fixture(t, "tls_clienthello_vk_com_kyber")
	for i := 5; i < len(raw); i += 3 {
		b := append([]byte(nil), raw...)
		b[i] ^= 0xff
		ParseClientHello(b) // не должен паниковать
	}
}

func TestServerHello(t *testing.T) {
	sh := func(random []byte, sid []byte) []byte {
		var body []byte
		body = append(body, 3, 3)
		body = append(body, random...)
		body = append(body, byte(len(sid)))
		body = append(body, sid...)
		body = append(body, 0x13, 0x01, 0, 0, 0)
		msg := append([]byte{hsServerHello, 0, byte(len(body) >> 8), byte(len(body))}, body...)
		return append([]byte{contentHandshake, 3, 3, byte(len(msg) >> 8), byte(len(msg))}, msg...)
	}
	sid := bytes.Repeat([]byte{7}, 32)
	s, err := ParseServerHello(sh(make([]byte, 32), sid))
	if err != nil || s.HRR || !bytes.Equal(s.SessionID(), sid) {
		t.Fatalf("s=%+v err=%v", s, err)
	}
	s, err = ParseServerHello(sh(helloRetryRandom, sid))
	if err != nil || !s.HRR {
		t.Fatalf("HRR not detected: %+v %v", s, err)
	}
	if _, err := ParseServerHello(sh(make([]byte, 32), sid)[:20]); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("short: %v", err)
	}
	if _, err := ParseServerHello(fixture(t, "tls_alert")); !errors.Is(err, ErrAlert) {
		t.Fatalf("alert: %v", err)
	}
	if _, err := ParseServerHello([]byte("HTTP/1.1 400")); !errors.Is(err, ErrNotServerHello) {
		t.Fatalf("http: %v", err)
	}
}

func TestHTTPHost(t *testing.T) {
	raw := fixture(t, "http_iana_org")
	host, complete := ParseHTTPHost(raw)
	if host != "www.iana.org" || !complete {
		t.Fatalf("host=%q complete=%v", host, complete)
	}
	if host, _ := ParseHTTPHost([]byte("GET / HTTP/1.1\r\nhOsT: Example.COM:8080\r\n\r\n")); host != "example.com" {
		t.Fatalf("host=%q", host)
	}
	if host, _ := ParseHTTPHost([]byte("GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n")); host != "2001:db8::1" {
		t.Fatalf("host=%q", host)
	}
	if _, complete := ParseHTTPHost([]byte("GET / HTTP/1.1\r\nHost: a")); complete {
		t.Fatal("incomplete headers reported complete")
	}
	if !IsHTTPStart([]byte("GE")) || IsHTTPStart([]byte{0x16, 3}) {
		t.Fatal("IsHTTPStart")
	}
}

func BenchmarkParseClientHelloKyber(b *testing.B) {
	raw := fixture(b, "tls_clienthello_vk_com_kyber")
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ParseClientHello(raw)
	}
}

func FuzzParseClientHello(f *testing.F) {
	for _, n := range []string{"tls_clienthello_iana_org", "tls_clienthello_google_com_tlsrec", "tls_clienthello_vk_com_kyber"} {
		b, _ := os.ReadFile("testdata/" + n + ".bin")
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		h, err := ParseClientHello(raw)
		if err == nil && h.SNIOff >= 0 && (h.SNIEnd > len(raw) || h.SNIEnd < h.SNIOff+h.SNILen) {
			t.Fatalf("SNI out of range")
		}
		ParseServerHello(raw)
		ParseHTTPHost(raw)
	})
}
