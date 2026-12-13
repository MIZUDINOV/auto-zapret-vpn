package sniff

// Регрессионные тесты на находки ревью пакета (2026-12-13).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Сообщение целиком, но внутри длины не сходятся → ErrMalformed, а не вечный ErrIncomplete.
func TestCompleteButTruncatedIsMalformed(t *testing.T) {
	// handshake-заголовок обещает 35 байт: version + random + sid_len=0, без cipher_suites.
	body := append([]byte{3, 3}, make([]byte, 33)...)
	msg := append([]byte{hsClientHello, 0, 0, byte(len(body))}, body...)
	if _, err := ParseClientHello(records(msg, len(msg))); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v", err)
	}
	// Расширения: лишние 2 нулевых байта внутри блока (длины подогнаны).
	single := buildHello("www.youtube.com", 0)
	msg = append([]byte(nil), single[recordHeaderLen:]...)
	extLenAt := hsHeaderLen + 2 + 32 + 1 + 32 + 2 + 2 + 1 + 1
	el := binary.BigEndian.Uint16(msg[extLenAt:])
	binary.BigEndian.PutUint16(msg[extLenAt:], el+2)
	msg = append(msg, 0, 0)
	n := len(msg) - hsHeaderLen
	msg[1], msg[2], msg[3] = byte(n>>16), byte(n>>8), byte(n)
	if _, err := ParseClientHello(records(msg, len(msg))); !errors.Is(err, ErrMalformed) {
		t.Fatalf("padded extensions: err = %v", err)
	}
}

// Запись длиннее ClientHello пришла не целиком → ещё не Complete; FlightLen — конец записи.
func TestPartialLastRecord(t *testing.T) {
	msg := buildHello("www.youtube.com", 0)[recordHeaderLen:]
	rec := append([]byte{contentHandshake, 3, 1, 0, 0}, msg...)
	binary.BigEndian.PutUint16(rec[3:], uint16(len(msg)+10))
	h, err := ParseClientHello(rec)
	if !errors.Is(err, ErrIncomplete) || h.Complete || h.SNI != "www.youtube.com" {
		t.Fatalf("partial: h=%v err=%v", h, err)
	}
	full := append(rec, make([]byte, 10)...)
	h, err = ParseClientHello(full)
	if err != nil || !h.Complete || h.FlightLen != len(full) {
		t.Fatalf("full: h=%v err=%v", h, err)
	}
}

func TestSNIEndAndSplit(t *testing.T) {
	single := buildHello("www.youtube.com", 0)
	h, _ := ParseClientHello(single)
	if h.SNISplit || h.SNIEnd != h.SNIOff+h.SNILen {
		t.Fatalf("single record: %v", h)
	}
	// Граница записи через 3 байта после начала имени.
	msg := single[recordHeaderLen:]
	nameAt := h.SNIOff - recordHeaderLen
	raw := append(records(msg[:nameAt+3], nameAt+3), records(msg[nameAt+3:], len(msg))...)
	h, err := ParseClientHello(raw)
	if err != nil || !h.SNISplit || h.SNIEnd != h.SNIOff+h.SNILen+recordHeaderLen {
		t.Fatalf("split: h=%v err=%v", h, err)
	}
	if string(raw[h.SNIOff:h.SNIOff+3]) != "www" || string(raw[h.SNIEnd-12:h.SNIEnd]) != ".youtube.com" {
		t.Fatalf("offsets point to wrong bytes")
	}
}

func serverHello(random, sid []byte) []byte {
	var body []byte
	body = append(body, 3, 3)
	body = append(body, random...)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	body = append(body, 0x13, 0x01, 0, 0, 0)
	return append([]byte{hsServerHello, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestServerHelloAcrossRecords(t *testing.T) {
	sid := bytes.Repeat([]byte{7}, 32)
	raw := records(serverHello(make([]byte, 32), sid), 20)
	s, err := ParseServerHello(raw)
	if err != nil || s.HRR || !bytes.Equal(s.SessionID(), sid) || s.FlightLen != len(raw) {
		t.Fatalf("s=%+v err=%v", s, err)
	}
	s, err = ParseServerHello(records(serverHello(helloRetryRandom, sid), 20))
	if err != nil || !s.HRR {
		t.Fatalf("HRR across records: %+v %v", s, err)
	}
	if _, err := ParseServerHello(raw[:30]); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("partial: %v", err)
	}
}

// timeoutErr повторяет поведение gonet: свой тип с Timeout() == true.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// scripted отдаёт заданные куски, затем ошибку.
type scripted struct {
	chunks [][]byte
	err    error
	withN  bool // вернуть последний кусок вместе с ошибкой
}

func (s *scripted) SetReadDeadline(time.Time) error { return nil }
func (s *scripted) Read(p []byte) (int, error) {
	if len(s.chunks) == 0 {
		return 0, s.err
	}
	c := s.chunks[0]
	s.chunks = s.chunks[1:]
	n := copy(p, c)
	if s.withN && len(s.chunks) == 0 {
		return n, s.err
	}
	return n, nil
}

func TestGonetTimeoutIsIncomplete(t *testing.T) {
	raw := fixture(t, "tls_clienthello_www_google_com")
	full, _ := ParseClientHello(raw)
	part := raw[:full.SNIOff+full.SNILen+5]
	r := &scripted{chunks: [][]byte{part[1:]}, err: &net.OpError{Op: "read", Net: "tcp", Err: timeoutErr{}}}
	f, err := ReadFirst(r, part[:1], time.Second, DefaultMax)
	if err != nil || !f.Incomplete || f.Host != "www.google.com" || f.Kind != KindTLS {
		t.Fatalf("f=%v err=%v", f, err)
	}
}

func TestDataWithEOFCompletes(t *testing.T) {
	raw := fixture(t, "tls_clienthello_iana_org")
	r := &scripted{chunks: [][]byte{raw[1:]}, err: io.EOF, withN: true}
	f, err := ReadFirst(r, raw[:1], time.Second, DefaultMax)
	if err != nil || f.Incomplete || !f.Hello.Complete {
		t.Fatalf("f=%v err=%v", f, err)
	}
}

func TestEarlyDataKeptInRaw(t *testing.T) {
	raw := append(fixture(t, "tls_clienthello_iana_org"), 0x17, 3, 3, 0, 4, 1, 2, 3, 4)
	r := &scripted{chunks: [][]byte{raw[1:]}, err: io.EOF}
	f, _ := ReadFirst(r, raw[:1], time.Second, DefaultMax)
	if len(f.Raw) != len(raw) || f.Hello.FlightLen != 517 {
		t.Fatalf("raw=%d flight=%d", len(f.Raw), f.Hello.FlightLen)
	}
}

func TestBadMaxNoPanic(t *testing.T) {
	raw := fixture(t, "tls_clienthello_iana_org")
	for _, m := range []int{-1, 0, 10} {
		r := &scripted{chunks: [][]byte{raw[1:]}, err: io.EOF}
		f, _ := ReadFirst(r, raw[:1], time.Second, m)
		if m == 10 && len(f.Raw) > 10 {
			t.Fatalf("max 10: len %d", len(f.Raw))
		}
	}
}

func TestHTTPEdgeCases(t *testing.T) {
	cases := []struct {
		raw      string
		host     string
		complete bool
	}{
		{"GET / HTTP/1.1\r\nHost: www.ia", "", false}, // обрезанная строка Host
		{"GET / HTTP/1.1\r\nHost: www.iana.org\r\nAcc", "www.iana.org", false},
		{"GET / HTTP/1.1\nHost: example.com\n\n", "example.com", true}, // только LF
		{"GET http://a.com/x HTTP/1.1\r\nHost: b.com\r\n\r\n", "a.com", true},
		{"GET https://user@a.com:8443/ HTTP/1.1\r\n\r\n", "a.com", true},
		{"CONNECT a.com:443 HTTP/1.1\r\n\r\n", "a.com", true},
		{"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n", "2001:db8::1", true},
		{"GET / HTTP/1.1\r\nhOsT:  Example.COM \r\n\r\n", "example.com", true},
	}
	for _, c := range cases {
		host, complete := ParseHTTPHost([]byte(c.raw))
		if host != c.host || complete != c.complete {
			t.Errorf("%q: host=%q complete=%v", c.raw, host, complete)
		}
	}
}

// Форматирование First/Hello не выдаёт байты нагрузки и session id.
func TestFormattingHasNoPayload(t *testing.T) {
	secret := "Cookie: SECRET-TOKEN-42"
	raw := []byte("GET / HTTP/1.1\r\nHost: a.com\r\n" + secret + "\r\n\r\n")
	r := &scripted{chunks: [][]byte{raw[1:]}, err: io.EOF}
	f, _ := ReadFirst(r, raw[:1], time.Second, DefaultMax)
	h, _ := ParseClientHello(buildHello("www.youtube.com", 0))
	out := fmt.Sprintf("%v %+v %#v %s | %v %+v %#v", f, f, f, f, h, h, h)
	if strings.Contains(out, "SECRET") || strings.Contains(out, "171 171 171") || strings.Contains(out, "[67 111") {
		t.Fatalf("payload leaked: %s", out)
	}
}
