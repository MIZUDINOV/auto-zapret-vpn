package sniff

import (
	"net"
	"testing"
	"time"
)

// feed отправляет raw кусками по chunk байт с паузой и возвращает «приложение» и первый байт.
func feed(t *testing.T, raw []byte, chunk int, pause time.Duration) (net.Conn, []byte) {
	t.Helper()
	app, core := net.Pipe()
	t.Cleanup(func() { app.Close(); core.Close() })
	go func() {
		for i := 0; i < len(raw); i += chunk {
			app.Write(raw[i:min(i+chunk, len(raw))])
			time.Sleep(pause)
		}
	}()
	first := make([]byte, 1)
	if _, err := core.Read(first); err != nil {
		t.Fatal(err)
	}
	return core, first
}

func TestReadFirstChunks(t *testing.T) {
	raw := fixture(t, "tls_clienthello_vk_com_kyber")
	for _, chunk := range []int{1, 2, 7, 1460, len(raw)} {
		c, first := feed(t, raw, chunk, 0)
		f, err := ReadFirst(c, first, time.Second, 16<<10)
		if err != nil || f.Kind != KindTLS || f.Incomplete || f.Host != "vk.com" || len(f.Raw) != len(raw) {
			t.Fatalf("chunk %d: kind=%v incomplete=%v host=%q len=%d err=%v", chunk, f.Kind, f.Incomplete, f.Host, len(f.Raw), err)
		}
	}
}

func TestReadFirstMultiRecord(t *testing.T) {
	raw := fixture(t, "tls_clienthello_google_com_tlsrec")
	c, first := feed(t, raw, 60, time.Millisecond)
	f, err := ReadFirst(c, first, time.Second, 16<<10)
	if err != nil || f.Incomplete || f.Hello.Records != 2 || f.Host != "google.com" {
		t.Fatalf("f=%+v err=%v", f.Hello, err)
	}
}

// Приложение прислало начало ClientHello и замолчало: через timeout отдаём
// то, что есть, с SNI, если он уже пришёл.
func TestReadFirstTimeout(t *testing.T) {
	raw := fixture(t, "tls_clienthello_www_google_com")
	full, _ := ParseClientHello(raw)
	part := raw[:full.SNIOff+full.SNILen+10]
	c, first := feed(t, part, len(part), 0)
	start := time.Now()
	f, err := ReadFirst(c, first, 150*time.Millisecond, 16<<10)
	if err != nil || !f.Incomplete || f.Host != "www.google.com" || f.Kind != KindTLS {
		t.Fatalf("f=%+v err=%v", f, err)
	}
	if el := time.Since(start); el < 140*time.Millisecond || el > time.Second {
		t.Fatalf("waited %v", el)
	}
	// Дедлайн сброшен: следующее чтение не падает сразу по таймауту.
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
}

func TestReadFirstLimit(t *testing.T) {
	raw := fixture(t, "tls_clienthello_vk_com_kyber")
	c, first := feed(t, raw, 100, 0)
	f, _ := ReadFirst(c, first, time.Second, 500)
	if !f.Incomplete || len(f.Raw) > 500 {
		t.Fatalf("incomplete=%v len=%d", f.Incomplete, len(f.Raw))
	}
}

func TestReadFirstHTTPAndOther(t *testing.T) {
	c, first := feed(t, fixture(t, "http_iana_org"), 50, 0)
	f, err := ReadFirst(c, first, time.Second, 16<<10)
	if err != nil || f.Kind != KindHTTP || f.Host != "www.iana.org" || f.Incomplete {
		t.Fatalf("http: %+v %v", f, err)
	}
	c, first = feed(t, []byte("SSH-2.0-OpenSSH\r\n"), 100, 0)
	f, err = ReadFirst(c, first, time.Second, 16<<10)
	if err != nil || f.Kind != KindOther || len(f.Raw) != 1 {
		t.Fatalf("other: %+v %v", f, err)
	}
}

func TestReadFirstMalformedBecomesOther(t *testing.T) {
	c, first := feed(t, fixture(t, "tls_clienthello_iana_org_bigsize"), 600, 0)
	f, err := ReadFirst(c, first, 200*time.Millisecond, 16<<10)
	if err != nil || f.Kind != KindOther {
		t.Fatalf("kind=%v err=%v", f.Kind, err)
	}
}
