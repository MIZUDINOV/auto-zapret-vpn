package sniff

import (
	"bytes"
	"net"
	"strings"
)

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "),
	[]byte("OPTIONS "), []byte("CONNECT "), []byte("PATCH "), []byte("TRACE "),
}

// IsHTTPStart: похоже ли начало потока на HTTP-запрос (по методу).
// Для коротких префиксов отвечает «возможно» (true), если они совпадают с началом метода.
func IsHTTPStart(b []byte) bool {
	for _, m := range httpMethods {
		n := min(len(b), len(m))
		if n > 0 && bytes.Equal(b[:n], m[:n]) {
			return true
		}
	}
	return false
}

// ParseHTTPHost возвращает имя сайта запроса (без порта, в нижнем регистре)
// и признак, что заголовки получены целиком (есть пустая строка).
//
// Имя берётся из строки запроса, если там абсолютный URI или CONNECT
// (RFC 9112, 3.2.2: он главнее заголовка Host), иначе из заголовка Host.
// Учитываются только строки, пришедшие целиком: обрезанный «Host: www.ia»
// не выдаётся за имя. Понимает и строки с одним LF вместо CRLF.
// Путь, cookies и прочие заголовки не возвращаются и не логируются.
func ParseHTTPHost(raw []byte) (host string, complete bool) {
	head := raw
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		head, complete = raw[:i+2], true
	} else if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
		head, complete = raw[:i+1], true
	}
	// Последняя строка без перевода строки ещё не пришла целиком.
	last := bytes.LastIndexByte(head, '\n')
	if last < 0 {
		return "", complete
	}
	lines := bytes.Split(head[:last], []byte("\n"))
	for i := range lines {
		lines[i] = bytes.TrimSuffix(lines[i], []byte("\r"))
	}
	if h := hostFromRequestLine(lines[0]); h != "" {
		return h, complete
	}
	for _, line := range lines[1:] {
		if len(line) < 5 || !bytes.EqualFold(line[:5], []byte("host:")) {
			continue
		}
		return cleanHost(strings.TrimSpace(string(line[5:]))), complete
	}
	return "", complete
}

// hostFromRequestLine: «GET http://a.com/ HTTP/1.1» → a.com, «CONNECT a.com:443 HTTP/1.1» → a.com.
func hostFromRequestLine(line []byte) string {
	parts := strings.Fields(string(line))
	if len(parts) < 2 {
		return ""
	}
	target := parts[1]
	if parts[0] == "CONNECT" {
		return cleanHost(target)
	}
	for _, scheme := range []string{"http://", "https://"} {
		if len(target) > len(scheme) && strings.EqualFold(target[:len(scheme)], scheme) {
			auth := target[len(scheme):]
			if i := strings.IndexAny(auth, "/?#"); i >= 0 {
				auth = auth[:i]
			}
			if i := strings.LastIndexByte(auth, '@'); i >= 0 {
				auth = auth[i+1:] // userinfo не берём
			}
			return cleanHost(auth)
		}
	}
	return ""
}

// cleanHost убирает порт и скобки IPv6, приводит к нижнему регистру.
func cleanHost(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			h = h[1:i]
		}
	} else if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	if h == "" || len(h) > 253 || !validHost([]byte(h)) {
		return ""
	}
	return strings.ToLower(h)
}
