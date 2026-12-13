// Package sniff разбирает первый пакет соединения приложения: TLS ClientHello
// (имя сайта SNI и его положение, ECH, постквантовый ключ, ALPN) и HTTP Host.
//
// Положения (SNIOff и др.) считаются в «сыром» потоке — с заголовками TLS-записей,
// — чтобы модуль обхода мог резать поток точно на этих байтах. ClientHello может
// занимать несколько TLS-записей: тогда смещения пересчитываются через заголовки.
//
// Пакет возвращает только метаданные. Байты нагрузки наружу не отдаются и в
// журнал не попадают (правило проекта).
package sniff

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
)

const (
	recordHeaderLen = 5
	maxRecordLen    = 16384 + 2048 // RFC 8446: TLSCiphertext до 2^14+256; берём с запасом
	hsHeaderLen     = 4

	contentHandshake = 0x16
	contentAlert     = 0x15
	hsClientHello    = 1
	hsServerHello    = 2

	extServerName      = 0x0000
	extSupportedGroups = 0x000a
	extALPN            = 0x0010
	extPreSharedKey    = 0x0029
	extEarlyData       = 0x002a
	extKeyShare        = 0x0033
	extECH             = 0xfe0d
)

var (
	ErrNotTLS     = errors.New("not a TLS handshake")
	ErrIncomplete = errors.New("incomplete TLS handshake")
	ErrMalformed  = errors.New("malformed ClientHello")
)

// Постквантовые гибридные группы: X25519MLKEM768, SecP256r1MLKEM768,
// SecP384r1MLKEM1024, X25519Kyber768Draft00 (устаревшая, ещё встречается).
var pqGroups = map[uint16]bool{0x11ec: true, 0x11eb: true, 0x11ed: true, 0x6399: true}

// Hello — метаданные ClientHello.
type Hello struct {
	SNI    string // имя сайта в нижнем регистре; "" если расширения нет
	SNIOff int    // смещение первого байта имени в сыром потоке; -1 если нет
	SNIEnd int    // смещение байта после имени в сыром потоке; -1 если нет
	SNILen int    // длина имени (в сыром потоке имя может быть разорвано заголовком записи)
	// SNISplit: имя разорвано границей TLS-записи, raw[SNIOff:SNIEnd] содержит
	// заголовок записи, а не только имя.
	SNISplit bool

	MsgLen    int  // длина handshake-сообщения вместе с 4-байтовым заголовком
	FlightLen int  // сколько байт сырого потока занимают записи с ClientHello (при Complete)
	Records   int  // сколько TLS-записей занимает ClientHello
	Complete  bool // сообщение получено целиком

	RecordVersion uint16 // версия в заголовке первой записи (обычно 0x0301)
	SessionIDLen  int
	sessionID     [32]byte

	ALPN      []string
	HasPQ     bool // постквантовая группа в supported_groups или key_share
	HasECH    bool // расширение ECH (настоящее или GREASE — по одному ClientHello их не различить)
	HasPSK    bool // pre_shared_key: возобновление сессии
	EarlyData bool
}

// SessionID — эхо, которое сервер обязан вернуть в ServerHello (TLS 1.3).
// Для проверки ответа; в журнал не пишется.
func (h *Hello) SessionID() []byte { return h.sessionID[:h.SessionIDLen] }

// IsTLSHandshakeStart: похоже ли начало потока на TLS-запись с handshake.
func IsTLSHandshakeStart(b []byte) bool {
	return len(b) >= 1 && b[0] == contentHandshake && (len(b) < 2 || b[1] == 0x03)
}

// assembler собирает handshake-байты из записей и помнит, где в сыром потоке
// лежит каждый байт handshake.
type assembler struct {
	hs      []byte
	segRaw  []int // начало фрагмента i в сыром потоке
	segHs   []int // начало фрагмента i в hs
	records int
	fullHs  int // сколько байт hs пришло в записях, полученных целиком
	rawEnd  int // конец последней полностью полученной записи
	need    int // длина handshake-сообщения с заголовком; -1 пока неизвестна
	version uint16
}

func (a *assembler) rawOffset(hsOff int) int {
	i := len(a.segHs) - 1
	for i > 0 && a.segHs[i] > hsOff {
		i--
	}
	return a.segRaw[i] + (hsOff - a.segHs[i])
}

// complete: сообщение получено целиком, и записи с ним тоже пришли целиком.
func (a *assembler) complete() bool { return a.need >= 0 && a.fullHs >= a.need }

// assemble собирает первое handshake-сообщение типа want из TLS-записей.
// Байты недошедшей последней записи тоже попадают в hs (чтобы найти SNI пораньше),
// но complete() учитывает только записи, полученные целиком.
func assemble(raw []byte, want byte) (*assembler, error) {
	a := &assembler{need: -1}
	off := 0
	for off+recordHeaderLen <= len(raw) {
		if raw[off] != contentHandshake || raw[off+1] != 0x03 {
			if a.records == 0 {
				return a, ErrNotTLS
			}
			return a, ErrMalformed // посреди сообщения пришла не handshake-запись
		}
		if a.records == 0 {
			a.version = binary.BigEndian.Uint16(raw[off+1:])
		}
		rl := int(binary.BigEndian.Uint16(raw[off+3:]))
		if rl == 0 || rl > maxRecordLen {
			return a, ErrMalformed
		}
		body := off + recordHeaderLen
		end := body + rl
		a.segRaw = append(a.segRaw, body)
		a.segHs = append(a.segHs, len(a.hs))
		a.hs = append(a.hs, raw[body:min(end, len(raw))]...)
		a.records++
		if a.need < 0 && len(a.hs) >= 1 && a.hs[0] != want {
			return a, ErrNotTLS
		}
		if a.need < 0 && len(a.hs) >= hsHeaderLen {
			a.need = hsHeaderLen + (int(a.hs[1])<<16 | int(a.hs[2])<<8 | int(a.hs[3]))
		}
		if end > len(raw) {
			break // запись пришла не целиком
		}
		a.fullHs = len(a.hs)
		a.rawEnd = end
		off = end
		if a.complete() {
			break
		}
	}
	return a, nil
}

// ParseClientHello разбирает начало потока приложения.
//
// ErrIncomplete — данных пока мало (Hello может быть заполнен частично, например
// SNI уже найден); ErrNotTLS — это не TLS-handshake; ErrMalformed — ошибка формата.
func ParseClientHello(raw []byte) (Hello, error) {
	h := Hello{SNIOff: -1, SNIEnd: -1}
	if !IsTLSHandshakeStart(raw) {
		return h, ErrNotTLS
	}
	a, err := assemble(raw, hsClientHello)
	h.Records = a.records
	h.RecordVersion = a.version
	if err != nil {
		return h, err
	}
	if a.need >= 0 {
		h.MsgLen = a.need
	}
	complete := a.complete()
	msg := a.hs
	if a.need >= 0 && len(msg) > a.need {
		msg = msg[:a.need]
	}
	if err := parseHelloBody(msg, a, &h); err != nil {
		if !errors.Is(err, ErrIncomplete) {
			return h, err
		}
		if complete || (a.need >= 0 && len(msg) >= a.need) {
			// Сообщение целиком, а полей не хватает: длины внутри не сходятся.
			return h, ErrMalformed
		}
	}
	if !complete {
		return h, ErrIncomplete
	}
	h.Complete = true
	h.FlightLen = a.rawEnd
	return h, nil
}

// reader — разбор с проверкой границ; любое чтение за пределы → ErrIncomplete.
type reader struct {
	b   []byte
	off int
}

func (r *reader) need(n int) error {
	if n < 0 || r.off+n > len(r.b) {
		return ErrIncomplete
	}
	return nil
}
func (r *reader) u8() (int, error) {
	if err := r.need(1); err != nil {
		return 0, err
	}
	v := int(r.b[r.off])
	r.off++
	return v, nil
}
func (r *reader) u16() (int, error) {
	if err := r.need(2); err != nil {
		return 0, err
	}
	v := int(binary.BigEndian.Uint16(r.b[r.off:]))
	r.off += 2
	return v, nil
}
func (r *reader) skip(n int) error {
	if err := r.need(n); err != nil {
		return err
	}
	r.off += n
	return nil
}

func parseHelloBody(msg []byte, a *assembler, h *Hello) error {
	r := reader{b: msg, off: hsHeaderLen}
	if err := r.skip(2 + 32); err != nil { // legacy_version + random
		return err
	}
	sidLen, err := r.u8()
	if err != nil {
		return err
	}
	if sidLen > 32 {
		return ErrMalformed
	}
	if err := r.need(sidLen); err != nil {
		return err
	}
	h.SessionIDLen = sidLen
	copy(h.sessionID[:], msg[r.off:r.off+sidLen])
	r.off += sidLen
	csLen, err := r.u16()
	if err != nil {
		return err
	}
	if csLen%2 != 0 {
		return ErrMalformed
	}
	if err := r.skip(csLen); err != nil {
		return err
	}
	compLen, err := r.u8()
	if err != nil {
		return err
	}
	if err := r.skip(compLen); err != nil {
		return err
	}
	if r.off == len(msg) && h.MsgLen > 0 && len(msg) >= h.MsgLen {
		return nil // ClientHello без расширений (допустимо, но редко)
	}
	extLen, err := r.u16()
	if err != nil {
		return err
	}
	extEnd := r.off + extLen
	if h.MsgLen > 0 && extEnd > h.MsgLen {
		return ErrMalformed
	}
	for r.off+4 <= min(extEnd, len(msg)) {
		typ, _ := r.u16()
		l, _ := r.u16()
		start := r.off
		if start+l > extEnd {
			return ErrMalformed
		}
		if start+l > len(msg) {
			// Расширение пришло не целиком. SNI всё же пробуем достать:
			// модулю обхода важно знать, где имя, даже до конца сообщения.
			if typ == extServerName {
				parseSNI(msg[start:], start, a, h)
			}
			return ErrIncomplete
		}
		ext := msg[start : start+l]
		switch typ {
		case extServerName:
			if err := parseSNI(ext, start, a, h); err != nil {
				return err
			}
		case extALPN:
			parseALPN(ext, h)
		case extSupportedGroups:
			if len(ext) >= 2 {
				for i := 2; i+1 < len(ext); i += 2 {
					if pqGroups[binary.BigEndian.Uint16(ext[i:])] {
						h.HasPQ = true
					}
				}
			}
		case extKeyShare:
			for i := 2; i+4 <= len(ext); {
				g := binary.BigEndian.Uint16(ext[i:])
				kl := int(binary.BigEndian.Uint16(ext[i+2:]))
				if pqGroups[g] {
					h.HasPQ = true
				}
				i += 4 + kl
			}
		case extECH:
			h.HasECH = true
		case extPreSharedKey:
			h.HasPSK = true
		case extEarlyData:
			h.EarlyData = true
		}
		r.off = start + l
	}
	if r.off < extEnd {
		return ErrIncomplete
	}
	return nil
}

// parseSNI: ext — данные расширения server_name, extStart — их смещение в handshake.
func parseSNI(ext []byte, extStart int, a *assembler, h *Hello) error {
	// server_name_list: len(2), затем записи type(1) len(2) name
	if len(ext) < 2+3 {
		return nil
	}
	listEnd := 2 + int(binary.BigEndian.Uint16(ext))
	for i := 2; i+3 <= min(listEnd, len(ext)); {
		typ := ext[i]
		nl := int(binary.BigEndian.Uint16(ext[i+1:]))
		ns := i + 3
		if typ == 0 { // host_name
			if ns+nl > len(ext) {
				return nil // имя пришло не целиком
			}
			name := ext[ns : ns+nl]
			if nl == 0 || nl > 253 || !validHost(name) {
				return ErrMalformed
			}
			h.SNI = strings.ToLower(string(name))
			h.SNIOff = a.rawOffset(extStart + ns)
			h.SNIEnd = a.rawOffset(extStart+ns+nl-1) + 1
			h.SNILen = nl
			h.SNISplit = h.SNIEnd-h.SNIOff != nl
			return nil
		}
		i = ns + nl
	}
	return nil
}

func validHost(b []byte) bool {
	for _, c := range b {
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func parseALPN(ext []byte, h *Hello) {
	if len(ext) < 2 {
		return
	}
	end := min(2+int(binary.BigEndian.Uint16(ext)), len(ext))
	for i := 2; i < end; {
		l := int(ext[i])
		if i+1+l > end {
			return
		}
		h.ALPN = append(h.ALPN, string(ext[i+1:i+1+l]))
		i += 1 + l
	}
}

// helloRetryRandom — особое значение random в ServerHello, означающее HelloRetryRequest
// (RFC 8446, 4.1.3: SHA-256 от «HelloRetryRequest»).
var helloRetryRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// ServerHello — то, что нужно модулю обхода из первого ответа сервера.
type ServerHello struct {
	HRR          bool // HelloRetryRequest: сервер просит второй ClientHello
	SessionIDLen int
	sessionID    [32]byte
	FlightLen    int // сколько байт сырого потока занимают записи с ServerHello
}

func (s *ServerHello) SessionID() []byte { return s.sessionID[:s.SessionIDLen] }

// Ответ сервера, который не является ServerHello.
var (
	ErrAlert          = errors.New("TLS alert from server")
	ErrNotServerHello = errors.New("not a ServerHello")
)

// ParseServerHello разбирает начало ответа сервера: ServerHello целиком (он может
// занимать несколько записей), TLS alert (ErrAlert), не TLS (ErrNotServerHello)
// или мало данных (ErrIncomplete).
func ParseServerHello(raw []byte) (ServerHello, error) {
	var s ServerHello
	if len(raw) == 0 {
		return s, ErrIncomplete
	}
	if raw[0] == contentAlert {
		return s, ErrAlert
	}
	if raw[0] != contentHandshake || (len(raw) >= 2 && raw[1] != 0x03) {
		return s, ErrNotServerHello
	}
	a, err := assemble(raw, hsServerHello)
	if err != nil {
		if errors.Is(err, ErrNotTLS) {
			return s, ErrNotServerHello
		}
		return s, err
	}
	if !a.complete() {
		return s, ErrIncomplete
	}
	msg := a.hs[:a.need]
	// ServerHello: type(1) len(3) version(2) random(32) sid_len(1) sid ...
	const sidAt = hsHeaderLen + 2 + 32
	if len(msg) < sidAt+1 {
		return s, ErrNotServerHello
	}
	s.HRR = bytes.Equal(msg[hsHeaderLen+2:sidAt], helloRetryRandom)
	sl := int(msg[sidAt])
	if sl > 32 || len(msg) < sidAt+1+sl {
		return s, ErrNotServerHello
	}
	s.SessionIDLen = sl
	copy(s.sessionID[:], msg[sidAt+1:sidAt+1+sl])
	s.FlightLen = a.rawEnd
	return s, nil
}
