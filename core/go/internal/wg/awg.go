package wg

// Параметры AmneziaWG (amneziawg-go/v3): маскировка WireGuard от DPI.
// Правила разбора повторяют официальные клиенты (amneziawg-tools, amneziawg-android)
// и проверки самой библиотеки (device/uapi.go: mergeWithDevice, noise-types.go,
// obf.go), чтобы ошибку увидел человек при импорте, а не при подключении.
// Без этих параметров конфиг — обычный WireGuard, байт в байт.

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

const (
	maxUDP     = 65507 // наибольший UDP-пакет поверх IPv4
	maxSegment = 65535 // буфер сообщения в amneziawg-go (MaxSegmentSize на Linux/Android)
	pathMTU    = 1500  // типичный MTU физической сети: больше — пакет дробится
)

// Range — значение «a» или «a-b» (uint32, a <= b), как UintRange библиотеки.
// Нулевой — не задан (библиотека берёт значение по умолчанию).
type Range struct{ Lo, Hi uint32 }

func (r Range) IsZero() bool { return r.Lo == 0 && r.Hi == 0 }

// String — запись для UAPI и UI: «25» или «25-35».
func (r Range) String() string {
	if r.Lo == r.Hi {
		return strconv.FormatUint(uint64(r.Lo), 10)
	}
	return strconv.FormatUint(uint64(r.Lo), 10) + "-" + strconv.FormatUint(uint64(r.Hi), 10)
}

func (r Range) overlaps(o Range) bool { return r.Lo <= o.Hi && o.Lo <= r.Hi }

// parseRange — «a» или «a-b». Пробелы внутри убираются, как у awg-quick
// («10 - 100»); библиотека их не принимает, поэтому в UAPI идёт уже без них.
func parseRange(s string) (Range, bool) {
	s = strings.Join(strings.Fields(s), "")
	lo, hi, isRange := strings.Cut(s, "-")
	a, err := strconv.ParseUint(lo, 10, 32)
	if err != nil {
		return Range{}, false
	}
	b := a
	if isRange {
		if b, err = strconv.ParseUint(hi, 10, 32); err != nil || b < a {
			return Range{}, false
		}
	}
	return Range{uint32(a), uint32(b)}, true
}

// AWG — параметры AmneziaWG из [Interface]. Нулевое значение — обычный WireGuard.
type AWG struct {
	Jc, Jmin, Jmax   uint32
	S                [4]uint32 // S1..S4: 0..65535
	H                [4]Range  // H1..H4; значение — только если HSet
	HSet             [4]bool   // H задан явно (в том числе «0» — тип пакета 0)
	I                [5]string // I1..I5: цепочки тегов как есть
	HeaderProtection *Key      // защита заголовков (AWG 3), общий с сервером ключ
	ContentPadding   Range     // AWG 3
	RekeyAfterTime   Range     // таймеры AWG 3, секунды; нулевые — как у WireGuard
	RekeyTimeout     Range
	RejectAfterTime  Range
	KeepaliveTimeout Range
	MaxHandshakes    Range // MaxHandshakeAttempts
	RandomTrailers   bool  // AWG 3.1
	DisableCookies   bool  // AWG 3.1
}

// Enabled — задан хоть один параметр AmneziaWG.
func (a *AWG) Enabled() bool { return a.version() != "" }

// version — минимальная версия AmneziaWG, которой нужны заданные параметры
// (для UI: «AmneziaWG 2»). Пусто — обычный WireGuard.
func (a *AWG) version() string {
	switch {
	case a.RandomTrailers || a.DisableCookies:
		return "AmneziaWG 3.1"
	case a.HeaderProtection != nil || !a.ContentPadding.IsZero() || !a.RekeyAfterTime.IsZero() ||
		!a.RekeyTimeout.IsZero() || !a.RejectAfterTime.IsZero() || !a.KeepaliveTimeout.IsZero() || !a.MaxHandshakes.IsZero():
		return "AmneziaWG 3"
	case a.S[2] != 0 || a.S[3] != 0 || a.hRanges():
		return "AmneziaWG 2"
	case a.I != [5]string{}:
		return "AmneziaWG 1.5" // пакеты I1–I5 появились в 1.5
	case a.Jc != 0 || a.Jmin != 0 || a.Jmax != 0 || a.S[0] != 0 || a.S[1] != 0 || a.HSet != [4]bool{}:
		return "AmneziaWG"
	}
	return ""
}

// hRanges — хоть один H задан диапазоном (AmneziaWG 2).
func (a *AWG) hRanges() bool {
	for i, h := range a.H {
		if a.HSet[i] && h.Lo != h.Hi {
			return true
		}
	}
	return false
}

// h — действующее значение Hn: заданное или по умолчанию (n), как в библиотеке.
func (a *AWG) h(i int) Range {
	if a.HSet[i] {
		return a.H[i]
	}
	return Range{uint32(i + 1), uint32(i + 1)}
}

// writeUAPI — параметры AmneziaWG для IpcSet. Только уровень устройства:
// библиотека требует их до первого public_key. Пустых строк быть не должно
// (пустая строка завершает IpcSet).
func (a *AWG) writeUAPI(b *strings.Builder) {
	u := func(k string, v uint32) {
		if v != 0 {
			fmt.Fprintf(b, "%s=%d\n", k, v)
		}
	}
	r := func(k string, v Range) {
		if !v.IsZero() {
			fmt.Fprintf(b, "%s=%s\n", k, v)
		}
	}
	u("jc", a.Jc)
	u("jmin", a.Jmin)
	u("jmax", a.Jmax)
	for i, s := range a.S {
		u(fmt.Sprintf("s%d", i+1), s)
	}
	// H1..H4 — все четыре сразу: библиотека проверяет пересечение с текущими
	// значениями, и одно H1=3 без остальных столкнулось бы с H3=3 по умолчанию.
	if a.HSet != [4]bool{} {
		for i := range a.H {
			fmt.Fprintf(b, "h%d=%s\n", i+1, a.h(i)) // явный «0» тоже: это тип пакета 0
		}
	}
	for i, s := range a.I {
		if s != "" {
			fmt.Fprintf(b, "i%d=%s\n", i+1, s)
		}
	}
	if a.HeaderProtection != nil {
		fmt.Fprintf(b, "header_protection_key=%s\n", a.HeaderProtection.hex())
	}
	r("content_padding_addition", a.ContentPadding)
	r("rekey_after_time", a.RekeyAfterTime)
	r("rekey_timeout", a.RekeyTimeout)
	r("reject_after_time", a.RejectAfterTime)
	r("keepalive_timeout", a.KeepaliveTimeout)
	r("max_handshake_attempts", a.MaxHandshakes)
	if a.RandomTrailers {
		b.WriteString("random_trailers=true\n")
	}
	if a.DisableCookies {
		b.WriteString("disable_cookies=true\n")
	}
}

// ── разбор параметров AmneziaWG ──────────────────────────────────────────

// Устаревшие параметры AmneziaWG 1.5: библиотека v3 их не знает, официальные
// клиенты отвергают. Пропускаем с предупреждением — это пакеты только клиента.
var awgLegacy = map[string]bool{"j1": true, "j2": true, "j3": true, "itime": true}

// awgKey разбирает параметр AmneziaWG из [Interface]. false — это не он.
func (p *parser) awgKey(n int, key, lkey, val string) bool {
	a := &p.cfg.AWG
	uintVal := func(max uint64) (uint32, bool) {
		v, err := strconv.ParseUint(strings.TrimSpace(val), 10, 32)
		if err != nil || v > max {
			p.errorf(n, "%s: «%s» — нужно целое число от 0 до %d", key, shown(val), max)
			return 0, false
		}
		return uint32(v), true
	}
	rangeVal := func(dst *Range, what string) bool {
		if !p.once(n, key, lkey) {
			return false
		}
		v, ok := parseRange(val)
		if !ok {
			p.errorf(n, "%s: «%s» — нужно %s: число или диапазон «от-до» (пример: 10-100)", key, shown(val), what)
			return false
		}
		*dst = v
		return true
	}
	// Таймеры и число попыток: 0 в диапазоне — «по умолчанию» лишь целиком;
	// «0-5» иногда давало бы 0 секунд/попыток.
	timing := func(dst *Range, what string) {
		rangeVal(dst, what)
		if dst.Lo == 0 && dst.Hi != 0 {
			p.warnf(n, "%s: диапазон начинается с 0 — иногда будет выбрано 0 (значение по умолчанию WireGuard)", key)
		}
	}
	switch lkey {
	case "jc":
		if p.once(n, key, lkey) {
			if v, ok := uintVal(65535); ok {
				a.Jc = v
				if v > 32 {
					p.warnf(n, "Jc = %d — столько мусорных пакетов перед каждым рукопожатием замедлит подключение (обычно 4–12)", v)
				}
			}
		}
	case "jmin":
		if p.once(n, key, lkey) {
			if v, ok := uintVal(65535); ok {
				a.Jmin = v
			}
		}
	case "jmax":
		if p.once(n, key, lkey) {
			if v, ok := uintVal(65535); ok {
				a.Jmax = v
			}
		}
	case "s1", "s2", "s3", "s4":
		if p.once(n, key, lkey) {
			if v, ok := uintVal(65535); ok {
				a.S[lkey[1]-'1'] = v
			}
		}
	case "h1", "h2", "h3", "h4":
		i := lkey[1] - '1'
		a.HSet[i] = rangeVal(&a.H[i], "тип пакета")
	case "i1", "i2", "i3", "i4", "i5":
		if !p.once(n, key, lkey) {
			return true
		}
		if msg := checkTags(val); msg != "" {
			p.errorf(n, "%s: %s", key, msg)
			return true
		}
		a.I[lkey[1]-'1'] = val
	case "headerprotectionkey":
		if !p.once(n, key, lkey) {
			return true
		}
		if val == "" {
			return true // пусто — защита выключена (как у amneziawg-android)
		}
		if k, ok := p.key(n, key, val); ok {
			a.HeaderProtection = &k
		}
	case "contentpaddingaddition":
		rangeVal(&a.ContentPadding, "число байт")
	case "rekeyaftertime":
		timing(&a.RekeyAfterTime, "число секунд")
	case "rekeytimeout":
		timing(&a.RekeyTimeout, "число секунд")
	case "rejectaftertime":
		timing(&a.RejectAfterTime, "число секунд")
	case "keepalivetimeout":
		timing(&a.KeepaliveTimeout, "число секунд")
	case "maxhandshakeattempts":
		timing(&a.MaxHandshakes, "число попыток")
	case "randomtrailers", "disablecookies":
		if !p.once(n, key, lkey) {
			return true
		}
		v, ok := parseBool(val)
		if !ok {
			p.errorf(n, "%s: «%s» — нужно on или off", key, shown(val))
			return true
		}
		if lkey == "randomtrailers" {
			a.RandomTrailers = v
		} else {
			a.DisableCookies = v
		}
	default:
		if awgLegacy[lkey] {
			p.warnf(n, "%s — параметр старой версии AmneziaWG (1.5), в текущей не используется, пропущен", key)
			return true
		}
		return false
	}
	return true
}

// parseBool — как в конфигах AmneziaWG: on/off, а также true/false, yes/no, 1/0.
func parseBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "on", "true", "yes", "1":
		return true, true
	case "off", "false", "no", "0":
		return false, true
	}
	return false, false
}

// awgCheck — проверки параметров AmneziaWG целиком (как mergeWithDevice
// библиотеки) с понятными ошибками; line — строка [Interface].
func (p *parser) awgCheck(line int) {
	a := &p.cfg.AWG
	if a.Jmin > a.Jmax {
		p.errorf(p.lineOf("jmin", line), "Jmin (%d) больше Jmax (%d) — мусорные пакеты не сформировать", a.Jmin, a.Jmax)
	}
	if a.Jc > 0 && a.Jmax == 0 {
		p.warnf(p.lineOf("jc", line), "Jc задан, а Jmax = 0 — мусорные пакеты будут пустыми")
	}
	mtu := uint32(p.cfg.mtu())
	switch {
	case a.Jmax > maxUDP:
		p.errorf(p.lineOf("jmax", line), "Jmax (%d) больше предельного UDP-пакета (%d) — рукопожатие не уйдёт", a.Jmax, maxUDP)
	case a.Jmax > pathMTU:
		p.warnf(p.lineOf("jmax", line), "Jmax (%d) больше %d — мусорные пакеты могут дробиться", a.Jmax, pathMTU)
	}
	// Пакеты I1..I5, мусор и рукопожатие уходят одной пачкой; больше пачки
	// транспорт библиотеки не вмещает (выход за границу массива — падение).
	nI := 0
	for _, s := range a.I {
		if s != "" {
			nI++
		}
	}
	if int(a.Jc)+nI+1 > conn.IdealBatchSize {
		p.errorf(p.lineOf("jc", line), "Jc (%d) вместе с пакетами I (%d) и рукопожатием больше %d — так отправить нельзя, уменьшите Jc", a.Jc, nI, conn.IdealBatchSize)
	}
	// Дополнение S1..S4 к сообщениям: пакет должен поместиться в UDP, а S4 —
	// ещё и в буфер транспорта вместе с пакетом MTU (иначе обрезка или падение).
	for i, size := range []uint32{148, 92, 64} { // инициация, ответ, cookie
		switch total := a.S[i] + size; {
		case total > maxUDP:
			p.errorf(p.lineOf(fmt.Sprintf("s%d", i+1), line), "S%d (%d) слишком велик: пакет рукопожатия %d байт больше предельного UDP (%d)", i+1, a.S[i], total, maxUDP)
		case total > pathMTU:
			p.warnf(p.lineOf(fmt.Sprintf("s%d", i+1), line), "S%d (%d): пакет рукопожатия %d байт больше %d — может дробиться", i+1, a.S[i], total, pathMTU)
		}
	}
	switch total := a.S[3] + 32 + mtu; {
	case total > maxSegment:
		p.errorf(p.lineOf("s4", line), "S4 (%d) слишком велик при MTU %d: пакет данных %d байт не помещается (максимум %d)", a.S[3], mtu, total, maxSegment)
	case total > pathMTU && a.S[3] > 0:
		p.warnf(p.lineOf("s4", line), "S4 (%d) при MTU %d: пакет данных %d байт больше %d — может дробиться, уменьшите MTU", a.S[3], mtu, total, pathMTU)
	}
	// H1..H4 не пересекаются (незаданные — 1, 2, 3, 4, как в библиотеке).
	var h [4]Range
	for i := range h {
		h[i] = a.h(i)
	}
	desc := func(i int) string {
		if !a.HSet[i] {
			return fmt.Sprintf("H%d (%s, по умолчанию)", i+1, h[i])
		}
		return fmt.Sprintf("H%d (%s)", i+1, h[i])
	}
	for i := range h {
		for j := range i {
			if h[i].overlaps(h[j]) {
				// Строка — заданного из двух (незаданный — значение по умолчанию).
				at := i
				if !a.HSet[i] {
					at = j
				}
				p.errorf(p.lineOf(fmt.Sprintf("h%d", at+1), line), "%s пересекается с %s — типы пакетов должны различаться", desc(i), desc(j))
			}
		}
	}
	// Защите заголовков нужен nonce из случайного дополнения S1..S4 (12 байт).
	if a.HeaderProtection != nil {
		for i, s := range a.S {
			if s < 12 {
				p.errorf(p.lineOf("headerprotectionkey", line), "HeaderProtectionKey требует S1–S4 не меньше 12, а S%d = %d", i+1, s)
				break
			}
		}
	}
	for i, s := range a.I {
		switch n := tagsLen(s); {
		case n > maxUDP:
			p.errorf(p.lineOf(fmt.Sprintf("i%d", i+1), line), "I%d: пакет %d байт больше предельного UDP (%d) — рукопожатие не уйдёт", i+1, n, maxUDP)
		case n > pathMTU:
			p.warnf(p.lineOf(fmt.Sprintf("i%d", i+1), line), "I%d: пакет %d байт больше %d — может дробиться", i+1, n, pathMTU)
		}
	}
}

// lineOf — строка параметра [Interface] (для замечаний), иначе def.
func (p *parser) lineOf(lkey string, def int) int {
	if n, ok := p.ifaceSeen[lkey]; ok {
		return n
	}
	return def
}

// ── теги I1..I5 (как newObfChain в device/obf.go) ────────────────────────

// checkTags проверяет цепочку «<b 0x…><r 10><t>…». Текст вне <…> библиотека
// пропускает — мы тоже. Пусто — ошибки нет. Возвращает текст ошибки или "".
func checkTags(s string) string {
	_, msg := parseTags(s)
	return msg
}

// tagsLen — длина пакета по цепочке тегов (0 для неверной).
func tagsLen(s string) int {
	n, _ := parseTags(s)
	return n
}

func parseTags(s string) (size int, msg string) {
	for {
		start := strings.IndexByte(s, '<')
		if start < 0 {
			return size, ""
		}
		end := strings.IndexByte(s[start:], '>')
		if end < 0 {
			return 0, "не закрыт тег «>»"
		}
		parts := strings.Fields(s[start+1 : start+end])
		s = s[start+end+1:]
		if len(parts) == 0 {
			return 0, "пустой тег «<>»"
		}
		arg := ""
		if len(parts) > 1 {
			arg = parts[1]
		}
		switch parts[0] {
		case "b":
			h := strings.TrimPrefix(arg, "0x")
			if h == "" {
				return 0, "тег <b>: нет байтов (пример: <b 0x1234>)"
			}
			if len(h)%2 != 0 {
				return 0, "тег <b>: нечётное число hex-символов"
			}
			if _, err := hex.DecodeString(h); err != nil {
				return 0, "тег <b>: не hex (пример: <b 0x1234>)"
			}
			size += len(h) / 2
		case "r", "rc", "rd", "dz":
			v, err := strconv.Atoi(arg)
			if err != nil || v < 0 || v > 65535 {
				return 0, fmt.Sprintf("тег <%s>: нужна длина — число от 0 до 65535", parts[0])
			}
			size += v
		case "t":
			size += 4
		case "d", "ds":
			// данные — в пакетах I не используются, длина 0
		default:
			return 0, fmt.Sprintf("неизвестный тег <%s> — бывают b, r, rc, rd, t", shown(parts[0]))
		}
		if size > maxSegment {
			return size, "" // дальше не считаем: ошибку «больше UDP» даст awgCheck
		}
	}
}
