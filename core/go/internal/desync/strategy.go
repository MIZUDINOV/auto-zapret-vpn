// Package desync — приёмы обхода DPI на обычном TCP-сокете (без root):
// как разрезать и отправить первый пакет приложения (TLS ClientHello).
//
// Логика позиций, разрезания TLS-записи (tlsrec) и отправки частей с ожиданием
// и OOB перенесена на Go по мотивам byedpi (packets.c: part_tls; desync.c:
// gen_offset, send_oob, sock_has_notsent), © hufrea, лицензия MIT:
// https://github.com/hufrea/byedpi (v17.3, 97bdf6b). Код ByeDPIAndroid и
// ByeByeDPI (GPL-3.0) не используется.
//
// Стратегия — строка вида «tlsrec(s+1)+split(s+1)»: шаги через «+»
// (на верхнем уровне), у шага — позиции в скобках через запятую.
//
// Позиции (в исходном первом пакете, до преобразований):
//
//	N         — абсолютное смещение от начала пакета
//	-N        — N байт от конца
//	s+N, s-N  — от первого байта имени сайта (SNI)
//	endhost±N — от конца имени сайта
//	sld±N     — от начала домена второго уровня (youtube в www.youtube.com)
//	endsld±N  — от конца домена второго уровня
//	midsld    — середина домена второго уровня
//
// Шаги:
//
//	tlsrec(p,...) — разрезать TLS-запись на две в позиции p (DPI, разбирающий
//	                только первую запись, не видит имени целиком)
//	split(p,...)  — границы TCP-сегментов: каждая часть уходит отдельно
//	oob(p)        — граница сегмента p, и к первой части добавляется «срочный»
//	                байт (MSG_OOB): сервер его не видит, а DPI видит лишний байт
//	longsplit     — tlsrec(s+1) и разрезы через каждые 5 байт имени сайта
//	disorder(p,...) — часть, кончающаяся в p, уходит с TTL=1 и теряется по
//	                дороге; ядро само повторяет её позже с обычным TTL. DPI видит
//	                поток не по порядку и с дыркой.
//	fake(p,...[,ttl=N]) — на месте части, кончающейся в p, сначала уходит
//	                поддельный ClientHello (другое имя, другой session id) с малым
//	                TTL: до DPI доходит, до сервера — нет. Настоящие байты ядро
//	                отправит повтором (трюк byedpi: vmsplice/splice, страница
//	                подменяется после отправки). ttl=N — абсолютный TTL, ttl=-N —
//	                на N меньше числа хопов до сервера (по умолчанию -1).
package desync

import (
	"fmt"
	"strconv"
	"strings"
)

// Kind — вид шага стратегии.
type Kind uint8

const (
	KindTLSRec Kind = iota + 1
	KindSplit
	KindOOB
	KindLongSplit
	KindDisorder
	KindFake
)

var kindNames = map[string]Kind{"tlsrec": KindTLSRec, "split": KindSplit, "oob": KindOOB, "longsplit": KindLongSplit,
	"disorder": KindDisorder, "fake": KindFake}

// DefaultFakeTTL — TTL поддельного пакета по умолчанию: на 1 меньше хопов до сервера.
const DefaultFakeTTL = -1

// Base — от чего отсчитывается позиция.
type Base uint8

const (
	BaseAbs     Base = iota // от начала пакета
	BaseEnd                 // от конца пакета
	BaseSNI                 // от начала имени сайта
	BaseEndHost             // от конца имени сайта
	BaseSLD                 // от начала домена второго уровня
	BaseEndSLD              // от конца домена второго уровня
	BaseMidSLD              // середина домена второго уровня
)

// Pos — позиция: база и смещение.
type Pos struct {
	Base Base
	Off  int
}

// NeedsHost: позиция отсчитывается от имени сайта.
func (p Pos) NeedsHost() bool { return p.Base >= BaseSNI }

// Step — шаг стратегии.
type Step struct {
	Kind Kind
	Pos  []Pos
	// TTL — только для fake: > 0 абсолютный, < 0 — относительно числа хопов.
	TTL int
	// Tpl — только для fake: подделка — отдельный короткий ClientHello с
	// разрешённым именем (www.google.com), дальше нули, как в byedpi; без Tpl —
	// копия настоящего ClientHello с подставным именем той же длины.
	Tpl bool
}

// Strategy — разобранная стратегия.
type Strategy struct {
	ID    string // как записано в настройках
	Steps []Step
}

// NeedsHost: стратегии нужно имя сайта (SNI).
func (s Strategy) NeedsHost() bool {
	for _, st := range s.Steps {
		if st.Kind == KindLongSplit || st.Kind == KindFake { // fake подменяет имя
			return true
		}
		for _, p := range st.Pos {
			if p.NeedsHost() {
				return true
			}
		}
	}
	return false
}

// HasFake: в стратегии есть подделка (fake).
func (s Strategy) HasFake() bool {
	for _, st := range s.Steps {
		if st.Kind == KindFake {
			return true
		}
	}
	return false
}

// NeedsHops: у стратегии есть подделка с TTL от числа хопов.
func (s Strategy) NeedsHops() bool {
	for _, st := range s.Steps {
		if st.Kind == KindFake && st.TTL < 0 {
			return true
		}
	}
	return false
}

// Parse разбирает строку стратегии.
// None — первый пакет без приёмов: ClientHello уходит как есть. Первая
// ступень самообучения для прочих сайтов: большинство не заблокировано, и
// подделка или разрезы им ни к чему; вердикт и сторож — как у любой стратегии.
const None = "none"

func Parse(id string) (Strategy, error) {
	s := Strategy{ID: id}
	if strings.TrimSpace(id) == None {
		return Strategy{ID: None}, nil
	}
	parts, err := splitTop(strings.TrimSpace(id))
	if err != nil {
		return s, err
	}
	if len(parts) == 0 {
		return s, fmt.Errorf("стратегия %q: пусто", id)
	}
	for _, part := range parts {
		name, args := part, ""
		if i := strings.IndexByte(part, '('); i >= 0 {
			if !strings.HasSuffix(part, ")") {
				return s, fmt.Errorf("стратегия %q: нет «)» в %q", id, part)
			}
			name, args = part[:i], part[i+1:len(part)-1]
		}
		k, ok := kindNames[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return s, fmt.Errorf("стратегия %q: неизвестный шаг %q", id, name)
		}
		st := Step{Kind: k}
		if k == KindFake {
			st.TTL = DefaultFakeTTL
		}
		if strings.TrimSpace(args) != "" {
			for _, a := range strings.Split(args, ",") {
				if strings.EqualFold(strings.TrimSpace(a), "tpl") {
					if k != KindFake {
						return s, fmt.Errorf("стратегия %q: tpl допустим только у fake", id)
					}
					st.Tpl = true
					continue
				}
				if v, isTTL := strings.CutPrefix(strings.ToLower(strings.ReplaceAll(a, " ", "")), "ttl="); isTTL {
					n, err := strconv.Atoi(v)
					if err != nil || n == 0 || n > 64 || n < -16 || k != KindFake {
						return s, fmt.Errorf("стратегия %q: ttl=%s допустим только у fake, от -16 до 64 и не 0", id, v)
					}
					st.TTL = n
					continue
				}
				p, err := ParsePos(a)
				if err != nil {
					return s, fmt.Errorf("стратегия %q: %w", id, err)
				}
				st.Pos = append(st.Pos, p)
			}
		}
		switch k {
		case KindLongSplit:
			if len(st.Pos) != 0 {
				return s, fmt.Errorf("стратегия %q: у longsplit нет позиций", id)
			}
		default:
			if len(st.Pos) == 0 {
				return s, fmt.Errorf("стратегия %q: у шага %s нет позиций", id, name)
			}
		}
		if k == KindOOB && len(st.Pos) != 1 {
			return s, fmt.Errorf("стратегия %q: у oob ровно одна позиция", id)
		}
		s.Steps = append(s.Steps, st)
	}
	ttl := 0
	for _, st := range s.Steps {
		if st.Kind == KindFake {
			if ttl != 0 && st.TTL != ttl {
				return s, fmt.Errorf("стратегия %q: у подделок разный ttl — нужен один", id)
			}
			ttl = st.TTL
		}
	}
	return s, nil
}

// splitTop делит «a(x+1)+b(y)» по «+» вне скобок.
func splitTop(s string) ([]string, error) {
	var out []string
	depth, start := 0, 0
	for i, c := range s {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("стратегия %q: лишняя «)»", s)
			}
		case '+':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("стратегия %q: незакрытая «(»", s)
	}
	if last := strings.TrimSpace(s[start:]); last != "" || len(out) > 0 {
		out = append(out, last)
	}
	for _, p := range out {
		if p == "" {
			return nil, fmt.Errorf("стратегия %q: пустой шаг", s)
		}
	}
	return out, nil
}

// ParsePos разбирает одну позицию.
func ParsePos(a string) (Pos, error) {
	a = strings.ToLower(strings.TrimSpace(a))
	bases := []struct {
		prefix string
		base   Base
	}{
		{"endhost", BaseEndHost}, {"endsld", BaseEndSLD}, {"midsld", BaseMidSLD},
		{"sld", BaseSLD}, {"s", BaseSNI},
	}
	for _, b := range bases {
		if !strings.HasPrefix(a, b.prefix) {
			continue
		}
		rest := a[len(b.prefix):]
		if rest == "" {
			return Pos{b.base, 0}, nil
		}
		if rest[0] != '+' && rest[0] != '-' {
			continue // например, «sld» не должно ловить «s»+«ld»
		}
		n, err := strconv.Atoi(rest)
		if err != nil {
			return Pos{}, fmt.Errorf("позиция %q: %v", a, err)
		}
		return Pos{b.base, n}, nil
	}
	n, err := strconv.Atoi(a)
	if err != nil {
		return Pos{}, fmt.Errorf("позиция %q: неизвестный формат", a)
	}
	if n < 0 {
		return Pos{BaseEnd, n}, nil
	}
	return Pos{BaseAbs, n}, nil
}
