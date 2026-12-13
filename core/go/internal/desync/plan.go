package desync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"

	"dev.zvpn/core/internal/sniff"
)

// ErrNotApplicable — стратегия не подходит к этому пакету (нет SNI, имя разорвано
// заголовком TLS-записи, позиция вне пакета и т. п.). Это не неудача обхода:
// стратегию надо просто пропустить.
var ErrNotApplicable = errors.New("стратегия не подходит к этому пакету")

// Plan — как отправить первый пакет: данные после преобразований (tlsrec)
// и границы отправки.
type Plan struct {
	Data []byte
	// Cuts — границы частей (по возрастанию, внутри (0, len(Data))). Каждая
	// часть уходит отдельной записью в сокет с ожиданием отправки.
	Cuts []int
	// OOB — у каких границ первая часть уходит с «срочным» байтом (MSG_OOB).
	OOB map[int]bool
	// Records — сколько TLS-записей после tlsrec (для журнала).
	Records int
	// Disorder — части, кончающиеся на этих границах, уходят с TTL=1.
	Disorder map[int]bool
	// Fake — на месте частей, кончающихся на этих границах, сначала уходит
	// подделка FakeData[начало:граница] с TTL FakeTTL.
	Fake     map[int]bool
	FakeData []byte // той же длины, что Data: другое имя сайта и session id
	// FakeTTLSpec — как задано в стратегии (> 0 абсолютный, < 0 от числа хопов);
	// FakeTTL — итоговый, его выставляет вызывающий (SetFakeTTL) до Apply.
	FakeTTLSpec int
	FakeTTL     int
	// SNIAt — первый байт имени сайта в Data (после tlsrec); -1 — нет имени.
	SNIAt int
	// FakeSessionID — session id подделки: если сервер вернул его в ServerHello,
	// подделка дошла до сервера (TTL велик или ядро скопировало страницу).
	FakeSessionID []byte
}

// Lost — сколько частей намеренно теряется по дороге и придёт повтором ядра.
func (p Plan) Lost() int { return len(p.Disorder) + len(p.Fake) }

// NeedsHops: TTL подделки задан относительно числа хопов до сервера.
func (p Plan) NeedsHops() bool { return len(p.Fake) > 0 && p.FakeTTLSpec < 0 }

// SetFakeTTL вычисляет TTL подделки по числу хопов до сервера (0 — неизвестно).
// false — подделку нельзя отправить так, чтобы она не дошла до сервера.
func (p *Plan) SetFakeTTL(hops int) bool {
	if len(p.Fake) == 0 {
		return true
	}
	ttl := p.FakeTTLSpec
	if ttl < 0 {
		if hops <= 0 {
			return false
		}
		ttl = hops + ttl
	}
	// Относительный TTL всегда меньше числа хопов; абсолютный — выбор настройки
	// (если подделка дойдёт до сервера, это покажет эхо session id).
	if ttl < 1 {
		return false
	}
	p.FakeTTL = ttl
	return true
}

// hostInfo — положение имени сайта и домена второго уровня в исходном пакете.
type hostInfo struct {
	off, end       int // имя сайта: [off, end)
	sldOff, sldEnd int // домен второго уровня
	ok             bool
}

func newHostInfo(h sniff.Hello) hostInfo {
	if h.SNIOff < 0 || h.SNISplit || h.SNI == "" {
		return hostInfo{}
	}
	hi := hostInfo{off: h.SNIOff, end: h.SNIEnd, ok: true}
	labels := strings.Split(h.SNI, ".")
	// Домен второго уровня — предпоследняя метка (youtube в www.youtube.com).
	// Для одной метки — она сама.
	idx := max(len(labels)-2, 0)
	start := 0
	for i := 0; i < idx; i++ {
		start += len(labels[i]) + 1
	}
	hi.sldOff = h.SNIOff + start
	hi.sldEnd = hi.sldOff + len(labels[idx])
	return hi
}

// resolve переводит позицию в смещение исходного пакета длины n.
func resolve(p Pos, n int, hi hostInfo) (int, error) {
	if p.NeedsHost() && !hi.ok {
		return 0, ErrNotApplicable
	}
	var v int
	switch p.Base {
	case BaseAbs:
		v = p.Off
	case BaseEnd:
		v = n + p.Off
	case BaseSNI:
		v = hi.off + p.Off
	case BaseEndHost:
		v = hi.end + p.Off
	case BaseSLD:
		v = hi.sldOff + p.Off
	case BaseEndSLD:
		v = hi.sldEnd + p.Off
	case BaseMidSLD:
		v = (hi.sldOff+hi.sldEnd)/2 + p.Off
	}
	return v, nil
}

// Resolve строит план для первого пакета raw (ClientHello h разобран sniff).
//
// Позиции считаются в исходном пакете. tlsrec в позиции p вставляет заголовок
// новой записи перед байтом p; границы split после этого сдвигаются: позиция
// q > p — на +5, а q == p остаётся перед вставленным заголовком (как в byedpi:
// сегмент кончается ровно на границе записей).
func Resolve(s Strategy, raw []byte, h sniff.Hello) (Plan, error) {
	n := len(raw)
	hi := newHostInfo(h)
	if s.NeedsHost() && !hi.ok {
		return Plan{}, ErrNotApplicable
	}

	var recCuts, cuts []int
	oob, disorder, fake := map[int]bool{}, map[int]bool{}, map[int]bool{}
	fakeTTL := 0
	fakeTpl := false
	add := func(dst *[]int, p Pos) error {
		v, err := resolve(p, n, hi)
		if err != nil {
			return err
		}
		if v <= 0 || v >= n {
			return fmt.Errorf("%w: позиция %d вне пакета (%d Б)", ErrNotApplicable, v, n)
		}
		*dst = append(*dst, v)
		return nil
	}
	for _, st := range s.Steps {
		switch st.Kind {
		case KindTLSRec:
			for _, p := range st.Pos {
				if err := add(&recCuts, p); err != nil {
					return Plan{}, err
				}
			}
		case KindSplit:
			for _, p := range st.Pos {
				if err := add(&cuts, p); err != nil {
					return Plan{}, err
				}
			}
		case KindOOB:
			if err := add(&cuts, st.Pos[0]); err != nil {
				return Plan{}, err
			}
			oob[cuts[len(cuts)-1]] = true
		case KindDisorder, KindFake:
			for _, p := range st.Pos {
				if err := add(&cuts, p); err != nil {
					return Plan{}, err
				}
				if st.Kind == KindFake {
					fake[cuts[len(cuts)-1]] = true
				} else {
					disorder[cuts[len(cuts)-1]] = true
				}
			}
			if st.Kind == KindFake {
				fakeTTL = st.TTL
				fakeTpl = fakeTpl || st.Tpl
			}
		case KindLongSplit:
			recCuts = append(recCuts, hi.off+1)
			for v := hi.off + 1; v < hi.end; v += 5 {
				cuts = append(cuts, v)
			}
		}
	}

	slices.Sort(recCuts)
	recCuts = slices.Compact(recCuts) // совпавшие позиции — один заголовок, один сдвиг
	data, records, err := tlsrec(raw, h, recCuts)
	if err != nil {
		return Plan{}, err
	}
	shift := func(q int) int {
		d := 0
		for _, p := range recCuts {
			if q > p {
				d += 5
			}
		}
		return q + d
	}
	// at — где байт b исходного пакета оказался в Data: заголовок новой записи
	// вставлен перед каждой позицией tlsrec ≤ b.
	at := func(b int) int {
		d := 0
		for _, p := range recCuts {
			if p <= b {
				d += 5
			}
		}
		return b + d
	}
	plan := Plan{Data: data, OOB: map[int]bool{}, Records: records, Disorder: map[int]bool{}, Fake: map[int]bool{}, SNIAt: -1}
	if hi.ok {
		plan.SNIAt = at(hi.off)
	}
	for _, c := range cuts {
		v := shift(c)
		if v <= 0 || v >= len(data) {
			continue
		}
		if !slices.Contains(plan.Cuts, v) {
			plan.Cuts = append(plan.Cuts, v)
		}
		// На одной границе — один приём: fake важнее disorder, disorder важнее oob.
		switch {
		case fake[c]:
			plan.Fake[v] = true
			delete(plan.Disorder, v)
			delete(plan.OOB, v)
		case plan.Fake[v]:
		case disorder[c]:
			plan.Disorder[v] = true
			delete(plan.OOB, v)
		case plan.Disorder[v]:
		case oob[c]:
			plan.OOB[v] = true
		}
	}
	slices.Sort(plan.Cuts)
	if len(plan.Fake) > 0 && fakeTpl {
		tpl, sid, err := DecoyHello(DecoySNI)
		if err != nil {
			return Plan{}, fmt.Errorf("%w: шаблон подделки: %v", ErrNotApplicable, err)
		}
		fd := make([]byte, len(data)) // дальше шаблона — нули (не TLS), как в byedpi
		copy(fd, tpl)
		plan.FakeData, plan.FakeSessionID, plan.FakeTTLSpec = fd, sid, fakeTTL
		if err := plan.checkLeakDetectable(sid, sidAt); err != nil {
			return Plan{}, err
		}
	} else if len(plan.Fake) > 0 {
		fakeRaw, sid := fakeHello(raw, h)
		fd, _, err := tlsrec(fakeRaw, h, recCuts)
		if err != nil || len(fd) != len(data) {
			return Plan{}, ErrNotApplicable
		}
		plan.FakeData, plan.FakeSessionID, plan.FakeTTLSpec = fd, sid, fakeTTL
		if err := plan.checkLeakDetectable(sid, at(sidAt)); err != nil {
			return Plan{}, err
		}
	}
	return plan, nil
}

// checkLeakDetectable: если подделка хоть чем-то отличается от настоящих байтов,
// она должна целиком покрывать session id — иначе её доставку серверу (TTL
// велик, ядро скопировало страницу) по ответу не заметить, а приложение получит
// испорченное соединение (чужое имя или чужой session id).
func (p *Plan) checkLeakDetectable(sid []byte, sidFrom int) error {
	inFake := make([]bool, len(p.Data))
	changes := false
	prev := 0
	for _, c := range p.Cuts {
		if p.Fake[c] {
			for i := prev; i < c; i++ {
				inFake[i] = true
				if p.FakeData[i] != p.Data[i] {
					changes = true
				}
			}
		}
		prev = c
	}
	if !changes {
		return nil // подделка совпадает с настоящими байтами: дойдёт — не страшно
	}
	if len(sid) == 0 {
		return fmt.Errorf("%w: в ClientHello нет session id — доставку подделки серверу не заметить", ErrNotApplicable)
	}
	for i := sidFrom; i < sidFrom+len(sid); i++ {
		if i >= len(inFake) || !inFake[i] {
			return fmt.Errorf("%w: подделка не покрывает session id целиком — её доставку серверу не заметить", ErrNotApplicable)
		}
	}
	return nil
}

// sidAt — смещение session id в ClientHello одной записью: 5 (запись) + 4
// (handshake) + 2 (версия) + 32 (random) + 1 (длина).
const sidAt = 44

// fakeHello — подделка того же размера: имя сайта заменено подставным именем
// Google той же длины (на кэш-узлах Google у провайдеров DPI, по опыту zapret,
// пропускает только подделки с именем Google), session id инвертирован.
// Возвращает и новый session id.
func fakeHello(raw []byte, h sniff.Hello) ([]byte, []byte) {
	f := slices.Clone(raw)
	if h.SNIOff >= 0 && h.SNIEnd <= len(f) && h.SNIEnd > h.SNIOff {
		copy(f[h.SNIOff:h.SNIEnd], decoyHost(h.SNIEnd-h.SNIOff))
	}
	sid := h.SessionID()
	if l := len(sid); l > 0 && len(f) > sidAt+l && int(f[sidAt-1]) == l && bytes.Equal(f[sidAt:sidAt+l], sid) {
		for i := sidAt; i < sidAt+l; i++ {
			f[i] ^= 0xff
		}
		return f, slices.Clone(f[sidAt : sidAt+l])
	}
	return f, nil
}

// decoySuffix — домен подставного имени: Google не блокируется.
const decoySuffix = ".google.com"

// decoyHost — подставное имя длины n: «google.com» (n = 10) или случайные
// буквы + «.google.com» (n ≥ 12, метки не длиннее 63); иначе — случайные буквы.
func decoyHost(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = 'a' + byte(rand.IntN(26))
	}
	switch {
	case n == len(decoySuffix)-1:
		copy(out, decoySuffix[1:])
	case n > len(decoySuffix):
		pre := n - len(decoySuffix)
		copy(out[pre:], decoySuffix)
		for i := 63; i < pre-1; i += 64 {
			out[i] = '.'
		}
	}
	return out
}

// tlsrec разрезает первую TLS-запись пакета в позициях cuts (смещения исходного
// пакета). Работает только с ClientHello в одной записи: если записей уже
// несколько, разрезать нечего — ErrNotApplicable.
func tlsrec(raw []byte, h sniff.Hello, cuts []int) ([]byte, int, error) {
	if len(cuts) == 0 {
		return slices.Clone(raw), max(h.Records, 1), nil
	}
	if h.Records != 1 || len(raw) < 5 || raw[0] != 0x16 {
		return nil, 0, ErrNotApplicable
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	recEnd := 5 + recLen
	if recEnd > len(raw) {
		return nil, 0, ErrNotApplicable
	}
	cs := slices.Clone(cuts)
	slices.Sort(cs)
	cs = slices.Compact(cs)
	for _, c := range cs {
		if c <= 5 || c >= recEnd {
			return nil, 0, fmt.Errorf("%w: tlsrec %d вне первой записи", ErrNotApplicable, c)
		}
	}
	out := make([]byte, 0, len(raw)+5*len(cs))
	prev := 5
	bounds := append(cs, recEnd)
	for _, b := range bounds {
		out = append(out, raw[0], raw[1], raw[2], byte((b-prev)>>8), byte(b-prev))
		out = append(out, raw[prev:b]...)
		prev = b
	}
	out = append(out, raw[recEnd:]...) // данные после ClientHello (ранние данные и т. п.)
	return out, len(bounds), nil
}

// Describe — план для журнала: длины частей и OOB (без байтов).
func (p Plan) Describe() string {
	var b strings.Builder
	prev := 0
	for i, c := range append(slices.Clone(p.Cuts), len(p.Data)) {
		if i > 0 {
			b.WriteByte('+')
		}
		fmt.Fprintf(&b, "%d", c-prev)
		switch {
		case p.Fake[c]:
			fmt.Fprintf(&b, "(fake ttl %d)", p.FakeTTL)
		case p.Disorder[c]:
			b.WriteString("(ttl 1)")
		case p.OOB[c]:
			b.WriteString("(oob)")
		}
		prev = c
	}
	if p.Records > 1 {
		fmt.Fprintf(&b, ", записей %d", p.Records)
	}
	return b.String()
}
