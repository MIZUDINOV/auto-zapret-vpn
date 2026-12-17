package desync

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"dev.zvpn/core/internal/sniff"
)

func fixture(t *testing.T, name string) ([]byte, sniff.Hello) {
	t.Helper()
	raw, err := os.ReadFile("../sniff/testdata/" + name + ".bin")
	if err != nil {
		t.Fatal(err)
	}
	h, err := sniff.ParseClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, h
}

func mustParse(t *testing.T, id string) Strategy {
	t.Helper()
	s, err := Parse(id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParse(t *testing.T) {
	s := mustParse(t, "tlsrec(s+1)+split(1,s+1,s+4,sld-2,midsld,sld+2,endhost-1)")
	if len(s.Steps) != 2 || s.Steps[0].Kind != KindTLSRec || len(s.Steps[1].Pos) != 7 {
		t.Fatalf("%+v", s)
	}
	if s.Steps[1].Pos[0] != (Pos{BaseAbs, 1}) || s.Steps[1].Pos[4] != (Pos{BaseMidSLD, 0}) || s.Steps[1].Pos[6] != (Pos{BaseEndHost, -1}) {
		t.Fatalf("pos %+v", s.Steps[1].Pos)
	}
	if p, _ := ParsePos("-3"); p != (Pos{BaseEnd, -3}) {
		t.Fatal("negative")
	}
	for _, bad := range []string{"", "split", "split()", "warp(1)", "split(1", "split(1))", "oob(1,2)", "longsplit(1)", "split(x)", "tlsrec(s+1)++split(1)"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := Parse("longsplit"); err != nil {
		t.Fatal(err)
	}
}

// Все стратегии по умолчанию разбираются.
func TestDefaultStrategiesParse(t *testing.T) {
	for _, id := range []string{
		"tlsrec(s+1)+split(s+1)", "tlsrec(s+1)", "split(1,s+1,s+4,sld-2,midsld,sld+2,endhost-1)",
		"tlsrec(s+1)+oob(s+1)", "longsplit",
	} {
		mustParse(t, id)
	}
}

// reassemble склеивает TLS-записи обратно в handshake-сообщение.
func reassemble(t *testing.T, data []byte) []byte {
	t.Helper()
	var hs []byte
	for len(data) >= 5 && data[0] == 0x16 {
		l := int(binary.BigEndian.Uint16(data[3:5]))
		hs = append(hs, data[5:5+l]...)
		data = data[5+l:]
	}
	return hs
}

// tlsrec(s+1)+split(s+1): две записи, разрез ровно на их границе (как byedpi -r1+s -s1+s).
func TestTLSRecSplitAtSNI(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_vk_com_kyber")
	p, err := Resolve(mustParse(t, "tlsrec(s+1)+split(s+1)"), raw, h)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Data) != len(raw)+5 || p.Records != 2 || len(p.Cuts) != 1 {
		t.Fatalf("plan %+v", p.Describe())
	}
	cut := p.Cuts[0]
	if cut != h.SNIOff+1 {
		t.Fatalf("cut %d, want %d", cut, h.SNIOff+1)
	}
	// Вторая часть начинается с заголовка записи, первая — первая запись целиком.
	if p.Data[cut] != 0x16 || int(binary.BigEndian.Uint16(p.Data[3:5])) != cut-5 {
		t.Fatal("cut is not on the record boundary")
	}
	// Содержимое handshake не изменилось.
	if !bytes.Equal(reassemble(t, p.Data), raw[5:]) {
		t.Fatal("handshake bytes changed")
	}
	// Сервер (и наш же разбор) по-прежнему видит корректный ClientHello с тем же SNI.
	h2, err := sniff.ParseClientHello(p.Data)
	if err != nil || h2.SNI != h.SNI || h2.Records != 2 {
		t.Fatalf("reparse %v %v", h2, err)
	}
}

func TestTLSRecAfterPQSegment(t *testing.T) {
	// ClientHello с SNI после 1460-го байта (большой постквантовый): разрез внутри имени.
	raw, h := fixture(t, "tls_clienthello_rutracker_org_kyber")
	p, err := Resolve(mustParse(t, "tlsrec(s+1)+split(s+1)"), raw, h)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reassemble(t, p.Data), raw[5:]) {
		t.Fatal("handshake changed")
	}
}

func TestMultiSplitPositions(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_www_google_com") // SNI www.google.com
	p, err := Resolve(mustParse(t, "split(1,s+1,s+4,sld-2,midsld,sld+2,endhost-1)"), raw, h)
	if err != nil {
		t.Fatal(err)
	}
	sld := h.SNIOff + len("www.") // google
	want := []int{1, h.SNIOff + 1, h.SNIOff + 4, sld - 2, sld + 3, sld + 2, h.SNIEnd - 1}
	slices.Sort(want)
	want = slices.Compact(want)
	if !slices.Equal(p.Cuts, want) || !bytes.Equal(p.Data, raw) {
		t.Fatalf("cuts %v, want %v", p.Cuts, want)
	}
}

func TestLongSplit(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_www_google_com")
	p, err := Resolve(mustParse(t, "longsplit"), raw, h)
	if err != nil {
		t.Fatal(err)
	}
	if p.Records != 2 || len(p.Cuts) != (h.SNILen+3)/5 {
		t.Fatalf("plan %s cuts %v", p.Describe(), p.Cuts)
	}
	if !bytes.Equal(reassemble(t, p.Data), raw[5:]) {
		t.Fatal("handshake changed")
	}
}

func TestNotApplicable(t *testing.T) {
	// Уже две записи: tlsrec не применяется.
	raw, h := fixture(t, "tls_clienthello_google_com_tlsrec")
	if _, err := Resolve(mustParse(t, "tlsrec(s+1)"), raw, h); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("multi-record: %v", err)
	}
	// Без SNI — позиции от имени не считаются.
	raw2, _ := fixture(t, "tls_clienthello_iana_org")
	if _, err := Resolve(mustParse(t, "split(s+1)"), raw2, sniff.Hello{SNIOff: -1}); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("no sni: %v", err)
	}
	// Позиция за пределами пакета.
	if _, err := Resolve(mustParse(t, "split(100000)"), raw2, sniff.Hello{SNIOff: -1, Records: 1}); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("out of range: %v", err)
	}
}

// fakeSock записывает части; notsent обнуляется после каждого Info.
type fakeSock struct {
	writes  [][]byte
	oob     []bool
	ttls    []int // TTL каждой записи (0 — обычный)
	fakes   map[int][]byte
	ttl     int
	notSent uint32
	noInfo  bool
}

func (f *fakeSock) SetTTL(ttl int) error {
	if ttl < 0 {
		ttl = 0
	}
	f.ttl = ttl
	return nil
}
func (f *fakeSock) WriteFake(fake, real []byte, ttl int) (func(), error) {
	if f.fakes == nil {
		f.fakes = map[int][]byte{}
	}
	f.fakes[len(f.writes)] = slices.Clone(fake)
	f.ttl = ttl
	f.Write(real) // в «сеть» в итоге уходят настоящие байты
	return func() { f.ttl = 0 }, nil
}

func (f *fakeSock) Write(b []byte) (int, error) {
	f.writes = append(f.writes, slices.Clone(b))
	f.oob = append(f.oob, false)
	f.ttls = append(f.ttls, f.ttl)
	f.notSent = uint32(len(b))
	return len(b), nil
}
func (f *fakeSock) WriteOOB(b []byte) (int, error) {
	f.writes = append(f.writes, slices.Clone(b))
	f.oob = append(f.oob, true)
	f.ttls = append(f.ttls, f.ttl)
	return len(b), nil
}
func (f *fakeSock) Info() (TCPInfo, error) {
	if f.noInfo {
		return TCPInfo{}, errors.New("no TCP_INFO")
	}
	n := f.notSent
	f.notSent = 0 // «ядро отправило»
	return TCPInfo{NotSent: n, HasNotSent: true}, nil
}

func TestApplyParts(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_vk_com_kyber")
	p, _ := Resolve(mustParse(t, "tlsrec(s+1)+oob(s+1)"), raw, h)
	s := &fakeSock{}
	tr, err := Apply(context.Background(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.writes) != 2 || !s.oob[0] || s.oob[1] || len(tr.Parts) != 2 {
		t.Fatalf("writes %d oob %v", len(s.writes), s.oob)
	}
	// Первая часть + «срочный» байт; без него склейка частей = данные плана.
	first := s.writes[0]
	if first[len(first)-1] != oobByte {
		t.Fatal("no OOB byte")
	}
	got := append(slices.Clone(first[:len(first)-1]), s.writes[1]...)
	if !bytes.Equal(got, p.Data) {
		t.Fatal("stream bytes differ")
	}
}

func TestApplyWithoutTCPInfo(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_www_google_com")
	p, _ := Resolve(mustParse(t, "split(s+1,s+4)"), raw, h)
	s := &fakeSock{noInfo: true}
	if _, err := Apply(context.Background(), s, p); err != nil || len(s.writes) != 3 {
		t.Fatalf("writes %d err %v", len(s.writes), err)
	}
}

// Совпавшие позиции tlsrec: один заголовок — один сдвиг разрезов.
func TestDuplicateTLSRecShift(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_www_google_com")
	a, _ := Resolve(mustParse(t, "tlsrec(s+1)+split(s+3)"), raw, h)
	b, _ := Resolve(mustParse(t, "tlsrec(s+1,s+1)+split(s+3)"), raw, h)
	c, _ := Resolve(mustParse(t, "longsplit+tlsrec(s+1)"), raw, h)
	d, _ := Resolve(mustParse(t, "longsplit"), raw, h)
	if !slices.Equal(a.Cuts, b.Cuts) || !slices.Equal(c.Cuts, d.Cuts) {
		t.Fatalf("a %v b %v c %v d %v", a.Cuts, b.Cuts, c.Cuts, d.Cuts)
	}
}

func TestParseDisorderFake(t *testing.T) {
	for id, want := range map[string]int{"fake(-1)": DefaultFakeTTL, "fake(s+1,ttl=5)": 5, "fake(1,ttl=-2)": -2} {
		s, err := Parse(id)
		if err != nil || s.Steps[0].Kind != KindFake || s.Steps[0].TTL != want || !s.NeedsHost() {
			t.Fatalf("%s: %+v %v", id, s, err)
		}
	}
	if s, err := Parse("disorder(1)+split(s+1)"); err != nil || s.Steps[0].Kind != KindDisorder || s.NeedsHost() != true {
		t.Fatalf("disorder: %+v %v", s, err)
	}
	for _, bad := range []string{"split(1,ttl=3)", "fake(1,ttl=0)", "fake(1,ttl=x)", "fake(ttl=3)", "disorder"} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("%s: ожидалась ошибка", bad)
		}
	}
}

func TestDisorderApply(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_www_google_com")
	p, err := Resolve(mustParse(t, "disorder(1)+split(s+3)"), raw, h)
	if err != nil || p.Lost() != 1 {
		t.Fatalf("%v lost %d", err, p.Lost())
	}
	s := &fakeSock{}
	if _, err := Apply(context.Background(), s, p); err != nil {
		t.Fatal(err)
	}
	if len(s.writes) != 3 || !slices.Equal(s.ttls, []int{1, 0, 0}) || s.ttl != 0 {
		t.Fatalf("writes %d ttls %v now %d", len(s.writes), s.ttls, s.ttl)
	}
	if !bytes.Equal(bytes.Join(s.writes, nil), p.Data) {
		t.Fatal("stream bytes differ")
	}
}

func TestFakePlan(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_www_google_com")
	p, err := Resolve(mustParse(t, "tlsrec(s+1)+fake(s+1)+split(s+4)"), raw, h)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.FakeData) != len(p.Data) || bytes.Equal(p.FakeData, p.Data) || bytes.Contains(p.FakeData, []byte("www.google.com")) {
		t.Fatal("fake data")
	}
	if len(p.FakeSessionID) != h.SessionIDLen || (h.SessionIDLen > 0 && bytes.Equal(p.FakeSessionID, h.SessionID())) {
		t.Fatalf("fake sid %x", p.FakeSessionID)
	}
	// Вне имени и session id подделка совпадает с данными.
	diff := 0
	for i := range p.Data {
		if p.Data[i] != p.FakeData[i] {
			diff++
		}
	}
	if diff > len(h.SNI)+h.SessionIDLen {
		t.Fatalf("diff %d", diff)
	}
	if p.NeedsHops() != true || p.SetFakeTTL(0) || p.SetFakeTTL(1) || !p.SetFakeTTL(6) || p.FakeTTL != 5 {
		t.Fatalf("ttl %d", p.FakeTTL)
	}
	s := &fakeSock{}
	if _, err := Apply(context.Background(), s, p); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.Join(s.writes, nil), p.Data) || len(s.fakes) != 1 || s.ttl != 0 {
		t.Fatalf("writes %d fakes %d", len(s.writes), len(s.fakes))
	}
	abs, _ := Resolve(mustParse(t, "fake(-1,ttl=4)"), raw, h)
	if abs.NeedsHops() || !abs.SetFakeTTL(0) || abs.FakeTTL != 4 || !abs.SetFakeTTL(3) {
		t.Fatal("absolute ttl")
	}
}

// Подделка, меняющая имя без session id, неприменима: её утечку не заметить.
func TestFakeLeakMustBeDetectable(t *testing.T) {
	raw, h := fixture(t, "tls_clienthello_www_google_com")
	if _, err := Resolve(mustParse(t, "split(50)+fake(endhost)"), raw, h); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("partial fake over name: %v", err)
	}
	if _, err := Resolve(mustParse(t, "fake(60)+split(s+2)"), raw, h); h.SessionIDLen > 16 && !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("fake over half of session id: %v", err)
	}
	// Подделка без имени (совпадает с настоящими байтами) — можно.
	if _, err := Resolve(mustParse(t, "fake(1)+disorder(s+4)"), raw, h); err != nil {
		t.Fatal(err)
	}
	p, err := Resolve(mustParse(t, "tlsrec(10)+fake(s+1)+disorder(s+4)"), raw, h)
	if err != nil || p.SNIAt != h.SNIOff+5 {
		t.Fatalf("SNIAt %d err %v", p.SNIAt, err)
	}
}

func TestParseFakeTTLForms(t *testing.T) {
	if s, err := Parse("fake(1, ttl = 3)"); err != nil || s.Steps[0].TTL != 3 {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := Parse("fake(1,ttl=3)+fake(s+1,ttl=5)"); err == nil {
		t.Fatal("conflicting ttl accepted")
	}
}

func TestDecoyHost(t *testing.T) {
	for _, n := range []int{1, 9, 10, 11, 12, 35, 80, 200} {
		h := string(decoyHost(n))
		if len(h) != n || strings.Contains(h, "..") || strings.HasPrefix(h, ".") {
			t.Fatalf("%d: %q", n, h)
		}
		if (n == 10 || n >= 12) && !strings.HasSuffix(h, "google.com") {
			t.Fatalf("%d: %q", n, h)
		}
		for _, l := range strings.Split(h, ".") {
			if len(l) > 63 || l == "" {
				t.Fatalf("%d: label %q", n, l)
			}
		}
	}
	raw, h := fixture(t, "tls_clienthello_www_google_com")
	p, _ := Resolve(mustParse(t, "fake(endhost)+split(endhost+3)"), raw, h)
	if !bytes.Contains(p.FakeData[:h.SNIEnd], []byte(".google.com")) {
		t.Fatal("decoy not in fake")
	}
}

func TestDecoyTemplateFake(t *testing.T) {
	tpl, sid, err := DecoyHello(DecoySNI)
	if err != nil || len(tpl) > 600 || len(sid) != 32 {
		t.Fatalf("tpl %d sid %d err %v", len(tpl), len(sid), err)
	}
	hh, err := sniff.ParseClientHello(tpl)
	if err != nil || hh.SNI != DecoySNI {
		t.Fatalf("decoy parse: %+v %v", hh, err)
	}
	raw, h := fixture(t, "tls_clienthello_vk_com_kyber")
	p, err := Resolve(mustParse(t, "fake(-1,tpl)"), raw, h)
	if err != nil || len(p.FakeData) != len(p.Data) || p.FakeData[0] != 0x16 {
		t.Fatalf("plan: %v", err)
	}
	if !bytes.Contains(p.FakeData, []byte(DecoySNI)) || p.FakeData[len(p.FakeData)-2] != 0 || len(p.FakeSessionID) != 32 {
		t.Fatal("fake content")
	}
	if _, err := Parse("split(1,tpl)"); err == nil {
		t.Fatal("tpl on split")
	}
}

// «none» — ClientHello одной частью, без приёмов.
func TestNoneStrategy(t *testing.T) {
	s, err := Parse(None)
	if err != nil || len(s.Steps) != 0 || s.HasFake() || s.NeedsHost() || s.NeedsHops() {
		t.Fatalf("parse none: %+v %v", s, err)
	}
	raw, h := fixture(t, "tls_clienthello_vk_com_kyber")
	p, err := Resolve(s, raw, h)
	if err != nil {
		t.Fatal(err)
	}
	if p.Lost() != 0 || len(p.Cuts) != 0 || len(p.OOB) != 0 || !bytes.Equal(p.Data, raw) {
		t.Fatalf("plan none: cuts=%v lost=%d same=%v", p.Cuts, p.Lost(), bytes.Equal(p.Data, raw))
	}
}
