package nodehealth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newPersist(t *testing.T, path string, clk *fakeClock, mod func(*Params)) *Store {
	t.Helper()
	p := DefaultParams()
	if mod != nil {
		mod(&p)
	}
	s := New(path, p, clk)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func writeFile(t *testing.T, path string, f fileV1) {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) fileV1 {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f fileV1
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPersistRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	s := newPersist(t, path, clk, nil)
	chronicChain(t, s, clk, 1) // L1 на 15 мин
	quarantine(t, s, clk, 2)   // обычный карантин не сохраняется
	clk.Add(5 * time.Minute)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	f := readFile(t, path)
	if f.Version != 1 || len(f.Entries) != 1 || f.Entries[0].Level != 1 || f.Entries[0].Canon != "1---sn-uxaxufvg0-n8ve" {
		t.Fatalf("файл: %+v", f)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("tmp остался")
	}

	// Новый процесс: BOOTTIME с нуля, стенные часы те же.
	clk2 := &fakeClock{}
	clk2.ns.Store(int64(time.Minute))
	clk2.wall.Store(clk.Now() + clk.wall.Load() - clk2.Now())
	s2 := newPersist(t, path, clk2, nil)
	if st := s2.Stats(); st.NodeLoaded != 1 || st.NodeRefusingNow != 1 {
		t.Fatalf("загрузка: %+v (%s)", st, s2.LoadInfo())
	}
	d := s2.Admit(keyOf(1), namesOf(1), 1, On, On)
	if d.Action != Refuse || d.State != Chronic || d.Left < 9*time.Minute || d.Left > 10*time.Minute {
		t.Fatalf("после загрузки: %+v", d)
	}
	if !strings.Contains(s2.LoadInfo(), "загружено 1") {
		t.Fatalf("LoadInfo: %q", s2.LoadInfo())
	}
}

func TestPersistSaverDebounce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	s := newPersist(t, path, clk, func(p *Params) { p.SaveDebounce = 10 * time.Millisecond })
	chronicChain(t, s, clk, 1)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("сохранитель не записал файл")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if f := readFile(t, path); len(f.Entries) != 1 {
		t.Fatalf("файл: %+v", f)
	}
	// Forget переписывает файл пустым.
	s2 := newPersist(t, path, clk, nil)
	s2.Forget()
	if err := s2.Flush(); err != nil {
		t.Fatal(err)
	}
	if f := readFile(t, path); len(f.Entries) != 0 {
		t.Fatalf("после Forget: %+v", f)
	}
}

func TestPersistCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	if err := os.WriteFile(path, []byte("{битый"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newPersist(t, path, newFakeClock(), nil)
	if _, err := os.Stat(path + ".bad"); err != nil {
		t.Fatal("нет .bad")
	}
	if len(s.m) != 0 || !strings.Contains(s.LoadInfo(), "битый") {
		t.Fatalf("после битого: %d %q", len(s.m), s.LoadInfo())
	}
}

func TestPersistVersion2Ignored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	now := clk.Wall().UnixMilli()
	writeFile(t, path, fileV1{Version: 2, SavedAtMs: now, Entries: []fileEntry{{Net: tNet, IP: "176.59.62.215", Level: 2, LastHardWallMs: now}}})
	before, _ := os.ReadFile(path)
	s := newPersist(t, path, clk, nil)
	if len(s.m) != 0 {
		t.Fatal("версия 2 загружена")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("файл версии 2 переписан без изменений")
	}
}

func TestPersistSavedInFuture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	now := clk.Wall().UnixMilli()
	writeFile(t, path, fileV1{Version: 1, SavedAtMs: now + 2*time.Hour.Milliseconds(),
		Entries: []fileEntry{{Net: tNet, IP: "176.59.62.215", Level: 2, LastHardWallMs: now}}})
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := newPersist(t, path, clk, nil)
	if len(s.m) != 0 || !strings.Contains(s.LoadInfo(), "будущем") {
		t.Fatalf("savedAt в будущем: %d %q", len(s.m), s.LoadInfo())
	}
	// Без изменений состояния файл не переписывается (часы могут вернуться).
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("файл из будущего переписан без изменений состояния")
	}
	// Настоящее изменение — файл переписывается текущим состоянием.
	s = newPersist(t, path, clk, nil)
	chronicChain(t, s, clk, 1)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if f := readFile(t, path); len(f.Entries) != 1 || f.SavedAtMs != clk.Wall().UnixMilli() {
		t.Fatalf("после изменения: %+v", f)
	}
}

// TestPersistOverCapCountedOnce — запись из файла сверх лимита сети считается
// в NodeOverCap один раз при загрузке, а не на каждый SYN.
func TestPersistOverCapCountedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	now := clk.Wall().UnixMilli()
	writeFile(t, path, fileV1{Version: 1, SavedAtMs: now, Entries: []fileEntry{
		{Net: tNet, IP: "176.59.62.201", Canon: "1---sn-uxaxufvg0-n8ve", Level: 2, UntilWallMs: now + 600000, LastHardWallMs: now},
		{Net: tNet, IP: "176.59.62.202", Canon: "2---sn-uxaxufvg0-n8ve", Level: 1, UntilWallMs: now + 600000, LastHardWallMs: now},
	}})
	s := newPersist(t, path, clk, func(p *Params) { p.MaxChronic = 1 })
	if n := s.Stats().NodeOverCap; n != 1 {
		t.Fatalf("NodeOverCap после загрузки %d", n)
	}
	for i := range 5 {
		if d := s.Admit(keyOf(2), namesOf(2), uint64(i+1), On, On); d.Action != Allow || d.Reason != "сверх лимита сети" {
			t.Fatalf("сверх лимита: %+v", d)
		}
	}
	if n := s.Stats().NodeOverCap; n != 1 {
		t.Fatalf("NodeOverCap после SYN %d", n)
	}
}

// TestPersistChronicOff — хронический из файла при chronic=off не отказывает
// и не мешает обычному карантину.
func TestPersistChronicOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	now := clk.Wall().UnixMilli()
	writeFile(t, path, fileV1{Version: 1, SavedAtMs: now, Entries: []fileEntry{
		{Net: tNet, IP: "176.59.62.201", Canon: "1---sn-uxaxufvg0-n8ve", Level: 3, UntilWallMs: now + 3600000, LastHardWallMs: now},
	}})
	s := newPersist(t, path, clk, nil)
	if d := s.Admit(keyOf(1), namesOf(1), 1, On, Off); d.Action != Allow || d.State != Probation {
		t.Fatalf("Admit при chronic=off: %+v", d)
	}
	if c := s.Report(keyOf(1), 2, EvD2None, false, On, Off); c.To != Quarantined || c.Level != 3 {
		t.Fatalf("жёсткое при chronic=off: %+v", c)
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	// Срок хронического больше не сохраняется, уровень — да.
	if f := readFile(t, path); len(f.Entries) != 1 || f.Entries[0].UntilWallMs != 0 || f.Entries[0].Level != 3 {
		t.Fatalf("файл: %+v", f)
	}
}

func TestPersistLoadChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	now := clk.Wall().UnixMilli()
	h := time.Hour.Milliseconds()
	writeFile(t, path, fileV1{Version: 1, SavedAtMs: now, Entries: []fileEntry{
		// срок 10 ч зажимается до L1 = 15 мин
		{Net: tNet, IP: "176.59.62.201", Canon: "1---sn-uxaxufvg0-n8ve", Level: 1, UntilWallMs: now + 10*h, LastHardWallMs: now},
		// 25 ч назад: L3 → L2; хронический срок вышел → проба
		{Net: tNet, IP: "176.59.62.202", Canon: "2---sn-uxaxufvg0-n8ve", Level: 3, UntilWallMs: now - h, LastHardWallMs: now - 25*h},
		// история уровня без хронического срока
		{Net: tNet, IP: "176.59.62.203", Level: 1, LastHardWallMs: now - h},
		// отбрасываются:
		{Net: tNet, IP: "176.59.62.204", Level: 3, LastHardWallMs: now - 73*h}, // старше 72 ч
		{Net: tNet, IP: "176.59.62.205", Level: 1, LastHardWallMs: now - 25*h}, // затух до 0
		{Net: tNet, IP: "10.0.0.1x", Level: 1, LastHardWallMs: now},
		{Net: tNet, IP: "127.0.0.1", Level: 1, LastHardWallMs: now},
		{Net: tNet, IP: "0.0.0.0", Level: 1, LastHardWallMs: now},
		{Net: "unknown", IP: "176.59.62.206", Level: 1, LastHardWallMs: now},
		{Net: "", IP: "176.59.62.207", Level: 1, LastHardWallMs: now},
		{Net: strings.Repeat("x", 129), IP: "176.59.62.208", Level: 1, LastHardWallMs: now},
		{Net: tNet, IP: "176.59.62.209", Level: 0, LastHardWallMs: now},
		{Net: tNet, IP: "176.59.62.210", Level: 4, LastHardWallMs: now},
		{Net: tNet, IP: "176.59.62.201", Level: 1, LastHardWallMs: now}, // повтор ключа
	}})
	s := newPersist(t, path, clk, nil)
	if n := s.Stats().NodeLoaded; n != 3 {
		t.Fatalf("загружено %d: %s\n%s", n, s.LoadInfo(), s.Dump(""))
	}
	d := s.Admit(keyOf(1), namesOf(1), 1, On, On)
	if d.State != Chronic || d.Left != 15*time.Minute {
		t.Fatalf("зажим срока: %+v", d)
	}
	if d := s.Admit(keyOf(2), namesOf(2), 2, On, On); d.State != ChronicProbe || d.Action != Probe {
		t.Fatalf("истёкший хронический: %+v", d)
	}
	s.mu.Lock()
	e2, e3 := s.m[keyOf(2)], s.m[keyOf(3)]
	s.mu.Unlock()
	if e2.level != 2 || e3 == nil || e3.state != Healthy || e3.level != 1 {
		t.Fatalf("уровни: %+v %+v", e2, e3)
	}
	// Отброшенное → файл будет переписан.
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if f := readFile(t, path); len(f.Entries) != 3 {
		t.Fatalf("после перезаписи: %+v", f)
	}
}

func TestPersistCaps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	now := clk.Wall().UnixMilli()
	f := fileV1{Version: 1, SavedAtMs: now}
	for n := range 6 {
		for i := range 50 {
			f.Entries = append(f.Entries, fileEntry{Net: fmt.Sprintf("net%d", n), IP: fmt.Sprintf("176.59.%d.%d", n, i+1),
				Level: 1 + i%3, LastHardWallMs: now - int64(i)*1000})
		}
	}
	writeFile(t, path, f) // 300 записей
	s := newPersist(t, path, clk, nil)
	if n := s.Stats().NodeLoaded; n != 256 || len(s.m) != 256 {
		t.Fatalf("загружено %d", n)
	}
	// Первыми — с высоким уровнем: все L3 (6×16=96) на месте.
	l3 := 0
	for _, e := range s.m {
		if e.level == 3 {
			l3++
		}
	}
	if l3 != 96 {
		t.Fatalf("L3 %d", l3)
	}
	// ≤64 на сеть.
	f = fileV1{Version: 1, SavedAtMs: now}
	for i := range 100 {
		f.Entries = append(f.Entries, fileEntry{Net: tNet, IP: fmt.Sprintf("176.59.1.%d", i+1), Level: 1, LastHardWallMs: now})
	}
	writeFile(t, path, f)
	if s := newPersist(t, path, clk, nil); len(s.m) != 64 {
		t.Fatalf("на сеть %d", len(s.m))
	}
}

func TestPersistSkipsUnknownNet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodehealth.json")
	clk := newFakeClock()
	s := newPersist(t, path, clk, func(p *Params) { p.ChronicQuarantines = 1 })
	for _, net := range []string{"unknown", tNet} {
		k := Key{Net: net, IP: videoIP(1)}
		s.Seen(k, videoHost(1), 1)
		hard(s, k, 1)
		clk.Add(time.Second)
		if c := hard(s, k, 2); c.To != Chronic {
			t.Fatalf("%s: %+v", net, c)
		}
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	f := readFile(t, path)
	if len(f.Entries) != 1 || f.Entries[0].Net != tNet {
		t.Fatalf("unknown записан: %+v", f)
	}
}

func TestPersistNoPath(t *testing.T) {
	s := New("", DefaultParams(), newFakeClock())
	if s.Flush() != nil || s.Close() != nil {
		t.Fatal("без пути")
	}
}
