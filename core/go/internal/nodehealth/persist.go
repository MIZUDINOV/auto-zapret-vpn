package nodehealth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"time"
)

const fileVersion = 1

// fileV1 — nodehealth.json: только записи с level≥1 (хронические и история
// уровней для эскалации). Suspect и Quarantined живут только в памяти.
type fileV1 struct {
	Version   int         `json:"version"`
	SavedAtMs int64       `json:"savedAtMs"`
	Entries   []fileEntry `json:"entries"`
}

type fileEntry struct {
	Net            string `json:"net"`
	IP             string `json:"ip"`
	Canon          string `json:"canon,omitempty"`
	Level          int    `json:"level"`
	UntilWallMs    int64  `json:"untilWallMs,omitempty"` // конец хронического срока; 0 — не хронический
	LastHardWallMs int64  `json:"lastHardWallMs"`
}

// validNet — сеть, которую можно сохранять и загружать.
func validNet(n string) bool { return n != "" && n != "unknown" && len(n) <= 128 }

// capEntries — свежие и с высоким уровнем первыми, ≤perNet на сеть, ≤total всего.
func capEntries(es []fileEntry, perNet, total int) []fileEntry {
	slices.SortStableFunc(es, func(a, b fileEntry) int {
		if a.Level != b.Level {
			return b.Level - a.Level
		}
		switch {
		case a.LastHardWallMs > b.LastHardWallMs:
			return -1
		case a.LastHardWallMs < b.LastHardWallMs:
			return 1
		}
		return 0
	})
	per := map[string]int{}
	out := es[:0]
	for _, e := range es {
		if len(out) >= total {
			break
		}
		if per[e.Net] >= perNet {
			continue
		}
		per[e.Net]++
		out = append(out, e)
	}
	return out
}

// snapshot — содержимое файла; вызывается под mu.
func (s *Store) snapshot() fileV1 {
	nowB := s.clk.Now()
	nowW := s.clk.Wall().UnixMilli()
	wall := func(t int64) int64 { return nowW + (t-nowB)/int64(time.Millisecond) }
	f := fileV1{Version: fileVersion, SavedAtMs: nowW, Entries: []fileEntry{}}
	for k, e := range s.m {
		if e.level == 0 || e.lastHard == never || !validNet(k.Net) {
			continue
		}
		fe := fileEntry{Net: k.Net, IP: k.IP.String(), Canon: e.canon, Level: int(e.level), LastHardWallMs: wall(e.lastHard)}
		if e.state == Chronic || e.state == ChronicProbe {
			fe.UntilWallMs = max(1, wall(e.until))
		}
		f.Entries = append(f.Entries, fe)
	}
	f.Entries = capEntries(f.Entries, s.p.LoadMaxPerNet, s.p.LoadMaxTotal)
	return f
}

// Flush — записать файл сейчас (tmp+rename), если с прошлой записи или
// загрузки что-то сменилось. Без пути — ничего.
func (s *Store) Flush() error {
	if s.path == "" {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	if s.gen == s.savedGen && s.saveErr == nil {
		s.mu.Unlock()
		return nil
	}
	gen := s.gen
	f := s.snapshot()
	s.mu.Unlock()
	data, err := json.Marshal(f)
	if err == nil {
		err = writeAtomic(s.path, data)
	}
	s.mu.Lock()
	s.saveErr = err
	if err == nil {
		s.savedGen = gen
	}
	s.mu.Unlock()
	return err
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// saver — единственная горутина-сохранитель: сигнал dirty, склейка
// SaveDebounce, запись. Остановка — Close (он же делает последнюю запись).
func (s *Store) saver() {
	defer close(s.saverDone)
	for {
		select {
		case <-s.stop:
			return
		case <-s.dirty:
		}
		t := time.NewTimer(s.p.SaveDebounce)
		select {
		case <-s.stop:
			t.Stop()
			return
		case <-t.C:
		}
		_ = s.Flush()
	}
}

// load — прочитать файл с проверками плана 3.8. Ошибки не мешают работе:
// битый JSON переименовывается в .bad, кэш остаётся пустым.
func (s *Store) load() {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.loadInfo = "узлы: файл не прочитан: " + err.Error()
		}
		return
	}
	var f fileV1
	if err := json.Unmarshal(data, &f); err != nil {
		_ = os.Rename(s.path, s.path+".bad")
		s.loadInfo = "узлы: битый файл → .bad: " + err.Error()
		return
	}
	if f.Version != fileVersion {
		s.loadInfo = fmt.Sprintf("узлы: версия файла %d не поддерживается — пропущен", f.Version)
		return
	}
	p := &s.p
	nowB := s.clk.Now()
	nowW := s.clk.Wall().UnixMilli()
	if f.SavedAtMs > nowW+p.LoadFutureSkew.Milliseconds() {
		// Файл не переписывается сразу: часы могут вернуться. Перепишется только
		// после настоящего изменения состояния.
		s.loadInfo = "узлы: файл сохранён в будущем (часы переведены?) — отброшен"
		return
	}
	day := p.LevelDecay.Milliseconds()
	var ok []fileEntry
	dropped := 0
	seen := map[Key]bool{}
	for _, fe := range f.Entries {
		ip, err := netip.ParseAddr(fe.IP)
		if err != nil {
			dropped++
			continue
		}
		ip = ip.Unmap()
		k := Key{Net: fe.Net, IP: ip}
		if !ip.IsGlobalUnicast() || !validNet(fe.Net) || fe.Level < 1 || fe.Level > 3 || len(fe.Canon) > 64 || seen[k] {
			dropped++
			continue
		}
		seen[k] = true
		elapsed := max(0, nowW-fe.LastHardWallMs)
		if elapsed >= p.ForgetAfter.Milliseconds() {
			dropped++
			continue
		}
		steps := elapsed / day
		if int64(fe.Level) <= steps {
			dropped++
			continue
		}
		fe.Level -= int(steps)
		if steps > 0 {
			s.needSave = true
		}
		fe.LastHardWallMs = nowW - elapsed
		ok = append(ok, fe)
	}
	n := len(ok)
	ok = capEntries(ok, p.LoadMaxPerNet, p.LoadMaxTotal)
	dropped += n - len(ok)
	for _, fe := range ok {
		ip := netip.MustParseAddr(fe.IP).Unmap()
		k := Key{Net: fe.Net, IP: ip}
		ns := s.nets[k.Net]
		if ns == nil && len(s.nets) >= p.MaxNets {
			dropped++
			continue
		}
		e := s.create(k, nowB)
		if e == nil {
			dropped++
			continue
		}
		elapsed := nowW - fe.LastHardWallMs
		steps := elapsed / day
		e.canon = fe.Canon
		e.level = uint8(fe.Level)
		e.lastHard = nowB - elapsed*int64(time.Millisecond)
		e.decayBase = e.lastHard + steps*int64(p.LevelDecay)
		if fe.UntilWallMs > 0 {
			rem := min(max(0, fe.UntilWallMs-nowW), p.ChronicTTL[e.level].Milliseconds())
			e.overCap = e.ns.chronic >= p.MaxChronic || e.ns.refusing >= p.MaxRefusing
			if e.overCap {
				s.c.overCap.Add(1)
			}
			if rem > 0 {
				e.state = Chronic
				e.until = nowB + rem*int64(time.Millisecond)
			} else {
				e.state = ChronicProbe // срок вышел, пока VPN был выключен: честная проба
				e.until = nowB
			}
			s.account(e, +1)
		}
		s.c.loaded.Add(1)
	}
	if dropped > 0 {
		s.needSave = true
	}
	s.loadInfo = fmt.Sprintf("узлы: загружено %d, отброшено %d", s.c.loaded.Load(), dropped)
}
