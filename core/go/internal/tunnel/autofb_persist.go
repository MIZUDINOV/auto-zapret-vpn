package tunnel

// Память переходов AUTO на диске: группы, ушедшие на сервер (со ступенью и
// сроком), связи «сервис целиком» и места, не отдающие данные через сервер.
// После перезапуска VPN или приложения не нужно заново учиться минуту —
// а при возвращении в сеть срок истёк — проба обхода решит сама.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"dev.zvpn/core/internal/logx"
)

type fbFile struct {
	Groups  []fbFileGroup  `json:"groups"`
	Follow  []fbFileFollow `json:"follow,omitempty"`
	SrvDead []fbFilePlace  `json:"serverDead,omitempty"`
}

type fbFileGroup struct {
	Net     string `json:"net"`
	Service string `json:"service"`
	Group   string `json:"group"`
	Until   int64  `json:"until"` // unix мс
	Level   int    `json:"level"`
	Reason  string `json:"reason"`
}

type fbFileFollow struct {
	Net     string `json:"net"`
	Service string `json:"service"`
	Group   string `json:"group"`
	Leader  string `json:"leader"` // группа того же сервиса
}

type fbFilePlace struct {
	Net   string `json:"net"`
	Place string `json:"place"`
	Until int64  `json:"until"`
}

// fbSaveDelay — сохранение откладывается и склеивается.
const fbSaveDelay = 500 * time.Millisecond

// fbKeepExpired — переход, срок которого истёк недавно, помним (со ступенью):
// после перезапуска первое соединение группы пробует обход, остальные пока
// идут через сервер — а не учимся заново, теряя по 1,5 с на соединение.
const fbKeepExpired = 24 * time.Hour

// NewFallbackMemory — память переходов, сохраняемая в path ("" — только в
// памяти). Записи с истёкшим сроком не загружаются.
func NewFallbackMemory(path string) *FallbackMemory {
	a := newFallbackMemory(nil)
	a.path = path
	if path == "" {
		return a
	}
	if n, err := a.load(); err != nil && !os.IsNotExist(err) {
		logx.Warnf("AUTO: память переходов %s не прочитана: %v — начинаем с чистой", filepath.Base(path), err)
	} else if n > 0 {
		logx.Infof("AUTO: память переходов — групп через сервер %d (по сетям), загружено из %s", n, filepath.Base(path))
	}
	a.save = make(chan struct{}, 1)
	go a.saver()
	return a
}

func (a *FallbackMemory) load() (int, error) {
	b, err := os.ReadFile(a.path)
	if err != nil {
		return 0, err
	}
	var f fbFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	n := 0
	for _, g := range f.Groups {
		until := time.UnixMilli(g.Until)
		if now.Sub(until) > fbKeepExpired || g.Level < 0 || g.Level >= len(fbTTL) {
			continue
		}
		a.m[fbKey{g.Net, g.Service, g.Group}] = &fbEntry{until: until, level: g.Level, reason: g.Reason}
		n++
	}
	for _, fl := range f.Follow {
		a.follow[fbKey{fl.Net, fl.Service, fl.Group}] = fbKey{fl.Net, fl.Service, fl.Leader}
	}
	for _, p := range f.SrvDead {
		if until := time.UnixMilli(p.Until); until.After(now) {
			a.srvDead[fbNodeKey{Net: p.Net, IP: p.Place}] = until
		}
	}
	return n, nil
}

// dirty — состояние изменилось: сохранить (с задержкой, без блокировки).
func (a *FallbackMemory) dirty() {
	if a.save == nil {
		return
	}
	select {
	case a.save <- struct{}{}:
	default:
	}
}

func (a *FallbackMemory) saver() {
	defer logx.Recover("AUTO: сохранение памяти переходов")
	for range a.save {
		time.Sleep(fbSaveDelay)
		if err := a.writeFile(); err != nil {
			logx.Warnf("AUTO: память переходов не сохранена: %v", err)
		}
	}
}

// snapshot — содержимое файла (под a.mu).
func (a *FallbackMemory) snapshot() fbFile {
	now := a.now()
	var f fbFile
	for k, e := range a.m {
		if e.active() && now.Sub(e.until) <= fbKeepExpired {
			f.Groups = append(f.Groups, fbFileGroup{k.Net, k.Service, k.Group, e.until.UnixMilli(), e.level, e.reason})
		}
	}
	for k, l := range a.follow {
		f.Follow = append(f.Follow, fbFileFollow{k.Net, k.Service, k.Group, l.Group})
	}
	for p, until := range a.srvDead {
		if until.After(now) {
			f.SrvDead = append(f.SrvDead, fbFilePlace{p.Net, p.IP, until.UnixMilli()})
		}
	}
	return f
}

// Flush — записать сейчас (остановка VPN: процесс может завершиться раньше
// отложенного сохранения).
func (a *FallbackMemory) Flush() error {
	if a.path == "" {
		return nil
	}
	return a.writeFile()
}

func (a *FallbackMemory) writeFile() error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	a.mu.Lock()
	f := a.snapshot()
	a.mu.Unlock()
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.path)
}

// Recheck — сеть сменилась (или вернулись в неё): группы этой сети, шедшие
// через сервер, сразу пробуют обход (одно соединение с запасным путём через
// сервер). Ступень сохраняется: не прошла проба — снова сервер, дольше. ТЗ:
// «при смене сети перепроверять», без повторного обучения с нуля.
func (a *FallbackMemory) Recheck(net string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, n := a.now(), 0
	for k, e := range a.m {
		if k.Net == net && e.active() && e.until.After(now) {
			e.until = now
			e.probing = false
			n++
		}
	}
	changed := n > 0
	for p := range a.srvDead {
		if p.Net == net {
			delete(a.srvDead, p) // кэш-узлы могли «ожить» — проверим заново
			changed = true
		}
	}
	for p := range a.srvFirst {
		if p.Net == net {
			delete(a.srvFirst, p) // засечка до смены сети — не пара неудаче после
		}
	}
	if changed {
		a.dirty()
	}
	return n
}
