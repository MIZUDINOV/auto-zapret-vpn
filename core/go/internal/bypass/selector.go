package bypass

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"dev.zvpn/core/internal/desync"
	"dev.zvpn/core/internal/logx"
)

// Key — для чего подбирается стратегия: сеть, сервис и группа сервиса
// (у YouTube видео и API могут блокироваться по-разному).
type Key struct {
	Net     string // ключ сети: «wifi:…» или «cell:МТС …»
	Service string
	Group   string
}

func (k Key) String() string { return k.Service + "·" + k.Group + " @ " + k.Net }

// LearnService — сервис ключей сайтов самообучения (policy.LearnService).
const LearnService = "*"

// Паузы понижения стратегии после неудачи (план, §3.5).
const (
	demoteFail  = 2 * time.Minute
	demoteAlert = 10 * time.Minute // alert — ClientHello испорчен, на этом сервисе приём вреден
	// Подтверждённая стратегия снимается, когда за failWindow неудач не меньше
	// failsToDrop и больше, чем успехов: YouTube открывает много соединений
	// сразу, и две случайные неудачи за минуту набираются у рабочей стратегии
	// (Tele2, 2026-12-13: подтверждённая снималась каждые несколько секунд).
	// Неудачи рукопожатия (и каждая третья заморозка посреди записи): после
	// failsToDrop подряд без успеха между ними рабочая снимается. Смерти «ответа
	// нет совсем» сюда не идут — это свойство узла (учёт по узлу в туннеле).
	failsToDrop = 3
	failWindow  = 10 * time.Minute
	// recentOK — стратегия, прошедшая в этой сети за это время, пробуется
	// раньше непроверенных.
	recentOK = 15 * time.Minute
	// Сохранённая стратегия старше — перепроверяется как новая (без первого места).
	storeMaxAge = 14 * 24 * time.Hour
)

type failRec struct {
	at    time.Time
	where string // адрес сервера ("" — неизвестен)
	ban   bool   // «ни байта»
}

// stratHist — недавние исходы стратегии (за recentOK).
type stratHist struct{ oks, fails []time.Time }

func (h *stratHist) trim(now time.Time) {
	old := func(t time.Time) bool { return now.Sub(t) > recentOK }
	h.oks, h.fails = slices.DeleteFunc(h.oks, old), slices.DeleteFunc(h.fails, old)
}

// score — успехов минус неудач за recentOK.
func (h *stratHist) score() int { return len(h.oks) - len(h.fails) }

// alive: у рабочей есть успех в окне и после последнего успеха меньше
// failsToDrop неудач (старые успехи не прикрывают стратегию, которая умерла).
func (e *entry) alive() bool {
	if len(e.oks) == 0 {
		return false
	}
	// Неудачи после последнего успеха — на разных адресах (один забаненный
	// узел не должен снимать рабочую стратегию).
	after := 0
	seen := map[string]bool{}
	for _, f := range e.fails {
		if f.at.Before(e.lastOK) {
			continue
		}
		if f.where != "" {
			if seen[f.where] {
				continue
			}
			seen[f.where] = true
		}
		after++
	}
	return after < failsToDrop
}

func (e *entry) histOf(id string) *stratHist {
	h := e.hist[id]
	if h == nil {
		h = &stratHist{}
		e.hist[id] = h
	}
	return h
}

type entry struct {
	known     string // рабочая стратегия
	confirmed bool   // подтверждена реальной передачей данных
	since     time.Time
	fails     []failRec             // недавние неудачи known
	oks       []time.Time           // недавние успехи known (подтверждения данными)
	lastOK    time.Time             // последний успех known
	hist      map[string]*stratHist // стратегия → недавние успехи и неудачи в этой сети
	stalls    map[string]int        // стратегия → заморозок посреди записи (каждая третья — неудача)
	demoted   map[string]time.Time  // стратегия → до какого времени понижена
	rr        int                   // сдвиг перебора: параллельные соединения пробуют разное
}

// maxEntries — предел записей в памяти: сайтов самообучения может быть много.
const maxEntries = 2048

// evictLearn — вытесняет сайты самообучения: сначала неподтверждённые, при
// нехватке — подтверждённые старше суток. Группы сервисов не трогаются.
func (s *Selector) evictLearn() {
	now := s.now()
	for k, e := range s.m {
		if k.Service == LearnService && !e.confirmed {
			delete(s.m, k)
		}
	}
	if len(s.m) < maxEntries {
		return
	}
	for k, e := range s.m {
		if k.Service == LearnService && now.Sub(e.since) > 24*time.Hour {
			delete(s.m, k)
		}
	}
	s.markDirty()
}

// Selector выбирает порядок стратегий и запоминает рабочую для каждого Key.
// Подтверждённые стратегии сохраняются в файл и переживают перезапуск.
type Selector struct {
	mu     sync.Mutex
	saveMu sync.Mutex // запись файла — по одной
	m      map[Key]*entry
	path   string // файл сохранения; "" — не сохранять
	now    func() time.Time
	dirty  chan struct{}
}

// NewSelector загружает сохранённые стратегии из path (если файл есть).
func NewSelector(path string) *Selector {
	s := &Selector{m: map[Key]*entry{}, path: path, now: time.Now, dirty: make(chan struct{}, 1)}
	s.load()
	if path != "" {
		go s.saver()
	}
	return s
}

func (s *Selector) get(k Key) *entry {
	e := s.m[k]
	if e == nil {
		if k.Service == LearnService && len(s.m) >= maxEntries {
			s.evictLearn()
		}
		e = &entry{demoted: map[string]time.Time{}, hist: map[string]*stratHist{}}
		s.m[k] = e
	}
	return e
}

// Pick — порядок кандидатов для нового соединения: рабочая стратегия, затем
// остальные (каждое следующее соединение начинает с другой — параллельный
// поиск), понижённые — в конце. force — отладка: только эта стратегия.
func (s *Selector) Pick(k Key, all []desync.Strategy, force string) []desync.Strategy {
	if force != "" {
		for _, st := range all {
			if st.ID == force {
				return []desync.Strategy{st}
			}
		}
		if st, err := desync.Parse(force); err == nil {
			return []desync.Strategy{st}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.get(k)
	now := s.now()
	// Порядок: рабочая; проходившие в этой сети (успехов больше неудач) — по
	// балансу; непроверенные (перебор со сдвигом); понижённые и с перевесом
	// неудач — в конце.
	// Рабочая не из текущего списка (старые умолчания, правка пользователя)
	// не пробуется и не может быть снята неудачами — забываем её.
	if e.known != "" && !slices.ContainsFunc(all, func(st desync.Strategy) bool { return st.ID == e.known }) {
		logx.Infof("обход [%s]: стратегии %s нет в текущем списке → подбор заново", k, e.known)
		if e.confirmed {
			s.markDirty()
		}
		e.known, e.confirmed, e.fails, e.oks, e.lastOK = "", false, nil, nil, time.Time{}
	}
	var first, proven, rest, demoted []desync.Strategy
	score := map[string]int{}
	for _, st := range all {
		h := e.histOf(st.ID)
		h.trim(now)
		score[st.ID] = h.score()
		until, isDemoted := e.demoted[st.ID]
		switch {
		case st.ID == e.known: // рабочая — всегда первой
			first = append(first, st)
		case h.score() > 0:
			proven = append(proven, st)
		case h.score() < 0 || (isDemoted && now.Before(until)):
			demoted = append(demoted, st)
		default:
			rest = append(rest, st)
		}
	}
	byScore := func(a, b desync.Strategy) int { return score[b.ID] - score[a.ID] }
	slices.SortStableFunc(proven, byScore)
	slices.SortStableFunc(demoted, byScore)
	// Сайты самообучения («*»): порядок как задан — «none» первой, без сдвига
	// (иначе параллельные соединения к незаблокированному сайту получали бы
	// разрезы и подделку).
	if len(first) == 0 && len(proven) == 0 && len(rest) > 1 && k.Service != LearnService {
		// Рабочей нет: каждое соединение начинает перебор со своей стратегии.
		r := e.rr % len(rest)
		e.rr++
		rest = append(rest[r:], rest[:r]...)
	}
	return append(append(append(first, proven...), rest...), demoted...)
}

// Report учитывает исход попытки стратегии.
func (s *Selector) Report(k Key, id string, o Outcome) { s.ReportAt(k, id, o, "") }

// ReportAt — то же с адресом сервера: «ни байта» с одного и того же адреса
// (временный бан одного узла) снимает подтверждённую стратегию не больше одного
// раза — для снятия нужны неудачи на разных адресах или другого рода.
func (s *Selector) ReportAt(k Key, id string, o Outcome, where string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.get(k)
	now := s.now()
	switch {
	case o == OK:
		delete(e.demoted, id)
		// ServerHello — ещё не успех: соединение может умереть после рукопожатия
		// (Tele2, 2026-12-13: longsplit проходил рукопожатие и умирал). В баланс
		// и в счёт успехов рабочей идут только подтверждения данными (Confirm).
		if e.known == "" || (!e.confirmed && e.known != id) {
			e.known, e.since = id, now
		}
	case o.Failure():
		if o == FailStall {
			// Заморозка посреди записи весит треть неудачи рукопожатия.
			if e.stalls == nil {
				e.stalls = map[string]int{}
			}
			e.stalls[id]++
			if e.stalls[id]%3 != 0 {
				return
			}
		}
		e.histOf(id).fails = append(e.histOf(id).fails, now)
		pause := demoteFail
		if o == FailAlert {
			pause = demoteAlert
		}
		if id != e.known || !e.confirmed {
			e.demoted[id] = now.Add(pause)
		}
		if id != e.known {
			return
		}
		if !e.confirmed {
			e.known = ""
			return
		}
		// Подтверждённая: одна неудача — случайность, снимаем после failsToDrop.
		e.fails = slices.DeleteFunc(e.fails, func(f failRec) bool { return now.Sub(f.at) > failWindow })
		if o == SuspectBan && where != "" && slices.ContainsFunc(e.fails, func(f failRec) bool { return f.ban && f.where == where }) {
			return
		}
		e.fails = append(e.fails, failRec{at: now, where: where, ban: o == SuspectBan})
		e.oks = slices.DeleteFunc(e.oks, func(t time.Time) bool { return now.Sub(t) > failWindow })
		// Стабильный режим: часть соединений к видеоузлам DPI убивает случайно
		// при любой стратегии — снимаем, только если стратегия перестала
		// работать (после последнего успеха — failsToDrop неудач) или неудач
		// втрое больше успехов.
		if (!e.alive() && len(e.fails) >= failsToDrop) || (len(e.fails) >= 2*failsToDrop && len(e.fails) >= 3*len(e.oks)) {
			logx.Infof("обход [%s]: стратегия %s перестала работать (неудач %d, успехов %d за %s) → подбор заново",
				k, id, len(e.fails), len(e.oks), failWindow)
			e.known, e.confirmed, e.fails, e.oks, e.lastOK = "", false, nil, nil, time.Time{}
			s.markDirty()
		}
	}
}

// Known — текущая рабочая стратегия ключа и подтверждена ли она данными.
func (s *Selector) Known(k Key) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[k]
	if e == nil {
		return "", false
	}
	return e.known, e.confirmed
}

// Confirm — по соединению со стратегией id реально пошли данные.
func (s *Selector) Confirm(k Key, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.get(k)
	now := s.now()
	e.histOf(id).oks = append(e.histOf(id).oks, now)
	delete(e.stalls, id) // данные пошли — счёт заморозок заново
	outOfWindow := func(t time.Time) bool { return now.Sub(t) > failWindow }
	if e.known == id && e.confirmed {
		e.oks = append(slices.DeleteFunc(e.oks, outOfWindow), now)
		e.lastOK = now
		// Освежаем срок хранения, но в файл пишем не чаще раза в сутки.
		if now.Sub(e.since) > 24*time.Hour {
			e.since = now
			s.markDirty()
		}
		return
	}
	// Подтвердилась другая стратегия, а рабочая жива (есть свежие успехи):
	// рабочую не меняем — иначе с учётом по узлам группа «перещёлкивалась» бы.
	e.oks = slices.DeleteFunc(e.oks, outOfWindow)
	if e.confirmed && e.known != id && e.alive() {
		delete(e.demoted, id)
		return
	}
	first := !e.confirmed || e.known != id
	e.known, e.confirmed, e.since, e.fails, e.oks, e.lastOK = id, true, now, nil, []time.Time{now}, now
	delete(e.demoted, id)
	if first {
		logx.Infof("обход [%s]: стратегия %s подтверждена данными → запомнена для этой сети", k, id)
		s.markDirty()
	}
}

// State — состояние подбора для журнала.
func (s *Selector) State(k Key) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[k]
	switch {
	case e == nil || e.known == "":
		return "подбор"
	case e.confirmed:
		return "подтверждена " + e.known
	default:
		return "предварительно " + e.known
	}
}

// Forget — забыть всё (кнопка «Сбросить выбор стратегий»).
func (s *Selector) Forget() {
	s.mu.Lock()
	s.m = map[Key]*entry{}
	s.mu.Unlock()
	s.markDirty()
}

// --- Сохранение подтверждённых стратегий ---

type savedEntry struct {
	Strategy string    `json:"strategy"`
	At       time.Time `json:"at"`
}

type savedFile struct {
	Version int                   `json:"version"`
	Entries map[string]savedEntry `json:"entries"` // ключ: net|service|group
}

func keyString(k Key) string { return k.Net + "|" + k.Service + "|" + k.Group }

func parseKey(s string) (Key, bool) {
	parts := strings.SplitN(s, "|", 3)
	if len(parts) != 3 {
		return Key{}, false
	}
	return Key{parts[0], parts[1], parts[2]}, true
}

func (s *Selector) load() {
	if s.path == "" {
		return
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var f savedFile
	if err := json.Unmarshal(b, &f); err != nil {
		logx.Warnf("обход: файл стратегий повреждён (%v) — начинаем подбор заново", err)
		os.Rename(s.path, s.path+".bad")
		return
	}
	now := s.now()
	n := 0
	for ks, v := range f.Entries {
		k, ok := parseKey(ks)
		if !ok || now.Sub(v.At) > storeMaxAge {
			continue
		}
		e := s.get(k)
		e.known, e.confirmed, e.since = v.Strategy, true, v.At
		// Фора после перезапуска: одна случайная неудача или чужое
		// подтверждение не должны сразу менять сохранённую стратегию.
		e.oks, e.lastOK = []time.Time{s.now()}, s.now()
		n++
	}
	if n > 0 {
		logx.Infof("обход: загружено запомненных стратегий %d", n)
	}
}

func (s *Selector) markDirty() {
	select {
	case s.dirty <- struct{}{}:
	default:
	}
}

// saver пишет файл в фоне, не чаще раза в секунду.
func (s *Selector) saver() {
	for range s.dirty {
		time.Sleep(time.Second)
		if err := s.save(); err != nil {
			logx.Warnf("обход: не удалось сохранить стратегии: %v", err)
		}
	}
}

func (s *Selector) save() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	f := savedFile{Version: 1, Entries: map[string]savedEntry{}}
	for k, e := range s.m {
		if e.confirmed && e.known != "" {
			f.Entries[keyString(k)] = savedEntry{e.known, e.since}
		}
	}
	s.mu.Unlock()
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Flush сохраняет немедленно (при остановке VPN).
func (s *Selector) Flush() error {
	if s.path == "" {
		return nil
	}
	return s.save()
}
