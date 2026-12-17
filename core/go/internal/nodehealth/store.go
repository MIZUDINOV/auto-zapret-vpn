package nodehealth

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// never — «события не было»: now−never огромно при любых часах (BOOTTIME от 0).
const never int64 = math.MinInt64 / 4

// whyChronicOff — причина перевода хронической записи в испытание.
const whyChronicOff = "хронический режим выключен"

// connSeq — номера соединений на весь процесс (0 — «нет соединения»).
var connSeq atomic.Uint64

// Decision — решение Admit. Action — что делать сейчас с учётом режима
// (off/observe → всегда Allow), Would — что сделал бы режим on (для тени).
type Decision struct {
	Action, Would Action
	State         State
	Left          time.Duration // до конца карантина/хронического срока
	N             int           // номер отказа этому узлу в текущем сроке
	Reason        string
}

// Change — итог Report для журнала вызывающего. From==To — перехода нет;
// Veto — карантин не поставлен из-за защиты (причина по-русски); Sweep —
// узел только что стал отказывающим (чистка пула); Persist — сменился
// хронический уровень (файл будет переписан).
type Change struct {
	From, To State
	Level    uint8
	TTL      time.Duration
	Veto     string
	Why      string
	Sweep    bool
	Persist  bool
}

// StatsSnapshot — счётчики кэша (имена как в stats.Counters плана 4.2).
// NodeRefused/NodeRefusedChronic/NodeShadowRefuse считаются по решениям
// Admit, NodeShadowDead/NodeShadowServed — по Report(shadow=true).
type StatsSnapshot struct {
	NodeStrikes        uint64 // жёстких событий (не тень)
	NodeQuarantines    uint64 // входов в карантин
	NodeChronic        uint64 // входов в хронический (и повышений уровня)
	NodeRefused        uint64 // Action==Refuse
	NodeRefusedChronic uint64 // из них хроническим
	NodeShadowRefuse   uint64 // Would==Refuse, Action!=Refuse
	NodeShadowDead     uint64 // тень: отказ был бы верным
	NodeShadowServed   uint64 // тень: отказ был бы ошибочным
	NodeInsistProbe    uint64 // приложение настаивает → проба
	NodeProbeOK        uint64 // проба (хроническая или настойчивая) → данные
	NodeProbeFail      uint64 // проба → жёсткое
	NodeVeto           uint64 // карантин не поставлен из-за защиты
	NodeOverCap        uint64 // сверх лимитов сети
	NodeBreaker        uint64 // срабатываний предохранителя
	NodeSkipActive     uint64 // отказа нет: живой поток (activeGrace)
	NodeRateLimited    uint64 // отказа нет: глобальный предел 60/мин
	NodeLoaded         uint64 // записей загружено из файла
	NodeRefusingNow    uint64 // отказывающих записей сейчас (мгновенное значение)
}

type counters struct {
	strikes, quarantines, chronic, refused, refusedChronic, shadowRefuse,
	shadowDead, shadowServed, insistProbe, probeOK, probeFail, veto, overCap,
	breaker, skipActive, rateLimited, loaded atomic.Uint64
}

type entry struct {
	key            Key
	ns             *netState
	canon          string
	state          State
	level, qStreak uint8
	overCap        bool // отказывающий сверх лимита сети: не отказывает
	until          int64
	probeConn      uint64
	probeAt        int64
	lastProbe      int64
	winStart       int64
	winConns       [4]uint64
	winN, winHard  uint8
	winKinds       uint8 // битовая маска Event жёстких в окне
	lastServed     int64
	lastHard       int64
	decayBase      int64 // от него отсчитываются сутки затухания уровня
	touched        int64
	qTimes         [4]int64 // входы в карантин, [0] — последний
	refusedAt      [4]int64
	refusedIdx     uint8
	refusals       int
	served10       decayed
	hard10         decayed
	served60       decayed
	judged60       decayed
	nServed, nHard uint32
	nWeak          uint32
}

type hardIP struct {
	ip netip.Addr
	at int64
}

type netState struct {
	name         string
	hardIPs      [8]hardIP
	lastServed   int64
	breakerUntil int64
	refusing     int
	chronic      int
	entries      int
	lastUse      int64
}

// Store — кэш здоровья узлов. Создаётся один раз (живёт дольше туннеля).
type Store struct {
	p   Params
	clk Clock
	c   counters

	mu        sync.Mutex // лист
	m         map[Key]*entry
	nets      map[string]*netState
	exempt    map[string]struct{} // IP строкой или каноническое имя
	refusing  atomic.Int32        // быстрый путь Admit
	nextSweep int64
	bucket    tokenBucket
	needSave  bool   // под mu: файл надо переписать
	gen       uint64 // под mu: поколение изменений для файла
	savedGen  uint64 // под mu: поколение, записанное в файл (или загруженное)
	loadInfo  string

	path      string
	dirty     chan struct{}
	stop      chan struct{}
	saverDone chan struct{}
	saveMu    sync.Mutex
	closeOnce sync.Once
	saveErr   error
}

// New — кэш. path "" — без сохранения; иначе файл загружается (с проверками
// плана 3.8, ошибка загрузки не мешает работе) и запускается одна горутина-
// сохранитель (склейка SaveDebounce, tmp+rename).
func New(path string, p Params, clk Clock) *Store {
	if clk == nil {
		clk = SystemClock()
	}
	s := &Store{
		p:    p.normalize(),
		clk:  clk,
		m:    make(map[Key]*entry),
		nets: make(map[string]*netState),
		path: path,
	}
	s.nextSweep = clk.Now() + int64(s.p.SweepEvery)
	if path != "" {
		s.load()
		s.dirty = make(chan struct{}, 1)
		s.stop = make(chan struct{})
		s.saverDone = make(chan struct{})
		if s.needSave {
			s.needSave = false
			s.gen++
			s.dirty <- struct{}{}
		}
		go s.saver()
	}
	return s
}

// NextConn — новый номер соединения для Admit/Report/ConnEnd: уникален в
// пределах процесса (общий для всех Store), никогда не 0.
func (s *Store) NextConn() uint64 { return connSeq.Add(1) }

// SetExempt — watch.nodeExempt: IP или канонические имена, которым никогда не
// отказываем и которые не ставим в карантин.
func (s *Store) SetExempt(list []string) {
	m := make(map[string]struct{}, len(list))
	for _, v := range list {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if a, err := netip.ParseAddr(v); err == nil {
			m[a.Unmap().String()] = struct{}{}
			continue
		}
		if c := CanonNode(v); c != "" {
			v = c
		}
		m[strings.ToLower(v)] = struct{}{}
	}
	s.mu.Lock()
	s.exempt = m
	s.mu.Unlock()
}

// LoadInfo — итог загрузки файла по-русски (для журнала); "" — файла не было.
func (s *Store) LoadInfo() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadInfo
}

// Seen — SNI соединения: каноническое имя узла для записи. Другое имя за
// этим IP — узел переназначен, запись удаляется.
func (s *Store) Seen(k Key, host string, conn uint64) {
	c := CanonNode(host)
	if c == "" || !k.IP.IsValid() {
		return
	}
	now := s.clk.Now()
	s.mu.Lock()
	s.maybeSweep(now)
	e := s.lookup(k, now)
	if e != nil && e.canon != "" && e.canon != c {
		s.remove(e)
		e = nil
	}
	if e == nil {
		e = s.create(k, now)
	}
	if e != nil {
		if e.canon != c {
			e.canon = strings.Clone(c)
		}
		e.touched = now
		e.ns.lastUse = now
	}
	s.unlock()
}

// Report — исход судимого эпизода соединения conn с узлом k. shadow=true —
// соединение пропущено, хотя on отказал бы: исход идёт только в счётчики
// точности тени и переходов не даёт. q==Off — кэш выключен, ничего не делается.
func (s *Store) Report(k Key, conn uint64, ev Event, shadow bool, q, chronic Mode) Change {
	if q == Off || !k.IP.IsValid() {
		return Change{}
	}
	if shadow {
		switch {
		case ev == EvServed:
			s.c.shadowServed.Add(1)
		case ev.Hard():
			s.c.shadowDead.Add(1)
		}
		return Change{}
	}
	now := s.clk.Now()
	s.mu.Lock()
	s.maybeSweep(now)
	e := s.lookup(k, now)
	if e == nil {
		e = s.create(k, now)
	}
	if e == nil {
		s.unlock()
		return Change{}
	}
	e.touched = now
	e.ns.lastUse = now
	ch := Change{From: e.state}
	levelWas := e.level
	off := chronic == Off && s.chronicOff(e.ns, e, now)
	switch {
	case ev == EvServed:
		s.onServed(e, conn, now, &ch)
	case ev.Hard():
		s.onHard(e, conn, ev, now, chronic, &ch)
	default:
		e.judged60.add(now, 1, s.p.RatioHalfLife)
		e.nWeak++
	}
	if off {
		if ch.Why == "" {
			ch.Why = whyChronicOff
		} else {
			ch.Why = whyChronicOff + "; " + ch.Why
		}
	}
	ch.To, ch.Level = e.state, e.level
	if e.level != levelWas {
		ch.Persist = true
		s.needSave = true
	}
	s.unlock()
	return ch
}

// ConnEnd — соединение закрыто: проба без вердикта освобождает место.
func (s *Store) ConnEnd(k Key, conn uint64) {
	if conn == 0 {
		return
	}
	s.mu.Lock()
	if e := s.m[k]; e != nil && e.probeConn == conn {
		e.probeConn = 0
	}
	s.mu.Unlock()
}

// chronicOff — хронический режим выключен: запись e (может быть nil) и все
// хронические записи сети ns (если в ней кто-то хронически отказывает)
// переводятся в испытание, чтобы не отказывать, не держать быстрый путь Admit
// и не занимать лимиты сети. История уровней остаётся. Скан O(n) — один раз
// на сеть после выключения режима: новых хронических при off не бывает.
// true — сама e была хронической. Под mu.
func (s *Store) chronicOff(ns *netState, e *entry, now int64) bool {
	self := e != nil && isChronic(e)
	if self {
		s.demoteChronic(e, now)
	}
	if ns != nil && ns.chronic > 0 {
		for _, o := range s.m {
			if o.ns == ns && isChronic(o) {
				s.demoteChronic(o, now)
			}
		}
	}
	return self
}

func isChronic(e *entry) bool { return e.state == Chronic || e.state == ChronicProbe }

func (s *Store) demoteChronic(e *entry, now int64) {
	e.probeConn = 0
	s.setState(e, Probation)
	e.until = now + int64(s.p.ProbationTTL)
	s.needSave = true // срок хронического из файла больше не действует
}

// refreshNet — применить переходы по времени ко всем записям сети ns, кроме
// skip: лениво истёкшие карантины не должны занимать лимиты сети. O(n),
// только когда лимит вот-вот наложит вето. Под mu.
func (s *Store) refreshNet(ns *netState, skip *entry, now int64) {
	for _, o := range s.m {
		if o == skip || o.ns != ns {
			continue
		}
		if !s.advance(o, now) {
			s.remove(o)
		}
	}
}

func (s *Store) onServed(e *entry, conn uint64, now int64, ch *Change) {
	p := &s.p
	e.served10.add(now, 1, p.HubHalfLife)
	e.served60.add(now, 1, p.RatioHalfLife)
	e.judged60.add(now, 1, p.RatioHalfLife)
	e.lastServed = now
	e.ns.lastServed = now
	e.nServed++
	probe := e.probeConn != 0 && e.probeConn == conn
	if probe {
		s.c.probeOK.Add(1)
		e.probeConn = 0
	}
	switch e.state {
	case Suspect:
		// Окно жёстких не сбрасывается: следующий жёсткий в нём получит вето «данные».
		s.setState(e, Healthy)
		ch.Why = "данные"
	case Quarantined:
		s.setState(e, Probation)
		e.until = now + int64(p.ProbationTTL)
		ch.TTL = p.ProbationTTL
		if probe {
			ch.Why = "проба → данные"
		} else {
			ch.Why = "данные со старого соединения"
		}
	case Probation:
		s.setState(e, Healthy)
		ch.Why = "испытание пройдено"
	case Chronic, ChronicProbe:
		if e.level > 0 {
			e.level--
		}
		e.probeConn = 0
		s.setState(e, Probation)
		e.until = now + int64(p.ProbationTTL)
		ch.TTL = p.ProbationTTL
		if probe {
			ch.Why = fmt.Sprintf("проба → данные, уровень L%d", e.level)
		} else {
			ch.Why = fmt.Sprintf("данные, уровень L%d", e.level)
		}
	}
}

func (s *Store) onHard(e *entry, conn uint64, ev Event, now int64, chronic Mode, ch *Change) {
	p := &s.p
	e.hard10.add(now, 1, p.HubHalfLife)
	e.judged60.add(now, 1, p.RatioHalfLife)
	e.lastHard = now
	e.decayBase = now
	e.nHard++
	s.c.strikes.Add(1)
	s.noteBreaker(e.ns, e.key.IP, now)
	probe := e.probeConn != 0 && e.probeConn == conn
	if probe {
		e.probeConn = 0
	}
	// Провал пробы хронического при сработавшем предохранителе сети (с учётом
	// этого события) — не вердикт узлу: проба нейтральна, без эскалации.
	neutral := probe && e.state == ChronicProbe && now < e.ns.breakerUntil
	if probe && !neutral {
		s.c.probeFail.Add(1)
	}
	switch e.state {
	case Healthy, Suspect:
		if e.winN == 0 || now-e.winStart > int64(p.SuspectWindow) {
			e.winStart, e.winN, e.winHard, e.winKinds = now, 0, 0, 0
			e.winConns = [4]uint64{}
		}
		e.winHard++
		e.winKinds |= 1 << ev
		if !slices.Contains(e.winConns[:e.winN], conn) && int(e.winN) < len(e.winConns) {
			e.winConns[e.winN] = conn
			e.winN++
		}
		if e.state == Healthy {
			s.setState(e, Suspect)
		}
		e.until = now + int64(p.SuspectWindow)
		need := p.HardToQuarantine
		if s.clusterSick(e, now) {
			need = 1
		}
		if int(e.winN) >= need {
			s.tryQuarantine(e, now, false, chronic, ch)
			if need < p.HardToQuarantine {
				ch.Why += " (соседи по подсети в карантине)"
			}
		} else {
			ch.Why = fmt.Sprintf("%s, подозрение %d/%d", ev, e.winN, p.HardToQuarantine)
		}
	case Quarantined:
		// Жёсткое со старого соединения: срок продлевается без эскалации.
		if t := now + int64(p.QTTL[e.qStreak]); t > e.until {
			e.until = t
		}
		ch.TTL = time.Duration(e.until - now)
		ch.Why = fmt.Sprintf("%s в карантине — срок продлён", ev)
	case Probation:
		e.winStart, e.winHard, e.winKinds = now, 1, 1<<ev
		s.tryQuarantine(e, now, true, chronic, ch)
	case Chronic:
		ch.Why = fmt.Sprintf("%s при хроническом", ev)
	case ChronicProbe:
		switch {
		case !probe:
			ch.Why = fmt.Sprintf("%s не от пробы", ev)
			return
		case neutral:
			// probeConn уже снят: после предохранителя — новая проба, уровень прежний.
			ch.Why = fmt.Sprintf("проба → %s при предохранителе сети — нейтрально", ev)
			return
		}
		e.level = min(e.level+1, 3)
		s.setState(e, Chronic)
		e.until = now + int64(p.ChronicTTL[e.level])
		s.c.chronic.Add(1)
		ch.TTL = p.ChronicTTL[e.level]
		ch.Why = fmt.Sprintf("проба → %s, хронический L%d", ev, e.level)
	}
}

// tryQuarantine — вход в карантин (или хронический) после проверки защит 3.3.
// clusterSick — подсеть узла (/24, IPv6 /64) болеет целиком: в ней не меньше
// ClusterSick других узлов в карантине (или хронических со свежей смертью), а
// сеть после их последней смерти отдавала данные и отдаёт сейчас (не позже
// SuspectWindow назад) — значит, болен кластер, а не сеть целиком. При общем
// обрыве действует обычное правило, без массового карантина (там своё —
// предохранитель сети). Под s.mu.
func (s *Store) clusterSick(e *entry, now int64) bool {
	if s.p.ClusterSick <= 0 {
		return false
	}
	ip := e.key.IP.Unmap()
	bits := 24
	if ip.Is6() {
		bits = 64
	}
	place, err := ip.Prefix(bits)
	if err != nil {
		return false
	}
	n, lastDeath := 0, int64(0)
	for k, x := range s.m {
		if x == e || x.ns != e.ns || x.overCap || x.until <= now || !place.Contains(k.IP.Unmap()) {
			continue
		}
		switch {
		case x.state == Quarantined:
		case x.state == Chronic && now-x.lastHard < int64(s.p.SuspectWindow):
		default:
			continue
		}
		n++
		lastDeath = max(lastDeath, x.lastHard)
	}
	served := e.ns.lastServed
	return n >= s.p.ClusterSick && served > lastDeath && now-served < int64(s.p.SuspectWindow)
}

func (s *Store) tryQuarantine(e *entry, now int64, fromProbation bool, chronic Mode, ch *Change) {
	p := &s.p
	ns := e.ns
	var veto string
	fresh := false // записи сети уже продвинуты по времени (refreshNet)
	switch {
	case s.isExempt(e):
		veto = "в списке исключений"
	case now < ns.breakerUntil:
		veto = "предохранитель сети"
	case (!fromProbation && e.lastServed >= e.winStart) || now-e.lastServed < int64(p.RecentServed):
		veto = "данные " + fmtDur(now-e.lastServed) + " назад"
	case s.isHub(e, now):
		veto = fmt.Sprintf("хаб (данных %.0f, жёстких %.0f за 10 мин)",
			e.served10.get(now, p.HubHalfLife), e.hard10.get(now, p.HubHalfLife))
	case ns.refusing >= p.MaxRefusing:
		// Счётчик мог устареть: истёкшие карантины снимаются лениво.
		s.refreshNet(ns, e, now)
		fresh = true
		if ns.refusing >= p.MaxRefusing {
			veto = fmt.Sprintf("лимит %d", p.MaxRefusing)
			s.c.overCap.Add(1)
		}
	}
	if veto != "" {
		s.c.veto.Add(1)
		ch.Veto = veto
		return
	}
	if now-e.qTimes[0] >= int64(p.QStreakReset) {
		e.qStreak = 0
	} else if fromProbation && int(e.qStreak) < len(p.QTTL)-1 {
		e.qStreak++
	}
	copy(e.qTimes[1:], e.qTimes[:len(e.qTimes)-1])
	e.qTimes[0] = now
	why := s.hardWhy(e, now, fromProbation)
	e.winN, e.winHard, e.winKinds = 0, 0, 0
	e.refusals = 0
	e.refusedAt = [4]int64{never, never, never, never}
	ch.Sweep = true
	s.c.quarantines.Add(1)

	if chronic != Off {
		nq := 0
		for _, t := range e.qTimes {
			if now-t < int64(p.ChronicWindow) {
				nq++
			}
		}
		served, judged := e.served60.get(now, p.RatioHalfLife), e.judged60.get(now, p.RatioHalfLife)
		if nq >= p.ChronicQuarantines && judged > 0 && served/judged <= p.ChronicServedMax {
			if ns.chronic >= p.MaxChronic && !fresh {
				s.refreshNet(ns, e, now)
			}
			if ns.chronic >= p.MaxChronic {
				s.c.overCap.Add(1)
				why += fmt.Sprintf("; хронический сверх лимита %d", p.MaxChronic)
			} else {
				e.level = min(e.level+1, 3)
				s.setState(e, Chronic)
				e.until = now + int64(p.ChronicTTL[e.level])
				s.c.chronic.Add(1)
				ch.TTL = p.ChronicTTL[e.level]
				ch.Why = fmt.Sprintf("%d-й карантин за %s, данных %.0f из %.0f; %s",
					nq, fmtDur(int64(p.ChronicWindow)), served, judged, why)
				return
			}
		}
	}
	s.setState(e, Quarantined)
	e.until = now + int64(p.QTTL[e.qStreak])
	ch.TTL = p.QTTL[e.qStreak]
	ch.Why = why
}

func (s *Store) hardWhy(e *entry, now int64, fromProbation bool) string {
	kind := "жёстких"
	for ev := EvD2None; ev <= EvSilentAbort; ev++ {
		if e.winKinds == 1<<ev {
			kind = ev.String()
		}
	}
	if fromProbation {
		return kind + " на испытании"
	}
	return fmt.Sprintf("%d× %s за %s, соединений %d", e.winHard, kind, fmtDur(now-e.winStart), e.winN)
}

func (s *Store) isHub(e *entry, now int64) bool {
	sv := e.served10.get(now, s.p.HubHalfLife)
	return sv >= s.p.HubServedMin && sv >= s.p.HubRatio*e.hard10.get(now, s.p.HubHalfLife)
}

func (s *Store) isExempt(e *entry) bool {
	if len(s.exempt) == 0 {
		return false
	}
	if _, ok := s.exempt[e.key.IP.String()]; ok {
		return true
	}
	if e.canon != "" {
		if _, ok := s.exempt[e.canon]; ok {
			return true
		}
	}
	return false
}

// noteBreaker — учесть жёсткую смерть на ip; за BreakerWindow на ≥BreakerIPs
// разных IP без единого Served в сети — предохранитель на BreakerHold.
func (s *Store) noteBreaker(ns *netState, ip netip.Addr, now int64) {
	p := &s.p
	oldest := 0
	slot := -1
	for i := range ns.hardIPs {
		h := &ns.hardIPs[i]
		if h.ip == ip {
			slot = i
			break
		}
		if h.at < ns.hardIPs[oldest].at {
			oldest = i
		}
	}
	if slot < 0 {
		slot = oldest
	}
	ns.hardIPs[slot] = hardIP{ip: ip, at: now}
	if now < ns.breakerUntil || now-ns.lastServed < int64(p.BreakerWindow) {
		return
	}
	n := 0
	for _, h := range ns.hardIPs {
		if h.ip.IsValid() && now-h.at < int64(p.BreakerWindow) {
			n++
		}
	}
	if n >= p.BreakerIPs {
		ns.breakerUntil = now + int64(p.BreakerHold)
		s.c.breaker.Add(1)
	}
}

// refusingState — запись отказывает новым соединениям (для быстрого пути и лимитов).
func refusingState(e *entry) bool {
	return !e.overCap && (e.state == Quarantined || e.state == Chronic || e.state == ChronicProbe)
}

func chronicState(e *entry) bool {
	return !e.overCap && (e.state == Chronic || e.state == ChronicProbe)
}

// account — учесть (+1) или снять (−1) запись в счётчиках сети и быстрого пути.
func (s *Store) account(e *entry, sign int) {
	if refusingState(e) {
		e.ns.refusing += sign
		s.refusing.Add(int32(sign))
	}
	if chronicState(e) {
		e.ns.chronic += sign
	}
}

func (s *Store) setState(e *entry, st State) {
	s.account(e, -1)
	e.state = st
	if st != Quarantined && st != Chronic && st != ChronicProbe {
		// Сверх лимита — только пока запись отказывающая: следующий вход в
		// карантин снова проверяет лимиты сети.
		e.overCap = false
	}
	s.account(e, +1)
}

// keepHistory — недавний карантин: запись нужна для серии qStreak и подсчёта
// хронического, даже если узел давно без событий.
func (s *Store) keepHistory(e *entry, now int64) bool {
	return now-e.qTimes[0] < int64(max(s.p.QStreakReset, s.p.ChronicWindow))
}

// advance — переходы по времени (лениво). false — запись надо удалить.
func (s *Store) advance(e *entry, now int64) bool {
	p := &s.p
	if e.level > 0 && now-e.decayBase >= int64(p.LevelDecay) {
		steps := (now - e.decayBase) / int64(p.LevelDecay)
		e.decayBase += steps * int64(p.LevelDecay)
		s.needSave = true
		if int64(e.level) <= steps {
			e.level = 0
			return false // уровень затух до 0 — запись удаляется
		}
		e.level -= uint8(steps)
	}
	switch e.state {
	case Suspect:
		if now >= e.until {
			s.setState(e, Healthy)
		}
	case Quarantined:
		if now >= e.until {
			s.setState(e, Probation)
			e.until += int64(p.ProbationTTL)
			if now >= e.until {
				s.setState(e, Healthy)
			}
		}
	case Probation:
		if now >= e.until {
			s.setState(e, Healthy)
		}
	case Chronic:
		if now >= e.until {
			s.setState(e, ChronicProbe)
			e.probeConn = 0
		}
	}
	if e.probeConn != 0 && now-e.probeAt >= int64(p.ProbeNeutral) {
		e.probeConn = 0 // проба без вердикта нейтральна
	}
	if e.qStreak > 0 && !refusingState(e) && now-e.qTimes[0] >= int64(p.QStreakReset) {
		e.qStreak = 0
	}
	if e.lastHard != never && now-e.lastHard >= int64(p.ForgetAfter) && !refusingState(e) {
		if e.level > 0 {
			s.needSave = true
		}
		return false
	}
	return true
}

// lookup — запись с применёнными переходами по времени (nil — нет или удалена).
func (s *Store) lookup(k Key, now int64) *entry {
	e := s.m[k]
	if e == nil {
		return nil
	}
	if !s.advance(e, now) {
		s.remove(e)
		return nil
	}
	return e
}

func newEntry(k Key, ns *netState, now int64) *entry {
	return &entry{
		key: k, ns: ns,
		until: now, probeAt: never, lastProbe: never, winStart: never,
		lastServed: never, lastHard: never, decayBase: now, touched: now,
		qTimes:    [4]int64{never, never, never, never},
		refusedAt: [4]int64{never, never, never, never},
	}
}

// create — новая запись; nil — места нет (все записи отказывающие).
func (s *Store) create(k Key, now int64) *entry {
	ns := s.nets[k.Net]
	if ns == nil {
		if len(s.nets) >= s.p.MaxNets {
			s.evictNet()
		}
		ns = &netState{name: k.Net, lastServed: never, breakerUntil: never, lastUse: now}
		for i := range ns.hardIPs {
			ns.hardIPs[i].at = never
		}
		s.nets[k.Net] = ns
	}
	if len(s.m) >= s.p.MaxEntries {
		s.evictEntries(now)
		if len(s.m) >= s.p.MaxEntries {
			return nil
		}
	}
	e := newEntry(k, ns, now)
	s.m[k] = e
	ns.entries++
	ns.lastUse = now
	return e
}

func (s *Store) remove(e *entry) {
	if s.m[e.key] != e {
		return
	}
	s.account(e, -1)
	delete(s.m, e.key)
	e.ns.entries--
	if e.level > 0 {
		s.needSave = true
	}
}

// evictEntries — при переполнении удаляет до 7/8 ёмкости: сначала давно не
// тронутые Healthy/Suspect без уровня и недавних карантинов, затем прочие
// неотказывающие.
// Отказывающие — никогда. O(n log n) раз на n/8 вставок.
func (s *Store) evictEntries(now int64) {
	type cand struct {
		e     *entry
		class int
	}
	var cs []cand
	for _, e := range s.m {
		if refusingState(e) {
			continue
		}
		class := 1
		if e.level == 0 && (e.state == Healthy || e.state == Suspect) && !s.keepHistory(e, now) {
			class = 0
		}
		cs = append(cs, cand{e, class})
	}
	slices.SortFunc(cs, func(a, b cand) int {
		if a.class != b.class {
			return a.class - b.class
		}
		switch {
		case a.e.touched < b.e.touched:
			return -1
		case a.e.touched > b.e.touched:
			return 1
		}
		return 0
	})
	n := max(1, len(s.m)-s.p.MaxEntries*7/8)
	for i := 0; i < n && i < len(cs); i++ {
		s.remove(cs[i].e)
	}
}

// evictNet — убрать сеть с самым старым lastUse (сначала без отказывающих) со
// всеми её записями. Потеря отказов — в безопасную сторону (fail-open).
func (s *Store) evictNet() {
	var victim *netState
	for pass := 0; pass < 2 && victim == nil; pass++ {
		for _, ns := range s.nets {
			if pass == 0 && ns.refusing > 0 {
				continue
			}
			if victim == nil || ns.lastUse < victim.lastUse {
				victim = ns
			}
		}
	}
	if victim == nil {
		return
	}
	for _, e := range s.m {
		if e.ns == victim {
			s.remove(e)
		}
	}
	delete(s.nets, victim.name)
}

// maybeSweep — ленивая чистка не чаще SweepEvery, только на пути записи.
func (s *Store) maybeSweep(now int64) {
	if now < s.nextSweep {
		return
	}
	s.nextSweep = now + int64(s.p.SweepEvery)
	for _, e := range s.m {
		if !s.advance(e, now) {
			s.remove(e)
			continue
		}
		if e.level == 0 && e.state == Healthy && now-e.touched >= int64(s.p.IdleForget) && !s.keepHistory(e, now) {
			s.remove(e)
		}
	}
	for name, ns := range s.nets {
		if ns.entries == 0 && now-ns.lastUse >= int64(s.p.IdleForget) && now >= ns.breakerUntil {
			delete(s.nets, name)
		}
	}
}

// unlock — снять mu и, если нужно, разбудить сохранитель (вне блокировки).
func (s *Store) unlock() {
	save := s.needSave
	if save {
		s.needSave = false
		s.gen++
	}
	s.mu.Unlock()
	if save {
		s.markDirty()
	}
}

func (s *Store) markDirty() {
	if s.dirty == nil {
		return
	}
	select {
	case s.dirty <- struct{}{}:
	default:
	}
}

// Counts — записей сети в подозрении, карантине и хронических (с пробой).
func (s *Store) Counts(net string) (suspect, quarantined, chronic int) {
	now := s.clk.Now()
	s.mu.Lock()
	for k, e := range s.m {
		if k.Net != net {
			continue
		}
		if !s.advance(e, now) {
			s.remove(e)
			continue
		}
		switch e.state {
		case Suspect:
			suspect++
		case Quarantined:
			quarantined++
		case Chronic, ChronicProbe:
			chronic++
		}
	}
	s.unlock()
	return
}

// Stats — снимок счётчиков.
func (s *Store) Stats() StatsSnapshot {
	c := &s.c
	return StatsSnapshot{
		NodeStrikes:        c.strikes.Load(),
		NodeQuarantines:    c.quarantines.Load(),
		NodeChronic:        c.chronic.Load(),
		NodeRefused:        c.refused.Load(),
		NodeRefusedChronic: c.refusedChronic.Load(),
		NodeShadowRefuse:   c.shadowRefuse.Load(),
		NodeShadowDead:     c.shadowDead.Load(),
		NodeShadowServed:   c.shadowServed.Load(),
		NodeInsistProbe:    c.insistProbe.Load(),
		NodeProbeOK:        c.probeOK.Load(),
		NodeProbeFail:      c.probeFail.Load(),
		NodeVeto:           c.veto.Load(),
		NodeOverCap:        c.overCap.Load(),
		NodeBreaker:        c.breaker.Load(),
		NodeSkipActive:     c.skipActive.Load(),
		NodeRateLimited:    c.rateLimited.Load(),
		NodeLoaded:         c.loaded.Load(),
		NodeRefusingNow:    uint64(max(0, s.refusing.Load())),
	}
}

// Forget — забыть все узлы (forgetNodes); файл будет переписан пустым.
func (s *Store) Forget() {
	s.mu.Lock()
	clear(s.m)
	clear(s.nets)
	s.refusing.Store(0)
	s.needSave = true
	s.unlock()
}

// Dump — состояние узлов сети по-русски (net "" — все сети), для отладки.
func (s *Store) Dump(net string) string {
	now := s.clk.Now()
	p := &s.p
	s.mu.Lock()
	var es []*entry
	for k, e := range s.m {
		if net != "" && k.Net != net {
			continue
		}
		if !s.advance(e, now) {
			s.remove(e)
			continue
		}
		es = append(es, e)
	}
	slices.SortFunc(es, func(a, b *entry) int {
		if c := strings.Compare(a.key.Net, b.key.Net); c != 0 {
			return c
		}
		return a.key.IP.Compare(b.key.IP)
	})
	var b strings.Builder
	var names []string
	for name := range s.nets {
		if net == "" || name == net {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		ns := s.nets[name]
		fmt.Fprintf(&b, "сеть %s: записей %d, отказывающих %d (хронических %d)", name, ns.entries, ns.refusing, ns.chronic)
		if now < ns.breakerUntil {
			fmt.Fprintf(&b, ", предохранитель ещё %s", fmtDur(ns.breakerUntil-now))
		}
		b.WriteByte('\n')
	}
	for _, e := range es {
		canon := e.canon
		if canon == "" {
			canon = "?"
		}
		fmt.Fprintf(&b, "узел %s (%s) @%s: %s", e.key.IP, canon, e.key.Net, e.state)
		switch e.state {
		case Suspect, Quarantined, Probation, Chronic:
			if e.until > now {
				fmt.Fprintf(&b, ", осталось %s", fmtDur(e.until-now))
			}
		}
		if e.overCap {
			b.WriteString(", сверх лимита")
		}
		if e.level > 0 {
			fmt.Fprintf(&b, ", L%d", e.level)
		}
		if e.qStreak > 0 {
			fmt.Fprintf(&b, ", серия %d", e.qStreak)
		}
		fmt.Fprintf(&b, "; данных %d, жёстких %d, слабых %d; за 60 мин данных %s из %s",
			e.nServed, e.nHard, e.nWeak, fmtNum(e.served60.get(now, p.RatioHalfLife)), fmtNum(e.judged60.get(now, p.RatioHalfLife)))
		if e.refusals > 0 {
			fmt.Fprintf(&b, "; отказов %d", e.refusals)
		}
		if e.lastHard != never {
			fmt.Fprintf(&b, "; жёсткое %s назад", fmtDur(now-e.lastHard))
		}
		if e.lastServed != never {
			fmt.Fprintf(&b, "; данные %s назад", fmtDur(now-e.lastServed))
		}
		b.WriteByte('\n')
	}
	s.unlock()
	return b.String()
}

// Close — остановить сохранитель и записать файл.
func (s *Store) Close() error {
	if s.path == "" {
		return nil
	}
	s.closeOnce.Do(func() {
		close(s.stop)
		<-s.saverDone
	})
	return s.Flush()
}

// fmtNum — число с одним знаком после запятой: «1,9».
func fmtNum(v float64) string {
	return strings.Replace(fmt.Sprintf("%.1f", v), ".", ",", 1)
}

// fmtDur — длительность по-русски: «230 мс», «6,1 с», «15 мин», «4 ч».
func fmtDur(ns int64) string {
	d := time.Duration(ns)
	switch {
	case d < 0:
		return "0 мс"
	case d < time.Second:
		return fmt.Sprintf("%d мс", d.Milliseconds())
	case d < time.Minute:
		return strings.Replace(fmt.Sprintf("%.1f с", d.Seconds()), ".", ",", 1)
	case d < time.Hour:
		return fmt.Sprintf("%d мин", int(d.Minutes()))
	case d%time.Hour == 0 || d >= 10*time.Hour:
		return fmt.Sprintf("%d ч", int(d.Hours()))
	}
	return fmt.Sprintf("%d ч %d мин", int(d.Hours()), int(d.Minutes())%60)
}
