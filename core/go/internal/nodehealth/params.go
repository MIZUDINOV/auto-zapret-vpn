// Package nodehealth — кэш здоровья узлов видео по точному IP (план
// docs/plan-node-health-2026-12-14.md, раздел 3): уровни Healthy → Suspect →
// Quarantined → Probation, хронические уровни L1–L3 с честной пробой, защиты
// (fail-open) и сохранение хронических уровней между запусками.
//
// Чистый Go без gVisor: тесты идут и на Windows. Store.mu — лист: под ним нет
// журнала, ввода-вывода и вызовов туннеля; Report возвращает Change, журнал
// пишет вызывающий.
package nodehealth

import (
	"net/netip"
	"time"
)

// Mode — режим функции: выключена, только наблюдение (тень), включена.
type Mode uint8

const (
	Off Mode = iota
	Observe
	On
)

func (m Mode) String() string {
	switch m {
	case Observe:
		return "observe"
	case On:
		return "on"
	}
	return "off"
}

// ParseMode — режим из настроек: "off", "observe", "on"; пустая строка и
// неизвестное значение — def.
func ParseMode(s string, def Mode) Mode {
	switch s {
	case "off":
		return Off
	case "observe":
		return Observe
	case "on":
		return On
	}
	return def
}

// State — уровень здоровья узла.
type State uint8

const (
	Healthy State = iota
	Suspect
	Quarantined
	Probation
	Chronic
	ChronicProbe
)

func (s State) String() string {
	switch s {
	case Healthy:
		return "здоров"
	case Suspect:
		return "подозрение"
	case Quarantined:
		return "карантин"
	case Probation:
		return "испытание"
	case Chronic:
		return "хронический"
	case ChronicProbe:
		return "хронический, проба"
	}
	return "?"
}

// Event — исход судимого эпизода соединения с узлом.
type Event uint8

const (
	EvServed      Event = iota // эпизод с данными
	EvD2None                   // жёсткое: D2-пусто
	EvD1                       // жёсткое: D1
	EvSilentAbort              // жёсткое: сервер молча оборвал
	EvD2Hdr                    // слабое: только заголовки
	EvD3                       // слабое: D3
	EvLateStall                // слабое: поздний D3
)

// Hard — жёсткое событие (может вести к карантину).
func (e Event) Hard() bool { return e == EvD2None || e == EvD1 || e == EvSilentAbort }

// Weak — слабое событие: только счётчики, переходов не даёт (инвариант I4).
func (e Event) Weak() bool { return e == EvD2Hdr || e == EvD3 || e == EvLateStall }

func (e Event) String() string {
	switch e {
	case EvServed:
		return "данные"
	case EvD2None:
		return "D2-пусто"
	case EvD1:
		return "D1"
	case EvSilentAbort:
		return "сервер молча оборвал"
	case EvD2Hdr:
		return "D2-заголовки"
	case EvD3:
		return "D3"
	case EvLateStall:
		return "поздний D3"
	}
	return "?"
}

// Action — что делать с новым соединением к узлу.
type Action uint8

const (
	Allow Action = iota
	Refuse
	Probe // пропустить как пробу (вызывающий обязан вызвать ConnEnd)
)

func (a Action) String() string {
	switch a {
	case Refuse:
		return "отказ"
	case Probe:
		return "проба"
	}
	return "пропуск"
}

// Key — узел: точный IP в сети (netKey туннеля).
type Key struct {
	Net string
	IP  netip.Addr
}

// Params — все пороги кэша (план 3.2, 3.3, 3.7, 3.8). Нулевые поля
// заменяются значениями DefaultParams.
type Params struct {
	// 3.2 уровни и сроки
	HardToQuarantine int // жёстких смертей с разных соединений в окне для карантина (1..4)
	// ClusterSick — в той же подсети (/24, IPv6 /64) уже столько узлов в
	// карантине, а сеть с тех пор отдаёт данные с других узлов: для соседа
	// хватит одной жёсткой смерти. Кластер кэш-узлов провайдера (8 адресов
	// одной /24) болеет целиком — плеер, вернувшись к нему, не теряет по две
	// смерти на каждом адресе (первый проход по кластеру — по обычному правилу). 0 — по
	// умолчанию, меньше 0 — выключено.
	ClusterSick   int
	SuspectWindow time.Duration    // окно подозрения
	QTTL          [4]time.Duration // срок карантина по qStreak
	QStreakReset  time.Duration    // qStreak сбрасывается после стольких без карантина
	ProbationTTL  time.Duration    // испытание после карантина

	ChronicQuarantines int              // карантинов за ChronicWindow для хронического
	ChronicWindow      time.Duration    // окно подсчёта карантинов
	ChronicServedMax   float64          // доля Served среди судимых, не выше которой — хронический
	RatioHalfLife      time.Duration    // полураспад счётчиков доли Served «за 60 мин»
	ChronicTTL         [4]time.Duration // срок хронического по уровню (индекс 1..3)
	ProbeHold          time.Duration    // пока проба висит, остальным отказ не дольше этого
	ProbeNeutral       time.Duration    // проба без вердикта нейтральна через столько
	LevelDecay         time.Duration    // уровень −1 за столько без жёстких
	ForgetAfter        time.Duration    // запись удаляется через столько после последнего жёсткого

	// 3.3 защиты
	RecentServed   time.Duration // данные за последние столько — вето
	HubHalfLife    time.Duration // полураспад served10/hard10
	HubServedMin   float64       // хаб: served10 ≥ этого
	HubRatio       float64       // хаб: served10 ≥ HubRatio·hard10
	MaxRefusing    int           // отказывающих в сети не больше
	MaxChronic     int           // из них хронических не больше
	BreakerWindow  time.Duration // окно предохранителя
	BreakerIPs     int           // разных IP с жёсткими смертями для срабатывания (≤8)
	BreakerHold    time.Duration // на сколько предохранитель приостанавливает отказы
	ActiveGrace    time.Duration // данные за последние столько — отказа нет
	InsistRefusals int           // отказов одному IP за InsistWindow, после которых — проба (≤4)
	InsistWindow   time.Duration
	InsistGap      time.Duration // не чаще одной настойчивой пробы за столько
	RefusePerMin   int           // глобальный предел отказов в минуту

	// 3.7 память
	MaxEntries int           // записей всего
	MaxNets    int           // сетей
	SweepEvery time.Duration // ленивая чистка не чаще
	IdleForget time.Duration // здоровые без событий удаляются через столько

	// 3.8 сохранение
	SaveDebounce   time.Duration
	LoadMaxPerNet  int
	LoadMaxTotal   int
	LoadFutureSkew time.Duration // savedAt позже now+этого — файл отбрасывается
}

// DefaultParams — пороги плана (посчитаны по журналу Tele2 2026-12-14).
func DefaultParams() Params {
	return Params{
		HardToQuarantine: 2,
		ClusterSick:      2,
		SuspectWindow:    30 * time.Second,
		QTTL:             [4]time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second, 240 * time.Second},
		QStreakReset:     30 * time.Minute,
		ProbationTTL:     2 * time.Minute,

		ChronicQuarantines: 3,
		ChronicWindow:      60 * time.Minute,
		ChronicServedMax:   0.2,
		RatioHalfLife:      30 * time.Minute,
		ChronicTTL:         [4]time.Duration{0, 15 * time.Minute, time.Hour, 4 * time.Hour},
		ProbeHold:          5 * time.Second,
		ProbeNeutral:       15 * time.Second,
		LevelDecay:         24 * time.Hour,
		ForgetAfter:        72 * time.Hour,

		RecentServed:   5 * time.Second,
		HubHalfLife:    10 * time.Minute,
		HubServedMin:   5,
		HubRatio:       2,
		MaxRefusing:    6,
		MaxChronic:     4,
		BreakerWindow:  60 * time.Second,
		BreakerIPs:     4,
		BreakerHold:    2 * time.Minute,
		ActiveGrace:    3 * time.Second,
		InsistRefusals: 3,
		InsistWindow:   10 * time.Second,
		InsistGap:      10 * time.Second,
		RefusePerMin:   60,

		MaxEntries: 512,
		MaxNets:    8,
		SweepEvery: 60 * time.Second,
		IdleForget: 10 * time.Minute,

		SaveDebounce:   5 * time.Second,
		LoadMaxPerNet:  64,
		LoadMaxTotal:   256,
		LoadFutureSkew: time.Hour,
	}
}

// normalize — нулевые поля из умолчаний, зажим по размерам массивов.
func (p Params) normalize() Params {
	d := DefaultParams()
	dur := func(v *time.Duration, def time.Duration) {
		if *v <= 0 {
			*v = def
		}
	}
	num := func(v *int, def, lo, hi int) {
		if *v <= 0 {
			*v = def
		}
		*v = max(lo, min(hi, *v))
	}
	flt := func(v *float64, def float64) {
		if *v <= 0 {
			*v = def
		}
	}
	num(&p.HardToQuarantine, d.HardToQuarantine, 1, 4)
	if p.ClusterSick == 0 {
		p.ClusterSick = d.ClusterSick
	}
	p.ClusterSick = min(p.ClusterSick, 8)
	dur(&p.SuspectWindow, d.SuspectWindow)
	for i := range p.QTTL {
		dur(&p.QTTL[i], d.QTTL[i])
	}
	dur(&p.QStreakReset, d.QStreakReset)
	dur(&p.ProbationTTL, d.ProbationTTL)
	num(&p.ChronicQuarantines, d.ChronicQuarantines, 1, len(entry{}.qTimes))
	dur(&p.ChronicWindow, d.ChronicWindow)
	flt(&p.ChronicServedMax, d.ChronicServedMax)
	dur(&p.RatioHalfLife, d.RatioHalfLife)
	p.ChronicTTL[0] = 0
	for i := 1; i < len(p.ChronicTTL); i++ {
		dur(&p.ChronicTTL[i], d.ChronicTTL[i])
	}
	dur(&p.ProbeHold, d.ProbeHold)
	dur(&p.ProbeNeutral, d.ProbeNeutral)
	dur(&p.LevelDecay, d.LevelDecay)
	dur(&p.ForgetAfter, d.ForgetAfter)
	dur(&p.RecentServed, d.RecentServed)
	dur(&p.HubHalfLife, d.HubHalfLife)
	flt(&p.HubServedMin, d.HubServedMin)
	flt(&p.HubRatio, d.HubRatio)
	num(&p.MaxRefusing, d.MaxRefusing, 1, 1<<20)
	num(&p.MaxChronic, d.MaxChronic, 1, 1<<20)
	dur(&p.BreakerWindow, d.BreakerWindow)
	num(&p.BreakerIPs, d.BreakerIPs, 1, len(netState{}.hardIPs))
	dur(&p.BreakerHold, d.BreakerHold)
	dur(&p.ActiveGrace, d.ActiveGrace)
	num(&p.InsistRefusals, d.InsistRefusals, 1, len(entry{}.refusedAt))
	dur(&p.InsistWindow, d.InsistWindow)
	dur(&p.InsistGap, d.InsistGap)
	num(&p.RefusePerMin, d.RefusePerMin, 1, 1<<20)
	num(&p.MaxEntries, d.MaxEntries, 8, 1<<20)
	num(&p.MaxNets, d.MaxNets, 1, 1<<10)
	dur(&p.SweepEvery, d.SweepEvery)
	dur(&p.IdleForget, d.IdleForget)
	dur(&p.SaveDebounce, d.SaveDebounce)
	num(&p.LoadMaxPerNet, d.LoadMaxPerNet, 1, 1<<20)
	num(&p.LoadMaxTotal, d.LoadMaxTotal, 1, 1<<20)
	dur(&p.LoadFutureSkew, d.LoadFutureSkew)
	return p
}
