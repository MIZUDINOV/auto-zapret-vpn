package policy

import (
	"encoding/json"
	"fmt"
	"slices"
)

// Overrides — правки пользователя поверх умолчаний. Приложение хранит только их:
// при обновлении умолчаний (DefaultsVersion) правки накладываются на новые
// умолчания и сохраняются.
type Overrides struct {
	// DefaultsVersion — версия умолчаний, на которых пользователь делал правки (для журнала).
	DefaultsVersion int                        `json:"defaultsVersion"`
	Mode            *Mode                      `json:"mode,omitempty"`
	DefaultRoute    *Route                     `json:"defaultRoute,omitempty"`
	Services        map[string]ServiceOverride `json:"services,omitempty"`
	Custom          []Service                  `json:"custom,omitempty"` // сервисы, добавленные пользователем
	Bypass          *BypassOverride            `json:"bypass,omitempty"`
	// LearnAuto — Config.LearnAuto (экран «Сервисы»).
	LearnAuto *bool `json:"learnAuto,omitempty"`
	// Debug — отладка и замеры (только в памяти, через отладочный приёмник).
	Debug *DebugOverride `json:"debug,omitempty"`
}

// DebugOverride — отладочные правки.
type DebugOverride struct {
	// FailBypass — искусственно сломать обход группы для замеров перехода на
	// сервер (ТЗ: «неудачный обход — проверить переход на WireGuard и время
	// восстановления»): «сервис» или «сервис:группа» → connect (прямое
	// подключение не устанавливается), handshake (обход не проходит
	// рукопожатие), stall (после рукопожатия узел отдаёт 48 КБ и замолкает).
	FailBypass map[string]string `json:"failBypass,omitempty"`
}

// ServiceOverride — правка сервиса из умолчаний.
type ServiceOverride struct {
	Enabled       *bool               `json:"enabled,omitempty"`
	Route         *Route              `json:"route,omitempty"`
	AddApps       []string            `json:"addApps,omitempty"`
	RemoveApps    []string            `json:"removeApps,omitempty"`
	AddDomains    map[string][]string `json:"addDomains,omitempty"` // группа → домены
	RemoveDomains []string            `json:"removeDomains,omitempty"`
	QUIC          map[string]QUIC     `json:"quic,omitempty"` // группа → правило
}

// BypassOverride — правка параметров обхода.
type BypassOverride struct {
	Strategies  []string `json:"strategies,omitempty"`
	BudgetMs    *int     `json:"budgetMs,omitempty"`
	MaxAttempts *int     `json:"maxAttempts,omitempty"`
	// Watch — правка режимов сторожа; поля накладываются по одному.
	Watch *WatchOverride `json:"watch,omitempty"`
}

// WatchOverride — правка Bypass.Watch: nil — оставить значение умолчаний.
// Пустой список nodeExempt ([]) очищает список умолчаний.
type WatchOverride struct {
	Episodes     *string   `json:"episodes,omitempty"`
	HeadersKill  *string   `json:"headersKill,omitempty"`
	LateStall    *string   `json:"lateStall,omitempty"`
	Quarantine   *string   `json:"quarantine,omitempty"`
	Chronic      *string   `json:"chronic,omitempty"`
	Sweep        *string   `json:"sweep,omitempty"`
	NodeExempt   *[]string `json:"nodeExempt,omitempty"`
	DeathDemotes *bool     `json:"deathDemotes,omitempty"`
	OnesieCut    *string   `json:"onesieCut,omitempty"`
	OnesieCutMs  *int      `json:"onesieCutMs,omitempty"`
	OnesieCutAll *bool     `json:"onesieCutAll,omitempty"`
	PathProbe    *string   `json:"pathProbe,omitempty"`
	OnesieSpare  *string   `json:"onesieSpare,omitempty"`
	// LiveQuarantine — карантин открытого соединения (off|observe|on).
	LiveQuarantine *string `json:"liveQuarantine,omitempty"`
	// LiveQuarSuspect — RST и узлу в подозрении при liveQuarantine=on.
	LiveQuarSuspect *bool `json:"liveQuarSuspect,omitempty"`
}

// apply накладывает правку на w.
func (o *WatchOverride) apply(w *Watch) {
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	set(&w.Episodes, o.Episodes)
	set(&w.HeadersKill, o.HeadersKill)
	set(&w.LateStall, o.LateStall)
	set(&w.Quarantine, o.Quarantine)
	set(&w.Chronic, o.Chronic)
	set(&w.Sweep, o.Sweep)
	if o.NodeExempt != nil {
		w.NodeExempt = slices.Clone(*o.NodeExempt)
	}
	if o.DeathDemotes != nil {
		w.DeathDemotes = *o.DeathDemotes
	}
	set(&w.OnesieCut, o.OnesieCut)
	if o.OnesieCutMs != nil {
		w.OnesieCutMs = *o.OnesieCutMs
	}
	if o.OnesieCutAll != nil {
		w.OnesieCutAll = *o.OnesieCutAll
	}
	set(&w.PathProbe, o.PathProbe)
	set(&w.OnesieSpare, o.OnesieSpare)
	set(&w.LiveQuarantine, o.LiveQuarantine)
	if o.LiveQuarSuspect != nil {
		w.LiveQuarSuspect = *o.LiveQuarSuspect
	}
}

// ParseOverrides читает правки; пустая строка — без правок.
func ParseOverrides(b []byte) (Overrides, error) {
	var o Overrides
	if len(b) == 0 {
		return o, nil
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return Overrides{}, fmt.Errorf("правки настроек: %w", err)
	}
	return o, nil
}

// Merge накладывает правки на умолчания. Правки, которые уже не к чему
// применить (сервис или группа исчезли из умолчаний), пропускаются и
// возвращаются как предупреждения для журнала.
func Merge(def Config, o Overrides) (Config, []string) {
	c := clone(def)
	var warn []string
	if o.Mode != nil {
		c.Mode = *o.Mode
	}
	if o.LearnAuto != nil {
		c.LearnAuto = *o.LearnAuto
	}
	if o.DefaultRoute != nil {
		c.DefaultRoute = *o.DefaultRoute
	}
	for id, so := range o.Services {
		i := slices.IndexFunc(c.Services, func(s Service) bool { return s.ID == id })
		if i < 0 {
			warn = append(warn, fmt.Sprintf("правка сервиса %q пропущена: его нет в умолчаниях v%d", id, def.DefaultsVersion))
			continue
		}
		s := &c.Services[i]
		if so.Enabled != nil {
			s.Enabled = *so.Enabled
		}
		if so.Route != nil {
			s.Route = *so.Route
		}
		s.Apps = slices.DeleteFunc(s.Apps, func(a string) bool { return slices.Contains(so.RemoveApps, a) })
		for _, a := range so.AddApps {
			if !slices.Contains(s.Apps, a) {
				s.Apps = append(s.Apps, a)
			}
		}
		for gi := range s.Groups {
			g := &s.Groups[gi]
			g.Domains = slices.DeleteFunc(g.Domains, func(d string) bool { return slices.Contains(so.RemoveDomains, d) })
		}
		for gid, domains := range so.AddDomains {
			gi := slices.IndexFunc(s.Groups, func(g Group) bool { return g.ID == gid })
			if gi < 0 {
				warn = append(warn, fmt.Sprintf("домены для группы %s/%s пропущены: группы нет в умолчаниях", id, gid))
				continue
			}
			for _, d := range domains {
				if !slices.Contains(s.Groups[gi].Domains, d) {
					s.Groups[gi].Domains = append(s.Groups[gi].Domains, d)
				}
			}
		}
		for gid, q := range so.QUIC {
			gi := slices.IndexFunc(s.Groups, func(g Group) bool { return g.ID == gid })
			if gi < 0 {
				warn = append(warn, fmt.Sprintf("правило QUIC для %s/%s пропущено: группы нет в умолчаниях", id, gid))
				continue
			}
			s.Groups[gi].QUIC = q
		}
	}
	for _, s := range o.Custom {
		if slices.ContainsFunc(c.Services, func(x Service) bool { return x.ID == s.ID }) {
			warn = append(warn, fmt.Sprintf("свой сервис %q пропущен: такой id уже есть в умолчаниях", s.ID))
			continue
		}
		if !s.Enabled {
			warn = append(warn, fmt.Sprintf("свой сервис %q выключен (enabled: false) и не действует", s.ID))
		}
		c.Services = append(c.Services, s)
	}
	if b := o.Bypass; b != nil {
		if len(b.Strategies) > 0 {
			// Явный список пользователя — для всех групп (и отладки).
			c.Bypass.Strategies = slices.Clone(b.Strategies)
			for i := range c.Services {
				for j := range c.Services[i].Groups {
					c.Services[i].Groups[j].Strategies = nil
				}
			}
		}
		if b.BudgetMs != nil {
			c.Bypass.BudgetMs = *b.BudgetMs
		}
		if b.MaxAttempts != nil {
			c.Bypass.MaxAttempts = *b.MaxAttempts
		}
		if b.Watch != nil {
			b.Watch.apply(&c.Bypass.Watch)
		}
	}
	if d := o.Debug; d != nil && len(d.FailBypass) > 0 {
		c.DebugFailBypass = map[string]string{}
		for k, v := range d.FailBypass {
			switch v {
			case DebugFailConnect, DebugFailHandshake, DebugFailStall:
				c.DebugFailBypass[k] = v
			case "", "off":
			default:
				warn = append(warn, fmt.Sprintf("debug.failBypass[%s]=%q пропущено: бывает connect, handshake, stall, off", k, v))
			}
		}
	}
	return c, warn
}

// clone — глубокая копия, чтобы правки не меняли умолчания.
func clone(c Config) Config {
	out := c
	out.Services = make([]Service, len(c.Services))
	for i, s := range c.Services {
		s.Apps = slices.Clone(s.Apps)
		s.CIDRs = slices.Clone(s.CIDRs)
		s.ExcludeHosts = slices.Clone(s.ExcludeHosts)
		groups := make([]Group, len(s.Groups))
		for j, g := range s.Groups {
			g.Domains = slices.Clone(g.Domains)
			g.Strategies = slices.Clone(g.Strategies)
			g.Together = slices.Clone(g.Together)
			groups[j] = g
		}
		s.Groups = groups
		out.Services[i] = s
	}
	out.Bypass.Strategies = slices.Clone(c.Bypass.Strategies)
	out.Bypass.SniffPorts = slices.Clone(c.Bypass.SniffPorts)
	out.Bypass.Watch = c.Bypass.Watch.clone()
	return out
}

// Load собирает рабочий конфиг из правок: умолчания + правки + проверка.
// Если правки ломают конфиг, возвращает умолчания и ошибку — VPN должен
// запуститься в любом случае (план, §2.5).
//
// strict: режим, которому нужен WireGuard, при его отсутствии — ошибка (так
// применяет правки zvConfigure). Без strict (загрузка сохранённых настроек при
// запуске) такой режим понижается до DIRECT, а остальные правки сохраняются.
func Load(overridesJSON []byte, wgAvailable, strict bool) (Config, []string, error) {
	def := Default()
	o, err := ParseOverrides(overridesJSON)
	if err != nil {
		return def, nil, err
	}
	c, warn := Merge(def, o)
	err = c.Validate(wgAvailable)
	if saved := c.Mode; err != nil && !strict && (saved == ModeAuto || saved == ModeWireGuard) && !wgAvailable {
		// Сохранён режим, которому нужен WireGuard, а его нет: остальные правки
		// (блокировки, свои сервисы) не теряем, режим — DIRECT.
		c.Mode = ModeDirect
		if err2 := c.Validate(wgAvailable); err2 == nil {
			return c, append(warn, "режим "+string(saved)+" требует WireGuard, его нет → режим DIRECT"), nil
		}
	}
	if err != nil {
		return def, warn, fmt.Errorf("правки настроек отклонены: %w", err)
	}
	return c, warn, nil
}

// Changes — что поменялось между настройками: All — режим, маршрут по умолчанию
// или состав сервисов (сбросить все соединения); Services — id сервисов, у
// которых изменились маршрут, приложения, домены, правила QUIC или сети
// (сбросить только их соединения). Параметры обхода (Bypass, в том числе
// режимы сторожа Watch) не сравниваются: новые соединения берут их из снимка.
func Changes(a, b Config) (all bool, services []string) {
	// LearnAuto не рвёт соединения и не стирает память: он меняет путь только
	// новых соединений прочих сайтов (профили сервисов не трогает).
	if a.Mode != b.Mode || a.DefaultRoute != b.DefaultRoute || len(a.Services) != len(b.Services) {
		return true, nil
	}
	for i := range a.Services {
		x, y := a.Services[i], b.Services[i]
		if x.ID != y.ID {
			return true, nil
		}
		if x.Enabled != y.Enabled || x.Route != y.Route || !slices.Equal(x.Apps, y.Apps) ||
			!slices.Equal(x.CIDRs, y.CIDRs) || !slices.Equal(x.ExcludeHosts, y.ExcludeHosts) ||
			!slices.EqualFunc(x.Groups, y.Groups, func(g, h Group) bool {
				return g.ID == h.ID && g.QUIC == h.QUIC && slices.Equal(g.Domains, h.Domains)
			}) {
			services = append(services, x.ID)
		}
	}
	return false, services
}
