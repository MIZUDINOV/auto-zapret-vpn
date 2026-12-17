// Package policy — настройки сервисов и маршрутов, метка соединения
// (какой сервис и группа) и решение, куда его направить.
//
// Умолчания живут здесь (Default, DefaultsVersion). Приложение хранит только
// правки пользователя (Overrides) и сливает их с текущими умолчаниями — так
// новые умолчания доходят до уже установленного приложения, а правки сохраняются.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"
)

// Mode — режим работы из ТЗ.
type Mode string

const (
	ModeDirect    Mode = "direct"    // «Обход»: напрямую, без сервера
	ModeWireGuard Mode = "wireguard" // всё через сервер
	ModeAuto      Mode = "auto"      // сервисы с обходом напрямую, при неудаче и остальное — через сервер
)

// Route — маршрут сервиса.
type Route string

const (
	RouteDirect Route = "direct" // напрямую, без обхода
	RouteBypass Route = "bypass" // напрямую с обходом DPI
	RouteBlock  Route = "block"  // отклонять
	RouteWG     Route = "wg"     // через WireGuard (в режиме DIRECT — напрямую)
)

// QUIC — что делать с UDP/443 группы.
type QUIC string

const (
	QUICAllow  QUIC = "allow"  // пропускать
	QUICReject QUIC = "reject" // отвечать ICMP unreachable: приложение быстро уходит на TCP
	QUICDrop   QUIC = "drop"   // молча отбрасывать
	// QUICFake — пропускать, но перед первой датаграммой потока отправить
	// подделку — QUIC Initial с именем www.google.com: DPI разбирает первым его,
	// а не настоящий Initial с именем сайта.
	QUICFake QUIC = "fake"
)

// Group — часть сервиса со своими доменами и правилом QUIC
// (у YouTube: video — googlevideo, api, img).
type Group struct {
	ID      string   `json:"id"`
	Domains []string `json:"domains"`
	QUIC    QUIC     `json:"quic"`
	// Strategies — свой список стратегий обхода группы (по порядку проверки);
	// пусто — общий Bypass.Strategies. Для видео — только «безопасные» приёмы:
	// неудачная попытка не должна показывать DPI настоящее имя.
	Strategies []string `json:"strategies,omitempty"`
	// Together — группы того же сервиса, которые в режиме AUTO идут через
	// сервер вместе с этой: их ответы привязаны к адресу клиента (API YouTube
	// выдаёт ссылки на видео под адрес, с которого спрашивали, — через сервер
	// кэш-узлы провайдера не отдают ничего).
	Together []string `json:"together,omitempty"`
	// NodeHost — шаблоны имён узлов раздачи группы (path.Match: «*» — любые
	// символы, включая точки, например «r*---sn-*.googlevideo.com»). Узлов много и они
	// взаимозаменяемы: отказ узла — не отказ группы (NodeFail). Пусто — у
	// группы немного узлов (API, картинки).
	NodeHost []string `json:"nodeHost,omitempty"`
	// NodeFail — что делать в AUTO с узлом раздачи, у которого не прошёл обход:
	//   quarantine — отказ на SYN, приложение берёт другой узел напрямую; через
	//                сервер узел не ведём (YouTube: кэш-узлы провайдера через
	//                сервер не отдают ничего);
	//   server     — узел через сервер с первой неудачи (Instagram: часть узлов
	//                CDN закрыта по IP), группа при этом остаётся на обходе.
	// Пусто при NodeHost — server.
	NodeFail string `json:"nodeFail,omitempty"`
	// ConfirmKB — сколько КБ ответа подтверждают стратегию данными (0 — 32).
	ConfirmKB int `json:"confirmKB,omitempty"`
	// Media — строгий сторож узлов раздачи видео (служебные записи — не ответ,
	// суд каждого запроса, Onesie, здоровье узлов) и сторож пути через сервер.
	// Подобран замерами под YouTube; только вместе с NodeHost.
	Media bool `json:"media,omitempty"`
}

// Режимы Group.NodeFail.
const (
	NodeFailQuarantine = "quarantine"
	NodeFailServer     = "server"
)

// Service — сервис из списка ТЗ («серверы, ключи, список сервисов и параметры
// обхода задаются настройками»).
//
// Сервис определяется сначала по приложению, открывшему соединение (Apps —
// имена пакетов Android; UID соединения сообщает система), затем по имени
// сайта (SNI или DNS) и в последнюю очередь по сетям (CIDRs). Группа внутри
// сервиса — всегда по имени сайта; соединение приложения к сайту вне групп
// получает группу OtherGroup.
//
// Правила доменов: «youtube.com» — сам домен и поддомены; «^youtube.com» —
// только сам домен; «!m.youtube.com» — исключение (домен и поддомены не
// относятся к сервису, даже если подходят под другое правило).
type Service struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Enabled      bool     `json:"enabled"`
	Route        Route    `json:"route"`
	Apps         []string `json:"apps,omitempty"`
	Groups       []Group  `json:"groups"`
	CIDRs        []string `json:"cidrs,omitempty"`
	ExcludeHosts []string `json:"excludeHosts,omitempty"` // долгие опросы: не следить за зависанием
}

// Bypass — параметры модуля обхода (этап 3). Пороги детекторов добавятся там же.
type Bypass struct {
	Strategies []string `json:"strategies"` // по порядку проверки, ID стратегий
	// LearnStrategies — для сайтов без профиля (самообучение): от лёгких к
	// тяжёлым, первая — «none» (без приёмов): большинство сайтов не заблокировано.
	LearnStrategies []string `json:"learnStrategies,omitempty"`
	BudgetMs        int      `json:"budgetMs"`      // бюджет на установку одного соединения
	MaxAttempts     int      `json:"maxAttempts"`   // попыток на соединение
	SniffPorts      []int    `json:"sniffPorts"`    // где читать первый пакет приложения
	FirstReadMs     int      `json:"firstReadMs"`   // сколько ждать конца первого пакета
	MaxFirstBytes   int      `json:"maxFirstBytes"` // предел первого пакета
	// Watch — режимы сторожа эпизодов и кэша здоровья узлов. Соединения при
	// смене не сбрасываются: Changes параметры обхода не сравнивает.
	Watch Watch `json:"watch,omitzero"`
}

// Режимы функций сторожа (Watch). Пустая строка — умолчание функции.
const (
	WatchOff     = "off"     // выключено: прежнее поведение
	WatchObserve = "observe" // тень: решение считается и пишется в журнал и счётчики, но не исполняется
	WatchOn      = "on"      // включено
)

// Watch — выключатели сторожа эпизодов и кэша здоровья узлов
// (docs/plan-node-health-2026-12-14.md, §4.1). Режим функции — "", off,
// observe или on; "" — умолчание (на этапе 0 у всех функций — off).
// Режим читается на каждом SYN, а сторожем — при его создании.
type Watch struct {
	Episodes    string `json:"episodes,omitempty"`    // суд над каждым запросом строгого видеосоединения
	HeadersKill string `json:"headersKill,omitempty"` // быстрый обрыв «только заголовки, тишина»
	LateStall   string `json:"lateStall,omitempty"`   // поздний D3 (только off|observe)
	Quarantine  string `json:"quarantine,omitempty"`  // карантин узла: отказ на SYN
	Chronic     string `json:"chronic,omitempty"`     // хронический отказ узлу (уровни до 4 ч)
	Sweep       string `json:"sweep,omitempty"`       // чистка пула соединений к узлу в карантине
	// NodeExempt — IP или имена узлов (rr4---sn-x.googlevideo.com, 4---sn-x),
	// которым никогда не отказываем.
	NodeExempt []string `json:"nodeExempt,omitempty"`
	// DeathDemotes — откат: D1/D2 два раза подряд снова откладывают стратегию
	// (прежнее поведение). По умолчанию false.
	DeathDemotes bool `json:"deathDemotes,omitempty"`
	// OnesieCut — F2: обрыв ответа Onesie (первый запрос 6–16 КиБ к узлу видео)
	// через OnesieCutMs после запроса, если ответ идёт с данными и сервер его не
	// закончил. "" — observe (только профиль в журнале потока и счётчики).
	// Режим on режет только стартовые узлы, уже известные в сети (сервер сам
	// закончил ответ через 3,0–5,5 с); OnesieCutAll — резать и новые. Режется
	// только старт: запрос 8–11 КиБ, без другого кандидата к узлу ближе 10 с и
	// без обрыва на узле ближе 30 с (повтор приложения второй раз не режется).
	OnesieCut    string `json:"onesieCut,omitempty"`
	OnesieCutMs  int    `json:"onesieCutMs,omitempty"` // 0 — 2000; иначе onesieCutMsMin…onesieCutMsMax
	OnesieCutAll bool   `json:"onesieCutAll,omitempty"`
	// PathProbe — проба пути при тишине узла видео (тень: на исход соединения
	// не влияет): снимок TCP_INFO на вердикте сторожа и, если наши данные все
	// подтверждены, keepalive на ~2 с — жив ли путь к серверу. "" — observe;
	// только off|observe (действия у пробы нет).
	PathProbe string `json:"pathProbe,omitempty"`
	// OnesieSpare — опыт ABBA: запрос Onesie (первый запрос 8–11 КиБ свежего
	// соединения к узлу видео) не рвать — RST-вердикты сторожа по нему (D1,
	// D2-пусто, D2-заголовки, быстрый и по сроку) пишутся тенью «(Onesie не
	// рвём)», без смерти и откладывания стратегии; сервер закончит или закроет
	// сам. Прочие запросы и соединения — как прежде. Только off|on; "" — off.
	OnesieSpare string `json:"onesieSpare,omitempty"`
	// LiveQuarantine — карантин открытого соединения: новый запрос (эпизод,
	// начатый, когда соединению больше 1 с) по уже открытому строгому
	// видеосоединению к узлу в карантине (или хроническому). observe — строка
	// «карантин-тень» в журнале и точность в счётчиках (liveQr*), поведения нет;
	// on — RST приложению сразу на запросе (не смерть: узел и стратегия не
	// трогаются), не чаще раза в 2 с на узел. Узел в подозрении — только тень
	// (без liveQuarSuspect);
	// тень и при watch.quarantine (для хронического — watch.chronic) не on, и на
	// соединении-пробе узла.
	// "" — observe.
	LiveQuarantine string `json:"liveQuarantine,omitempty"`
	// LiveQuarSuspect — опыт ABBA: при liveQuarantine=on RST получает и запрос
	// к узлу в подозрении — так же, как к узлу в карантине (те же защиты узла и
	// предел RST на узел; тень, если watch.quarantine не on). Здоровье узла не
	// трогается. При liveQuarantine не on — без действия. По умолчанию false.
	LiveQuarSuspect bool `json:"liveQuarSuspect,omitempty"`
}

// Пределы Watch.OnesieCutMs.
const (
	onesieCutMsMin = 500
	onesieCutMsMax = 6000
)

// maxNodeExempt — предел списка Watch.NodeExempt.
const maxNodeExempt = 64

// validate добавляет ошибки режимов и списка исключений.
func (w Watch) validate(add func(format string, a ...any)) {
	modes := []struct {
		name, v string
		on      bool // допустим ли режим on
	}{
		{"episodes", w.Episodes, true},
		{"headersKill", w.HeadersKill, true},
		{"lateStall", w.LateStall, false},
		{"quarantine", w.Quarantine, true},
		{"chronic", w.Chronic, true},
		{"sweep", w.Sweep, true},
		{"onesieCut", w.OnesieCut, true},
		{"pathProbe", w.PathProbe, false},
		{"liveQuarantine", w.LiveQuarantine, true},
	}
	for _, m := range modes {
		switch m.v {
		case "", WatchOff, WatchObserve:
		case WatchOn:
			if !m.on {
				add("bypass.watch.%s: режим on не поддерживается, только off|observe", m.name)
			}
		default:
			if m.on {
				add("bypass.watch.%s: неверный режим %q (off|observe|on)", m.name, m.v)
			} else {
				add("bypass.watch.%s: неверный режим %q (off|observe)", m.name, m.v)
			}
		}
	}
	switch w.OnesieSpare {
	case "", WatchOff, WatchOn:
	default:
		add("bypass.watch.onesieSpare: неверный режим %q (off|on)", w.OnesieSpare)
	}
	if w.OnesieCutMs != 0 && (w.OnesieCutMs < onesieCutMsMin || w.OnesieCutMs > onesieCutMsMax) {
		add("bypass.watch.onesieCutMs: %d вне %d…%d", w.OnesieCutMs, onesieCutMsMin, onesieCutMsMax)
	}
	if len(w.NodeExempt) > maxNodeExempt {
		add("bypass.watch.nodeExempt: больше %d узлов: %d", maxNodeExempt, len(w.NodeExempt))
	}
	for _, n := range w.NodeExempt {
		if _, err := netip.ParseAddr(n); err != nil && !validDomain(strings.ToLower(strings.TrimSuffix(n, "."))) {
			add("bypass.watch.nodeExempt: неверный узел %q (нужен IP или имя)", n)
		}
	}
}

// clone — копия без общих срезов.
func (w Watch) clone() Watch {
	w.NodeExempt = slices.Clone(w.NodeExempt)
	return w
}

// Watch — режимы сторожа и кэша узлов (копия: срез исключений свой).
func (e *Engine) Watch() Watch { return e.cfg.Bypass.Watch.clone() }

// Config — полные настройки (умолчания + правки).
type Config struct {
	DefaultsVersion int       `json:"defaultsVersion"`
	Mode            Mode      `json:"mode"`
	DefaultRoute    Route     `json:"defaultRoute"` // для соединений без метки сервиса
	Services        []Service `json:"services"`
	Bypass          Bypass    `json:"bypass"`
	// LearnAuto — режим AUTO: сайты без профиля сервиса (браузер, прочие
	// приложения) сначала идут напрямую с самообучением обхода, а не через
	// сервер (ТЗ: «остальной трафик — через WireGuard», поэтому по умолчанию
	// выключено). В режиме DIRECT самообучение включено всегда.
	LearnAuto bool `json:"learnAuto,omitempty"`
	// ForceStrategy — отладка: одна стратегия для всех соединений с обходом.
	// Только в памяти, в JSON не сохраняется.
	ForceStrategy string `json:"-"`
	// DebugFailBypass — отладка: сломать обход групп («сервис[:группа]» →
	// DebugFail*). Только в памяти, в JSON не сохраняется.
	DebugFailBypass map[string]string `json:"-"`
}

// Режимы отладочной поломки обхода (Overrides.Debug.FailBypass).
const (
	DebugFailConnect   = "connect"
	DebugFailHandshake = "handshake"
	DebugFailStall     = "stall"
)

func (c Config) JSON() []byte {
	b, _ := json.MarshalIndent(c, "", "  ")
	return b
}

// Validate проверяет настройки. wgAvailable — настроен ли WireGuard (этап 5):
// без него режимы WIREGUARD и AUTO запрещены.
func (c Config) Validate(wgAvailable bool) error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	switch c.Mode {
	case ModeDirect:
	case ModeWireGuard, ModeAuto:
		if !wgAvailable {
			add("режим %s требует настроенный WireGuard", c.Mode)
		}
	default:
		add("неизвестный режим %q", c.Mode)
	}
	if !validRoute(c.DefaultRoute) || c.DefaultRoute == RouteBypass {
		add("неверный маршрут по умолчанию %q", c.DefaultRoute)
	}
	ids := map[string]bool{}
	for _, s := range c.Services {
		if s.ID == "" || ids[s.ID] {
			add("сервис: пустой или повторяющийся id %q", s.ID)
		}
		ids[s.ID] = true
		if !validRoute(s.Route) {
			add("сервис %s: неверный маршрут %q", s.ID, s.Route)
		}
		gids := map[string]bool{}
		for _, g := range s.Groups {
			if g.ID == "" || gids[g.ID] {
				add("сервис %s: пустой или повторяющийся id группы %q", s.ID, g.ID)
			}
			gids[g.ID] = true
			if g.QUIC != QUICAllow && g.QUIC != QUICReject && g.QUIC != QUICDrop && g.QUIC != QUICFake {
				add("сервис %s/%s: неверное правило QUIC %q", s.ID, g.ID, g.QUIC)
			}
			for _, d := range g.Domains {
				if _, _, err := parseRule(d); err != nil {
					add("сервис %s/%s: %v", s.ID, g.ID, err)
				}
			}
			for _, p := range g.NodeHost {
				if _, err := path.Match(p, ""); err != nil || p == "" {
					add("сервис %s/%s: неверный шаблон узла %q", s.ID, g.ID, p)
				}
			}
			switch g.NodeFail {
			case "", NodeFailQuarantine, NodeFailServer:
			default:
				add("сервис %s/%s: неверный nodeFail %q (quarantine|server)", s.ID, g.ID, g.NodeFail)
			}
			if g.ConfirmKB != 0 && (g.ConfirmKB < 16 || g.ConfirmKB > 1024) {
				add("сервис %s/%s: confirmKB вне 16..1024: %d", s.ID, g.ID, g.ConfirmKB)
			}
			if g.Media && len(g.NodeHost) == 0 {
				add("сервис %s/%s: media только вместе с nodeHost", s.ID, g.ID)
			}

		}
		for _, a := range s.Apps {
			if !validPackage(a) {
				add("сервис %s: неверное имя пакета %q", s.ID, a)
			}
		}
		for _, p := range s.CIDRs {
			if _, err := netip.ParsePrefix(p); err != nil {
				add("сервис %s: неверная сеть %q", s.ID, p)
			}
		}
	}
	b := c.Bypass
	if b.BudgetMs < 200 || b.BudgetMs > 10000 {
		add("bypass.budgetMs вне 200..10000: %d", b.BudgetMs)
	}
	if b.MaxAttempts < 1 || b.MaxAttempts > 10 {
		add("bypass.maxAttempts вне 1..10: %d", b.MaxAttempts)
	}
	if b.FirstReadMs < 10 || b.FirstReadMs > 2000 {
		add("bypass.firstReadMs вне 10..2000: %d", b.FirstReadMs)
	}
	if b.MaxFirstBytes < 1024 || b.MaxFirstBytes > 64<<10 {
		add("bypass.maxFirstBytes вне 1024..65536: %d", b.MaxFirstBytes)
	}
	for _, p := range b.SniffPorts {
		if p < 1 || p > 65535 {
			add("bypass.sniffPorts: неверный порт %d", p)
		}
	}
	b.Watch.validate(add)
	return errors.Join(errs...)
}

func validRoute(r Route) bool {
	return r == RouteDirect || r == RouteBypass || r == RouteBlock || r == RouteWG
}

// parseRule разбирает правило домена: префикс «^» — без поддоменов, «!» — исключение.
func parseRule(rule string) (domain string, kind ruleKind, err error) {
	r := strings.ToLower(strings.TrimSpace(rule))
	kind = ruleSuffix
	switch {
	case strings.HasPrefix(r, "^"):
		kind, r = ruleExact, r[1:]
	case strings.HasPrefix(r, "!"):
		kind, r = ruleExclude, r[1:]
	}
	r = strings.TrimSuffix(r, ".")
	if !validDomain(r) {
		return "", kind, fmt.Errorf("неверный домен %q", rule)
	}
	return r, kind, nil
}

func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// validPackage: имя пакета Android, например com.google.android.youtube.
func validPackage(p string) bool {
	if p == "" || len(p) > 255 || !strings.Contains(p, ".") {
		return false
	}
	for _, part := range strings.Split(p, ".") {
		if part == "" {
			return false
		}
		for i, c := range part {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || (i > 0 && c >= '0' && c <= '9')
			if !ok {
				return false
			}
		}
	}
	return true
}

// Parse читает полный конфиг из JSON и проверяет его.
func Parse(b []byte, wgAvailable bool) (Config, error) {
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("настройки: %w", err)
	}
	return c, c.Validate(wgAvailable)
}
