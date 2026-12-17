// Package stats — счётчики ядра для UI и журнала.
package stats

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sync/atomic"
	"syscall"
	"unicode"
)

// ErrProtect — VpnService.protect() отказал: такой сокет ушёл бы обратно в наш VPN.
var ErrProtect = errors.New("protect() failed")

type Counters struct {
	// Весь трафик приложений: Up — приложение → интернет, Down — обратно.
	BytesUp   atomic.Int64
	BytesDown atomic.Int64
	// По маршрутам (ТЗ: «статистика трафика напрямую и через сервер»).
	DirectUp   atomic.Int64
	DirectDown atomic.Int64
	ServerUp   atomic.Int64 // WireGuard — появится на этапе WireGuard
	ServerDown atomic.Int64

	TCPActive atomic.Int64
	TCPTotal  atomic.Int64
	UDPActive atomic.Int64
	UDPTotal  atomic.Int64

	DialTimeout     atomic.Int64
	DialRefused     atomic.Int64
	DialUnreachable atomic.Int64
	DialProtect     atomic.Int64
	DialOther       atomic.Int64

	// Приложение бросило соединение, пока ядро подключалось к серверу
	// (обычно проиграло гонку адресов IPv4/IPv6) — это не ошибка.
	AppAbandoned atomic.Int64

	DNSQueries    atomic.Int64
	DNSFailures   atomic.Int64
	DNSTypeA      atomic.Int64
	DNSTypeAAAA   atomic.Int64
	DNSTypeHTTPS  atomic.Int64
	DNSTypeOther  atomic.Int64
	DNSSuspicious atomic.Int64 // ответы со служебными/частными адресами (подмена?)
	// DNSBlockedByResolver — ответы 0.0.0.0/:: (так блокируют DNS-фильтры рекламы).
	DNSBlockedByResolver atomic.Int64
	DNSViaServer         atomic.Int64 // AUTO: имён, разрешённых через сервер (трафик к ним через сервер)
	DNSViaServerFail     atomic.Int64 // из них сервер не ответил → DNS сети
	DNSNoAAAA            atomic.Int64 // AAAA через сервер без IPv6 в туннеле → пустой ответ
	DNSFallback          atomic.Int64 // ответил запасной DNS: серверы сети молчали

	// Метки и решения (этап 2).
	Blocked      atomic.Int64 // соединений отклонено по настройкам
	QUICRejected atomic.Int64 // UDP/443 отклонено ICMP (приложение уйдёт на TCP)
	QUICDropped  atomic.Int64
	QUICSilent   atomic.Int64 // разрешённый QUIC без ответа (похоже на блокировку)
	// Откат QUIC → TCP после отказа: сколько раз и за сколько мс (сумма и максимум).
	QUICFallbacks     atomic.Int64
	QUICFallbackMsSum atomic.Int64
	QUICFallbackMsMax atomic.Int64
	SniffIncomplete   atomic.Int64 // первый пакет не дочитан за срок
	ServerFirst       atomic.Int64 // сервер заговорил первым
	ECHSeen           atomic.Int64 // ClientHello с ECH (настоящим или GREASE)
	OwnerUnknown      atomic.Int64 // система не назвала приложение-владельца
	OwnerSkipped      atomic.Int64 // запрос владельца пропущен: слишком много одновременных

	// Обход DPI.
	BypassConns          atomic.Int64 // соединений с обходом
	BypassOK             atomic.Int64 // дошли до ServerHello
	BypassFailed         atomic.Int64 // все попытки неудачны → RST приложению
	BypassAttempts       atomic.Int64 // попыток всего
	BypassReplays        atomic.Int64 // повторов первого пакета в новом соединении
	BypassNA             atomic.Int64 // стратегия не подошла к ClientHello
	BypassConfirmed      atomic.Int64 // стратегия подтверждена данными
	BypassSuspectBan     atomic.Int64 // подозрение на временный бан адреса
	BypassDead           atomic.Int64 // рукопожатие прошло, после запроса данных нет
	QUICFaked            atomic.Int64 // потоков QUIC с UDP-подделкой перед первым пакетом
	QUICFallback         atomic.Int64 // QUIC с подделкой не работал → узлу отказ, откат на TCP
	BypassFallbackGlobal atomic.Int64 // стратегии группы неприменимы → общие без подделки

	// Режим AUTO: переход с обхода на сервер (WireGuard).
	AutoFallbackConns     atomic.Int64 // соединение переведено на сервер внутри себя (незаметно для приложения)
	AutoFallbackOn        atomic.Int64 // группа перешла на сервер для новых соединений
	AutoFallbackOff       atomic.Int64 // обход снова подтверждён → группа снова напрямую
	AutoSpareDials        atomic.Int64 // запасных соединений через сервер открыто заранее
	AutoSpareUsed         atomic.Int64 // из них пригодились при переходе
	KeptOnNetChange       atomic.Int64 // соединений через сервер, переживших смену сети
	AutoFallbackNow       atomic.Int64 // групп через сервер сейчас (показатель, обновляется при чтении)
	AutoNodeOn            atomic.Int64 // узлов, ушедших на сервер с первой неудачи
	AutoNodesNow          atomic.Int64 // узлов через сервер сейчас (показатель)
	AutoSwitchN           atomic.Int64 // переходов внутри соединения с замером времени
	AutoSwitchMsSum       atomic.Int64 // сумма времени переходов (от SYN до соединения через сервер), мс
	AutoRecoverN          atomic.Int64 // эпизодов «неудача → первые данные через сервер»
	AutoRecoverMsSum      atomic.Int64 // сумма времени восстановления, мс
	AutoRecoverMsMax      atomic.Int64 // худшее время восстановления, мс
	AutoHedgeWasted       atomic.Int64 // гонка запускала сервер, но прямой путь успел (медленная сеть)
	AutoHedgeFalse        atomic.Int64 // сервер выиграл гонку, а прямой подключился позже (не блокировка)
	AutoServerDeadPlaces  atomic.Int64 // мест (подсетей узлов), не отдающих данные через сервер
	AutoServerDeadRefused atomic.Int64 // отказов на SYN к таким местам
	AutoRedirects         atomic.Int64 // соединений к тому же имени по адресу из DNS сервера
	AutoBypassHedged      atomic.Int64 // обход не ответил за срок AUTO → соединение через сервер, попытка в фоне
	AutoBypassLateOK      atomic.Int64 // из них обход в фоне всё же дошёл до ответа (медленный)

	// Сторож эпизодов: суд над каждым запросом (всплеском ≥1 КиБ вверх).
	EpJudged          atomic.Int64 // эпизодов с вердиктом
	EpServed          atomic.Int64 // запрос получил данные
	EpD1              atomic.Int64 // D1: сервер не подтверждает запрос, ядро повторяет
	EpD2None          atomic.Int64 // D2-пусто: после запроса ни байта вниз
	EpD2Hdr           atomic.Int64 // D2-заголовки: только мелкие записи, данных нет
	EpD3              atomic.Int64 // D3: зависание посреди записи
	EpLaterKills      atomic.Int64 // обрывов на поздних эпизодах (№2 и дальше)
	EpShadowKills     atomic.Int64 // «убил бы»: вердикт в режиме observe, без обрыва
	EpShadowRight     atomic.Int64 // «убил бы» оказался верным: данных так и не было
	EpShadowWrong     atomic.Int64 // «убил бы» оказался ошибочным: данные потом пришли
	EpHdrShadowRight  atomic.Int64 // тень быстрого D2-заголовки верна: данных так и не было
	EpHdrShadowWrong  atomic.Int64 // тень быстрого D2-заголовки ошибочна: данные потом пришли
	EpSmallSilent     atomic.Int64 // малый всплеск 300–1023 Б, после него ≥2 с тишины вниз
	WatchBackpressure atomic.Int64 // вердикт отложен: приложение не читает (подпор)
	WatchWakeups      atomic.Int64 // пробуждений сторожа (батарея)

	// Onesie по сроку (F2): первый запрос 6–16 КиБ свежего строгого видеосоединения.
	OnesieSeen          atomic.Int64 // кандидатов (соединений)
	OnesieKnown         atomic.Int64 // из них к известному стартовому узлу сети
	OnesieWouldCut      atomic.Int64 // в срок ответ шёл с данными и резать можно (включая обрезанные)
	OnesieCut           atomic.Int64 // обрезано по сроку (режим on)
	OnesieSelfEnd       atomic.Int64 // сервер закончил ответ до срока
	OnesieSpared        atomic.Int64 // по сроку обрезал бы, но нельзя: не старт, повтор после обрыва, размер
	OnesieRepeat        atomic.Int64 // кандидат к узлу, где другой был ближе 10 с (не старт)
	OnesieRetryAfterCut atomic.Int64 // кандидат к узлу ближе 30 с после обрыва на нём (повтор приложения)
	OnesieSaveMsSum     atomic.Int64 // сумма «конец сервером − срок» у «обрезал бы» (конец ≤ 10 с), мс
	OnesieSaveN         atomic.Int64 // число слагаемых OnesieSaveMsSum (среднее = сумма / число)
	OnesieLearned       atomic.Int64 // стартовых узлов запомнено
	// OnesieSparedKill — соединений, где RST по запросу Onesie (№1) заменён тенью
	// (watch.onesieSpare=on): «убил бы, но Onesie не рвём».
	OnesieSparedKill atomic.Int64
	// Исход таких соединений (прямой отсчёт ABBA): данные по Onesie всё же
	// пошли (RST был бы ошибкой) / так и не пошли до конца соединения.
	OnesieSpareServed atomic.Int64
	OnesieSpareSilent atomic.Int64

	// Проба пути при тишине узла видео (тень, watch.pathProbe): один исход на пробу
	// (проба — на эпизод: не больше одной идущей на соединение).
	PathProbeDead           atomic.Int64 // «мёртв»: наши байты не подтверждены, ACK за пробу не было
	PathProbeAliveSilent    atomic.Int64 // «жив, сервер молчит»: ACK (на keepalive или данные) есть, данных нет
	PathProbeNoKeepaliveAck atomic.Int64 // «путь встал, keepalive без ответа»: всё подтверждено, на keepalive ответа нет
	PathProbeAliveData      atomic.Int64 // «жив, данные пошли»: за время пробы сервер прислал данные
	PathProbeNoData         atomic.Int64 // «нет данных»: убит, закрыт, нет TCP_INFO, мало времени
	PathProbeLimited        atomic.Int64 // проба пропущена: общий предел проб за 10 с
	PathProbeBusy           atomic.Int64 // проба пропущена: на соединении ещё идёт проба прежнего эпизода

	// Карантин открытого соединения (watch.liveQuarantine): новый запрос по уже
	// открытому (старше 1 с) строгому видеосоединению к узлу в карантине или
	// подозрении. Верно — ни байта до вердикта D2 / обрыва / закрытия сервером /
	// 10 с; ошибка — ответ начался; неясно — короткий ответ, приложение закрыло или
	// послало новый запрос раньше срока D2, выгрузка.
	LiveQrSeen         atomic.Int64 // кандидатов (карантин и подозрение), строк «карантин-тень»
	LiveQrQuarRight    atomic.Int64 // узел в карантине (хронический): тишина была
	LiveQrQuarWrong    atomic.Int64 // узел в карантине: данные пришли
	LiveQrQuarUnknown  atomic.Int64 // узел в карантине: исход неясен
	LiveQrSuspRight    atomic.Int64 // узел в подозрении: тишина была
	LiveQrSuspWrong    atomic.Int64 // узел в подозрении: данные пришли
	LiveQrSuspUnknown  atomic.Int64 // узел в подозрении: исход неясен
	LiveQrSaveMsSum    atomic.Int64 // сумма ожидания у верных «карантин» (запрос → вердикт/конец), мс
	LiveQrSaveN        atomic.Int64 // число слагаемых LiveQrSaveMsSum
	LiveQrLateData     atomic.Int64 // верные, а данные всё же пришли позже вердикта
	LiveQrReqHealthy   atomic.Int64 // знаменатель: таких запросов к здоровому узлу
	LiveQrReqProbation atomic.Int64 // знаменатель: к узлу на испытании
	LiveQrKilled       atomic.Int64 // режим on: RST на запросе к узлу в карантине (и подозрении — см. LiveQrKilledSusp)
	LiveQrKilledSusp   atomic.Int64 // из LiveQrKilled: RST узлу в подозрении (watch.liveQuarSuspect)
	LiveQrLimited      atomic.Int64 // режим on: RST не дан — предел (раз в 2 с на узел), защита узла, проба, уровень узла в тени

	// Здоровье узлов (точный IP видеоузла в сети).
	NodeStrikes        atomic.Int64 // жёстких событий (D2-пусто, D1, молчаливый обрыв)
	NodeQuarantines    atomic.Int64 // постановок в карантин
	NodeChronic        atomic.Int64 // переходов в хронический отказ
	NodeRefused        atomic.Int64 // отказов на SYN (RST без подключения)
	NodeRefusedChronic atomic.Int64 // из них хроническому узлу
	NodeShadowRefuse   atomic.Int64 // «отказал бы» в режиме observe
	NodeShadowDead     atomic.Int64 // «отказал бы» был верным: соединение умерло
	NodeShadowServed   atomic.Int64 // «отказал бы» был ошибочным: данные пришли
	NodeInsistProbe    atomic.Int64 // приложение настаивает: соединение пропущено как проба
	NodeProbeOK        atomic.Int64 // проба получила данные
	NodeProbeFail      atomic.Int64 // проба умерла
	NodeVeto           atomic.Int64 // в карантин не поставлен: сработала защита
	NodeOverCap        atomic.Int64 // пропуск: лимит отказывающих узлов сети
	NodeBreaker        atomic.Int64 // срабатываний предохранителя сети
	NodeSkipActive     atomic.Int64 // отказа нет: узел недавно отдавал данные
	NodeSwept          atomic.Int64 // оборвано соединений пула к узлу в карантине
	NodeLoaded         atomic.Int64 // записей загружено из файла
	NodeRefusingNow    atomic.Int64 // отказывающих узлов сейчас (значение, не сумма)

	NetworkResets  atomic.Int64 // сколько раз сеть менялась с обрывом соединений
	ResetConns     atomic.Int64 // сколько соединений оборвано из-за смены сети
	HalfCloseIdles atomic.Int64 // закрыто за простой после полузакрытия
}

// Snapshot — все счётчики (каждое поле atomic.Int64 структуры Counters) по
// именам в camelCase: QUICRejected → quicRejected, DNSTypeA → dnsTypeA.
// Строится из самой структуры, поэтому новый счётчик не может «потеряться».
func (c *Counters) Snapshot() map[string]int64 {
	v := reflect.ValueOf(c).Elem()
	t := v.Type()
	out := make(map[string]int64, t.NumField())
	for i := range t.NumField() {
		if a, ok := v.Field(i).Addr().Interface().(*atomic.Int64); ok {
			out[camel(t.Field(i).Name)] = a.Load()
		}
	}
	return out
}

// camel переводит имя поля Go в ключ JSON: заглавная аббревиатура в начале
// становится строчной, кроме последней буквы перед строчной (QUICRejected → quicRejected).
func camel(name string) string {
	r := []rune(name)
	n := 0
	for n < len(r) && unicode.IsUpper(r[n]) {
		n++
	}
	switch {
	case n == 0:
		return name
	case n == 1 || n == len(r):
		n = min(n, len(r))
	case n < len(r) && unicode.IsLower(r[n]):
		n-- // последняя заглавная — начало следующего слова
	}
	for i := 0; i < n; i++ {
		r[i] = unicode.ToLower(r[i])
	}
	return string(r)
}

// DialError учитывает неудачное подключение и возвращает короткую причину для журнала.
func (c *Counters) DialError(err error) string {
	reason := Classify(err)
	switch reason {
	case "timeout":
		c.DialTimeout.Add(1)
	case "refused":
		c.DialRefused.Add(1)
	case "unreachable":
		c.DialUnreachable.Add(1)
	case "protect":
		c.DialProtect.Add(1)
	case "canceled":
		// остановка VPN или смена сети — не ошибка сети
	default:
		c.DialOther.Add(1)
	}
	return reason
}

// Classify сводит ошибку подключения к одной из причин: timeout, refused,
// unreachable, protect, canceled, other.
func Classify(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, ErrProtect):
		return "protect"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	default:
		return "other"
	}
}
