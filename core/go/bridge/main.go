//go:build linux

// Command bridge собирается в libzvgo.so (-buildmode=c-shared) и даёт C-слою
// JNI (core/src/main/cpp/core_jni.c) функции ядра.
// Прототипы продублированы в core/src/main/cpp/zvgo.h.
package main

/*
#include <stdlib.h>

typedef int (*zv_protect_fn)(int fd);
typedef void (*zv_log_fn)(int level, const char *src, const char *msg);
typedef int (*zv_owner_fn)(int proto, const char *src, int sport, const char *dst, int dport, char *out, int outlen);

static inline int zv_call_protect(zv_protect_fn f, int fd) { return f ? f(fd) : 0; }
static inline void zv_call_log(zv_log_fn f, int level, const char *src, const char *msg) {
	if (f) f(level, src, msg);
}
static inline int zv_call_owner(zv_owner_fn f, int proto, const char *src, int sport, const char *dst, int dport, char *out, int outlen) {
	return f ? f(proto, src, sport, dst, dport, out, outlen) : 0;
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"dev.zvpn/core/internal/bypass"
	"dev.zvpn/core/internal/dialer"
	"dev.zvpn/core/internal/dns"
	"dev.zvpn/core/internal/jni"
	"dev.zvpn/core/internal/journal"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/nodehealth"
	"dev.zvpn/core/internal/policy"
	"dev.zvpn/core/internal/stats"
	"dev.zvpn/core/internal/tunnel"
	"dev.zvpn/core/internal/wg"
)

// Виртуальный DNS внутри подсети TUN (10.111.222.0/30, адрес VPN — .1).
// Должен совпадать с ZVpnService.TUN_DNS.
var dnsAddr = netip.MustParseAddr("10.111.222.2")

var (
	mu          sync.Mutex
	protectFn   C.zv_protect_fn
	ownerFn     C.zv_owner_fn
	pol         atomic.Pointer[policy.Engine]
	selector    *bypass.Selector       // подбор и кэш стратегий; живёт дольше сеанса VPN
	fallbackMem *tunnel.FallbackMemory // AUTO: память переходов на сервер (autofallback.json)
	hopStore    *tunnel.HopStore       // замеры хопов (TTL подделки) — на весь процесс
	nodes       *nodehealth.Store      // здоровье узлов (этап 2); живёт дольше сеанса VPN, как selector
	netKey      atomic.Pointer[string] // ключ текущей сети для кэша стратегий
	jrn         *journal.Journal
	current     *tunnel.Tunnel
	forwarder   *dns.Forwarder
	counters    = &stats.Counters{}

	// WireGuard. Конфиг живёт дольше сеанса VPN (его присылает приложение),
	// устройство — только пока работает туннель и режим требует сервер.
	wgMu     sync.Mutex // порядок подъёма/замены устройства; не держать вместе с mu
	wgConf   *wg.Config // активный конфиг (под wgMu); nil — сервера нет
	wgText   string     // его текст — чтобы понять, сменился ли сервер
	wgName   string     // имя сервера для журнала и UI
	wgGen    int        // номер конфига; растёт при смене
	wgDevGen int        // номер конфига, с которым поднято устройство
	wgDev    atomic.Pointer[wg.Device]
	wgErr    atomic.Pointer[string] // почему устройство не поднялось (для UI)
)

func main() {}

func cerr(err error) *C.char {
	if err == nil {
		return nil
	}
	return C.CString(jni.ToModified(err.Error()))
}

// zvInit вызывается один раз при загрузке: колбэки и журнал в каталоге dir.
// Возвращает NULL или текст ошибки (free()).
//
// tzOffset — смещение часового пояса телефона в секундах: Go на Android не
// читает системный пояс и иначе писал бы время журнала в UTC.
//
//export zvInit
func zvInit(protect C.zv_protect_fn, log C.zv_log_fn, owner C.zv_owner_fn, dir *C.char, tzOffset C.int) *C.char {
	mu.Lock()
	defer mu.Unlock()
	time.Local = time.FixedZone("local", int(tzOffset))
	protectFn = protect
	ownerFn = owner
	if pol.Load() == nil {
		e, err := policy.New(policy.Default())
		if err != nil {
			return cerr(err)
		}
		pol.Store(e)
	}
	logcat := func(e logx.Entry) {
		cs, cm := C.CString(e.Src), C.CString(e.Msg)
		C.zv_call_log(log, C.int(e.Level), cs, cm)
		C.free(unsafe.Pointer(cs))
		C.free(unsafe.Pointer(cm))
	}
	nodesInfo := ""
	if jrn == nil {
		j, err := journal.Open(C.GoString(dir))
		if err != nil {
			logx.SetSinks(logcat)
			logx.Errorf("журнал не открылся: %v", err)
			return cerr(err)
		}
		jrn = j
		// Запомненные стратегии и здоровье узлов — рядом с журналом:
		// filesDir/strategies.json и filesDir/nodehealth.json.
		files := filepath.Dir(C.GoString(dir))
		selector = bypass.NewSelector(filepath.Join(files, "strategies.json"))
		nodes = nodehealth.New(filepath.Join(files, "nodehealth.json"), nodehealth.DefaultParams(), nodehealth.SystemClock())
		fallbackMem = tunnel.NewFallbackMemory(filepath.Join(files, "autofallback.json"))
		hopStore = tunnel.NewHopStore()
		nodesInfo = nodes.LoadInfo()
	}
	logx.SetSinks(jrn.Write, logcat)
	if nodesInfo != "" {
		logx.Infof("%s", nodesInfo) // итог загрузки nodehealth.json (журнал до SetSinks не пишется)
	}
	// Ядро живёт в процессе приложения рядом с UI: ограничиваем аппетит GC.
	debug.SetMemoryLimit(96 << 20)
	return nil
}

//export zvSetLogLevel
func zvSetLogLevel(level C.int) { logx.SetLevel(logx.Level(level)) }

// zvLog — запись Kotlin-части приложения в общий журнал.
//
//export zvLog
func zvLog(level C.int, msg *C.char) {
	logx.Emit(logx.Level(level), "app", jni.FromModified(C.GoString(msg))) // из GetStringUTFChars
}

func protect(fd int) bool {
	mu.Lock()
	f := protectFn
	mu.Unlock()
	return C.zv_call_protect(f, C.int(fd)) != 0
}

// owner спрашивает у приложения (Android getConnectionOwnerUid), чьё соединение.
func owner(proto policy.Proto, src, dst netip.AddrPort) string {
	mu.Lock()
	f := ownerFn
	mu.Unlock()
	p := 6 // IPPROTO_TCP
	if proto == policy.UDP {
		p = 17
	}
	cs, cd := C.CString(src.Addr().String()), C.CString(dst.Addr().String())
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(cd))
	var buf [1024]C.char // общий UID — несколько пакетов через запятую
	n := C.zv_call_owner(f, C.int(p), cs, C.int(src.Port()), cd, C.int(dst.Port()), &buf[0], C.int(len(buf)))
	if n <= 0 || int(n) >= len(buf) {
		return ""
	}
	s := C.GoStringN(&buf[0], n)
	if int(n) >= len(buf)-1 { // обрезано: последнее имя пакета неполное
		if i := strings.LastIndexByte(s, ','); i > 0 {
			return s[:i]
		}
		return ""
	}
	return s
}

// zvStart запускает туннель на TUN-fd; dnsCsv — DNS-серверы текущей сети.
// Возвращает NULL при успехе или текст ошибки (free()).
//
//export zvStart
func zvStart(fd C.int, mtu C.int, dnsCsv *C.char, key *C.char) *C.char {
	if err := startTunnel(int(fd), uint32(mtu), C.GoString(dnsCsv), C.GoString(key)); err != nil {
		return cerr(err)
	}
	// WireGuard — после mu: сокеты устройства защищаются через protect(), который
	// берёт mu. Ошибка подъёма не мешает VPN: она видна в zvWGStatus.
	mu.Lock()
	t, f := current, forwarder
	mu.Unlock()
	syncWG(t, f)
	return nil
}

func startTunnel(fd int, mtu uint32, dnsCsv, key string) error {
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		return fmt.Errorf("core already running")
	}
	counters = &stats.Counters{}
	d := dialer.New(protect)
	forwarder = dns.NewForwarder(d, counters)
	forwarder.Protected = func(name string) bool {
		e := pol.Load()
		return e != nil && e.Classify(policy.Input{SNI: name}).Known()
	}
	forwarder.SetUpstreams(dns.ParseServers(dnsCsv))
	setNetKey(key)
	t, err := tunnel.Start(tunnel.Config{
		FD:       fd,
		MTU:      mtu,
		Dialer:   d,
		Stats:    counters,
		DNS:      forwarder,
		DNSAddr:  dnsAddr,
		Policy:   &pol,
		Owner:    owner,
		Selector: selector,
		NetKey:   currentNetKey,
		Nodes:    nodes,
		Fallback: fallbackMem,
		Hops:     hopStore,
		WG:       wgOutbound,
	})
	if err != nil {
		logx.Errorf("ядро не запустилось: %v", err)
		return err
	}
	current = t
	return nil
}

// wgOutbound — текущее устройство WireGuard для туннеля (nil — сервера нет).
func wgOutbound() tunnel.Outbound {
	if d := wgDev.Load(); d != nil {
		return d
	}
	return nil
}

// zvNetworkChanged — физическая сеть сменилась: новые DNS-серверы и, если
// reset != 0, обрыв всех соединений, чтобы приложения переподключились
// через новую сеть, а не ждали минутами на мёртвых соединениях.
//
//export zvNetworkChanged
func zvNetworkChanged(dnsCsv *C.char, reset C.int, key *C.char) {
	changed := setNetKey(C.GoString(key))
	mu.Lock()
	t, f, st := current, forwarder, counters
	mu.Unlock()
	if t == nil {
		return
	}
	if changed {
		// ТЗ: при смене сети способ перепроверять — группы, ушедшие на сервер
		// в режиме AUTO, в новой (и при возврате в старую) сети снова с обхода.
		t.RecheckFallback(currentNetKey())
	}
	ups := dns.ParseServers(C.GoString(dnsCsv))
	f.SetUpstreams(ups)
	if reset == 0 {
		logx.Infof("сеть: DNS-серверы → %v", ups)
		return
	}
	// Обрываются только прямые соединения: их путь умер. Соединения через
	// сервер идут внутри туннеля WireGuard (адрес в туннеле тот же), он сам
	// переедет на новую сеть (Rebind ниже) — для приложений без разрыва.
	n, kept := t.ResetDirect("смена сети")
	st.NetworkResets.Add(1)
	st.ResetConns.Add(int64(n))
	logx.Infof("сеть сменилась: оборвано прямых соединений %d (приложения переподключатся через новую сеть), через сервер продолжаются без разрыва %d; DNS → %v", n, kept, ups)
	if len(ups) == 0 {
		return // сети нет: WireGuard обновим, когда она появится
	}
	if d := wgDev.Load(); d != nil {
		d.Rebind() // UDP-сокеты сервера — через новую сеть
	} else {
		syncWG(t, f) // не поднялся раньше (например, не было сети) — ещё попытка
	}
}

// setNetKey — ключ текущей сети; true — сменился.
func setNetKey(k string) bool {
	if k == "" {
		k = "unknown"
	}
	if old := netKey.Load(); old == nil || *old != k {
		netKey.Store(&k)
		logx.Infof("обход: ключ сети %s — стратегии для неё: свои (подбор или запомненные)", k)
		return true
	}
	return false
}

func currentNetKey() string {
	if p := netKey.Load(); p != nil {
		return *p
	}
	return "unknown"
}

// zvForgetStrategies — забыть все подобранные стратегии (кнопка в UI / отладка).
// Здоровье узлов забывается вместе с ними: оно собрано при старых стратегиях.
//
//export zvForgetStrategies
func zvForgetStrategies() {
	if selector != nil {
		selector.Forget()
		logx.Infof("обход: запомненные стратегии сброшены — подбор заново")
	}
	mu.Lock()
	t := current
	mu.Unlock()
	if t != nil {
		t.ForgetFallback("стратегии сброшены")
	}
	zvForgetNodes()
}

// zvForgetNodes — забыть здоровье узлов во всех сетях: карантины, хронические
// уровни и nodehealth.json (отладка, A/B-замеры).
//
//export zvForgetNodes
func zvForgetNodes() {
	if nodes != nil {
		nodes.Forget()
		logx.Infof("узлы: здоровье узлов сброшено — карантинов и хронических нет")
	}
}

// zvHealth возвращает состояние узлов текущей сети для отладки: первая строка —
// сводка, дальше — Store.Dump по строке на узел (free()).
//
//export zvHealth
func zvHealth() *C.char {
	if nodes == nil {
		return C.CString("кэш здоровья узлов не создан")
	}
	k := currentNetKey()
	sus, q, chr := nodes.Counts(k)
	var b strings.Builder
	fmt.Fprintf(&b, "сеть %s: подозрение %d, карантин %d, хронических %d", k, sus, q, chr)
	if d := strings.TrimRight(nodes.Dump(k), "\n"); d != "" {
		b.WriteByte('\n')
		b.WriteString(d)
	}
	return C.CString(jni.ToModified(b.String()))
}

//export zvStop
func zvStop() {
	mu.Lock()
	t := current
	current = nil
	mu.Unlock()
	if t != nil {
		t.Close()
	}
	syncWG(nil, nil) // туннеля нет — устройство WireGuard не нужно
	if selector != nil {
		selector.Flush()
		if fallbackMem != nil {
			if err := fallbackMem.Flush(); err != nil {
				logx.Warnf("AUTO: память переходов не сохранена: %v", err)
			}
		}
	}
	// Flush, а не Close: Store, как и selector, живёт дольше сеанса VPN и нужен
	// следующему zvStart; процесс приложения завершается без отдельного вызова.
	if nodes != nil {
		if err := nodes.Flush(); err != nil {
			logx.Warnf("узлы: nodehealth.json не сохранён: %v", err)
		}
	}
	if jrn != nil {
		jrn.Flush()
	}
}

// zvConfigure применяет правки настроек поверх умолчаний (JSON policy.Overrides).
// wg != 0 — WireGuard настроен. При ошибке остаются прежние настройки, а текст
// ошибки возвращается (free()). Если сменились режим или маршруты сервисов,
// текущие соединения сбрасываются, чтобы пойти по новым правилам.
//
//export zvConfigure
func zvConfigure(overrides *C.char, wg C.int) *C.char {
	c, warn, err := policy.Load([]byte(C.GoString(overrides)), wg != 0, true)
	if err != nil {
		logx.Warnf("настройки не применены: %v — остаются прежние", err)
		return cerr(err)
	}
	e, err := policy.New(c)
	if err != nil {
		logx.Warnf("настройки не применены: %v — остаются прежние", err)
		return cerr(err)
	}
	old := pol.Swap(e)
	for _, w := range warn {
		logx.Warnf("настройки: %s", w)
	}
	logx.Infof("настройки применены: %s", e.Summary())
	mu.Lock()
	t, f := current, forwarder
	mu.Unlock()
	// Режим мог смениться: поднять WireGuard, погасить его или переключить DNS.
	if t != nil {
		syncWG(t, f)
	}
	if t != nil {
		t.PolicyChanged()
		if old != nil {
			all, services := policy.Changes(old.Config(), c)
			switch {
			case all:
				t.ForgetFallback("смена режима или маршрутов")
				n := t.ResetConnections("смена настроек")
				logx.Infof("режим или маршрут по умолчанию изменились: оборвано соединений %d", n)
			case len(services) > 0:
				t.ForgetServices(services, "смена настроек сервисов")
				n := t.ResetServices(services, "смена настроек сервиса")
				logx.Infof("изменились сервисы %v: оборвано их соединений %d", services, n)
			case !maps.Equal(old.Config().DebugFailBypass, c.DebugFailBypass):
				// Замеры A/B: память переходов и открытые соединения прошлого
				// арма не должны влиять на следующий.
				t.ForgetFallback("отладочная поломка обхода изменилась")
				n := t.ResetConnections("смена отладки")
				logx.Infof("отладка: поломка обхода %v, оборвано соединений %d", c.DebugFailBypass, n)
			}
		}
	}
	return nil
}

// zvWGParse проверяет конфиг WireGuard (n байт UTF-8 по адресу buf) и
// возвращает JSON wg.Result: замечания по строкам и сводку без ключей (free()).
// Ничего не запоминает и в журнал не пишет: это проверка перед импортом.
//
//export zvWGParse
func zvWGParse(buf *C.char, n C.int) *C.char {
	b, _ := json.Marshal(wg.Check(C.GoStringN(buf, n)))
	return C.CString(jni.ToModified(string(b)))
}

// zvWGSet задаёт активный конфиг WireGuard (n байт; n == 0 — сервера нет) и его
// имя для журнала (nameLen байт UTF-8: эмодзи в имени не портятся). Если ядро работает и режиму нужен сервер, устройство
// поднимается или заменяется сразу. NULL — успех, иначе текст ошибки (free()).
//
//export zvWGSet
func zvWGSet(buf *C.char, n C.int, name *C.char, nameLen C.int) *C.char {
	text, nm := C.GoStringN(buf, n), C.GoStringN(name, nameLen)
	var cfg *wg.Config
	if text != "" {
		c, issues := wg.Parse(text)
		if c == nil {
			for _, is := range issues {
				if is.Severity == wg.SevError {
					return C.CString(jni.ToModified(fmt.Sprintf("конфиг «%s» не принят: строка %d: %s", nm, is.Line, is.Msg)))
				}
			}
			return C.CString("конфиг не принят")
		}
		cfg = c
	}
	wgMu.Lock()
	if text != wgText {
		wgGen++
	}
	wgConf, wgText, wgName = cfg, text, nm
	wgMu.Unlock()

	mu.Lock()
	t, f := current, forwarder
	mu.Unlock()
	if t == nil {
		return nil // поднимется при zvStart
	}
	if err := syncWG(t, f); err != nil {
		return C.CString(jni.ToModified(err.Error()))
	}
	return nil
}

// syncWG приводит устройство WireGuard в соответствие с туннелем, режимом и
// конфигом: поднимает, заменяет (сменился сервер), гасит (режим DIRECT, нет
// сервера, нет туннеля) и включает DNS через сервер в режиме WIREGUARD.
// Звать без mu: подъём защищает сокеты через protect(), а тот берёт mu.
func syncWG(t *tunnel.Tunnel, f *dns.Forwarder) error {
	wgMu.Lock()
	defer wgMu.Unlock()
	mode := policy.ModeDirect
	if e := pol.Load(); e != nil {
		mode = e.Config().Mode
	}
	dev := wgDev.Load()
	if t == nil || f == nil || wgConf == nil || mode == policy.ModeDirect {
		wgErr.Store(nil)
		if f != nil {
			f.SetVia(nil)
			f.SetServerVia(nil, nil)
		}
		if dev != nil {
			wgDev.Store(nil)
			dev.Close()
		}
		return nil
	}
	if dev == nil || wgDevGen != wgGen {
		if dev != nil {
			// Прежний сервер больше не нужен — закрываем до подъёма нового: оба
			// конфига могут занимать один ListenPort. Его соединения переподключатся.
			wgDev.Store(nil)
			dev.Close()
			n := t.ResetServer("смена сервера WireGuard")
			logx.Infof("WireGuard: сервер сменился → оборвано соединений через прежний %d", n)
		}
		d, err := wg.Start(wgConf, wgName, protect, f.LookupIP)
		if err != nil {
			msg := err.Error()
			wgErr.Store(&msg)
			logx.Errorf("WireGuard: «%s» не поднят: %v — соединения через сервер не откроются", wgName, err)
			setVia(t, f, mode, nil)
			return err
		}
		// Пока поднимали (DNS адреса сервера — до секунд), туннель могли остановить.
		mu.Lock()
		alive := current == t
		mu.Unlock()
		if !alive {
			d.Close()
			return nil
		}
		wgErr.Store(nil)
		wgDev.Store(d)
		wgDevGen = wgGen
		dev = d
	}
	setVia(t, f, mode, dev)
	return nil
}

// setVia — DNS приложений в режиме WIREGUARD идёт только через сервер. Если
// устройства нет (не поднялось), запросы сразу получают отказ, а не уходят
// провайдеру: иначе DNS утекал бы мимо сервера. В AUTO DNS — как в обходе.
func setVia(t *tunnel.Tunnel, f *dns.Forwarder, mode policy.Mode, dev *wg.Device) {
	// AUTO: имена, трафик к которым идёт через сервер, — и DNS через сервер.
	if mode == policy.ModeAuto && dev != nil && t != nil {
		f.SetServerVia(&dns.Via{NoAAAA: !dev.HasIPv6(), Servers: wgDNS(wgConf), DialUDP: dev.DialUDP, DialTCP: dev.DialTCP}, t.ServerRoutedName)
	} else {
		f.SetServerVia(nil, nil)
	}
	switch {
	case mode != policy.ModeWireGuard:
		f.SetVia(nil)
	case dev == nil:
		down := func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errWGDown }
		f.SetVia(&dns.Via{Servers: wgDNS(wgConf), DialUDP: down, DialTCP: down})
	default:
		f.SetVia(&dns.Via{NoAAAA: !dev.HasIPv6(), Servers: wgDNS(wgConf), DialUDP: dev.DialUDP, DialTCP: dev.DialTCP})
	}
}

var errWGDown = errors.New("WireGuard не поднят")

// wgDNS — DNS-серверы для режима WIREGUARD: из конфига, иначе общедоступные
// (DNS сети обычно — адрес роутера, через сервер он недоступен).
func wgDNS(c *wg.Config) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range c.DNS {
		out = append(out, netip.AddrPortFrom(a, 53))
	}
	if len(out) == 0 {
		out = []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("8.8.8.8:53")}
	}
	return out
}

// zvWGStatus — JSON wg.Status для UI или пустая строка, если WireGuard не
// поднят и ошибок нет (free()).
//
//export zvWGStatus
func zvWGStatus() *C.char {
	var st wg.Status
	if d := wgDev.Load(); d != nil {
		st = d.Status()
	} else if e := wgErr.Load(); e != nil {
		wgMu.Lock()
		st = wg.Status{Server: wgName, HandshakeAgeSec: -1, Error: *e}
		wgMu.Unlock()
	} else {
		return C.CString("")
	}
	b, _ := json.Marshal(st)
	return C.CString(jni.ToModified(string(b)))
}

// zvStats возвращает JSON со счётчиками (free()).
//
//export zvStats
func zvStats() *C.char {
	mu.Lock()
	c := counters
	t := current
	mu.Unlock()
	out := map[string]any{}
	if t != nil {
		t.SyncNodeStats()     // счётчики кэша здоровья узлов — за этот сеанс VPN
		t.SyncFallbackStats() // AUTO: сколько групп сейчас через сервер
		// «Обход»: группы, у которых обход в этой сети не работает (ошибка на экране).
		if down := t.BypassDown(); len(down) > 0 {
			out["bypassDown"] = down
		}
	}
	for k, v := range c.Snapshot() {
		out[k] = v
	}
	b, _ := json.Marshal(out)
	return C.CString(jni.ToModified(string(b)))
}

// zvJournal возвращает записи журнала с номером больше since (не больше max),
// по одной на строку: «seq\tunixMillis\tlevel\tsrc\tmsg» (free()).
//
//export zvJournal
func zvJournal(since C.ulonglong, max C.int) *C.char {
	mu.Lock()
	j := jrn
	mu.Unlock()
	if j == nil {
		return C.CString("")
	}
	var b strings.Builder
	for _, e := range j.Since(uint64(since), int(max)) {
		fmt.Fprintf(&b, "%d\t%d\t%d\t%s\t%s\n", e.Seq, e.Time.UnixMilli(), e.Level, e.Src, e.Msg)
	}
	return C.CString(jni.ToModified(b.String()))
}

// zvJournalFiles сбрасывает буфер на диск и возвращает пути файлов журнала
// от старого к новому, через перевод строки (free()).
//
//export zvJournalFiles
func zvJournalFiles() *C.char {
	mu.Lock()
	j := jrn
	mu.Unlock()
	if j == nil {
		return C.CString("")
	}
	j.Flush()
	return C.CString(strings.Join(j.Files(), "\n"))
}
