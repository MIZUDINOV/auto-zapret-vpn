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
	"encoding/json"
	"fmt"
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
	"dev.zvpn/core/internal/journal"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/nodehealth"
	"dev.zvpn/core/internal/policy"
	"dev.zvpn/core/internal/stats"
	"dev.zvpn/core/internal/tunnel"
)

// Виртуальный DNS внутри подсети TUN (10.111.222.0/30, адрес VPN — .1).
// Должен совпадать с ZVpnService.TUN_DNS.
var dnsAddr = netip.MustParseAddr("10.111.222.2")

var (
	mu        sync.Mutex
	protectFn C.zv_protect_fn
	ownerFn   C.zv_owner_fn
	pol       atomic.Pointer[policy.Engine]
	selector  *bypass.Selector       // подбор и кэш стратегий; живёт дольше сеанса VPN
	nodes     *nodehealth.Store      // здоровье узлов (этап 2); живёт дольше сеанса VPN, как selector
	netKey    atomic.Pointer[string] // ключ текущей сети для кэша стратегий
	jrn       *journal.Journal
	current   *tunnel.Tunnel
	forwarder *dns.Forwarder
	counters  = &stats.Counters{}
)

func main() {}

func cerr(err error) *C.char {
	if err == nil {
		return nil
	}
	return C.CString(err.Error())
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
func zvLog(level C.int, msg *C.char) { logx.Emit(logx.Level(level), "app", C.GoString(msg)) }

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
	var buf [256]C.char
	n := C.zv_call_owner(f, C.int(p), cs, C.int(src.Port()), cd, C.int(dst.Port()), &buf[0], C.int(len(buf)))
	if n <= 0 || int(n) >= len(buf) {
		return ""
	}
	return C.GoStringN(&buf[0], n)
}

// zvStart запускает туннель на TUN-fd; dnsCsv — DNS-серверы текущей сети.
// Возвращает NULL при успехе или текст ошибки (free()).
//
//export zvStart
func zvStart(fd C.int, mtu C.int, dnsCsv *C.char, key *C.char) *C.char {
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		return C.CString("core already running")
	}
	counters = &stats.Counters{}
	d := dialer.New(protect)
	forwarder = dns.NewForwarder(d, counters)
	forwarder.Protected = func(name string) bool {
		e := pol.Load()
		return e != nil && e.Classify(policy.Input{SNI: name}).Known()
	}
	forwarder.SetUpstreams(dns.ParseServers(C.GoString(dnsCsv)))
	setNetKey(C.GoString(key))
	t, err := tunnel.Start(tunnel.Config{
		FD:       int(fd),
		MTU:      uint32(mtu),
		Dialer:   d,
		Stats:    counters,
		DNS:      forwarder,
		DNSAddr:  dnsAddr,
		Policy:   &pol,
		Owner:    owner,
		Selector: selector,
		NetKey:   currentNetKey,
		Nodes:    nodes,
	})
	if err != nil {
		logx.Errorf("ядро не запустилось: %v", err)
		return cerr(err)
	}
	current = t
	return nil
}

// zvNetworkChanged — физическая сеть сменилась: новые DNS-серверы и, если
// reset != 0, обрыв всех соединений, чтобы приложения переподключились
// через новую сеть, а не ждали минутами на мёртвых соединениях.
//
//export zvNetworkChanged
func zvNetworkChanged(dnsCsv *C.char, reset C.int, key *C.char) {
	setNetKey(C.GoString(key))
	mu.Lock()
	t, f, st := current, forwarder, counters
	mu.Unlock()
	if t == nil {
		return
	}
	ups := dns.ParseServers(C.GoString(dnsCsv))
	f.SetUpstreams(ups)
	if reset == 0 {
		logx.Infof("сеть: DNS-серверы → %v", ups)
		return
	}
	n := t.ResetConnections("смена сети")
	st.NetworkResets.Add(1)
	st.ResetConns.Add(int64(n))
	logx.Infof("сеть сменилась: оборвано соединений %d → приложения переподключатся через новую сеть; DNS → %v", n, ups)
}

func setNetKey(k string) {
	if k == "" {
		k = "unknown"
	}
	if old := netKey.Load(); old == nil || *old != k {
		netKey.Store(&k)
		logx.Infof("обход: ключ сети %s — стратегии для неё: свои (подбор или запомненные)", k)
	}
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
	return C.CString(b.String())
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
	if selector != nil {
		selector.Flush()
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
	t := current
	mu.Unlock()
	if t != nil {
		t.PolicyChanged()
		if old != nil {
			all, services := policy.Changes(old.Config(), c)
			switch {
			case all:
				n := t.ResetConnections("смена настроек")
				logx.Infof("режим или маршрут по умолчанию изменились: оборвано соединений %d", n)
			case len(services) > 0:
				n := t.ResetServices(services, "смена настроек сервиса")
				logx.Infof("изменились сервисы %v: оборвано их соединений %d", services, n)
			}
		}
	}
	return nil
}

// zvStats возвращает JSON со счётчиками (free()).
//
//export zvStats
func zvStats() *C.char {
	mu.Lock()
	c := counters
	t := current
	mu.Unlock()
	if t != nil {
		t.SyncNodeStats() // счётчики кэша здоровья узлов — за этот сеанс VPN
	}
	b, _ := json.Marshal(c.Snapshot())
	return C.CString(string(b))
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
	return C.CString(b.String())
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
