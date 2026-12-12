//go:build linux

// Command bridge собирается в libzvgo.so (-buildmode=c-shared) и даёт C-слою
// JNI (core/src/main/cpp/core_jni.c) функции ядра.
// Прототипы продублированы в core/src/main/cpp/zvgo.h.
package main

/*
#include <stdlib.h>

typedef int (*zv_protect_fn)(int fd);
typedef void (*zv_log_fn)(int level, const char *src, const char *msg);

static inline int zv_call_protect(zv_protect_fn f, int fd) { return f ? f(fd) : 0; }
static inline void zv_call_log(zv_log_fn f, int level, const char *src, const char *msg) {
	if (f) f(level, src, msg);
}
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unsafe"

	"dev.zvpn/core/internal/dialer"
	"dev.zvpn/core/internal/dns"
	"dev.zvpn/core/internal/journal"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/stats"
	"dev.zvpn/core/internal/tunnel"
)

// Виртуальный DNS внутри подсети TUN (10.111.222.0/30, адрес VPN — .1).
// Должен совпадать с ZVpnService.TUN_DNS.
var dnsAddr = netip.MustParseAddr("10.111.222.2")

var (
	mu        sync.Mutex
	protectFn C.zv_protect_fn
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
func zvInit(protect C.zv_protect_fn, log C.zv_log_fn, dir *C.char, tzOffset C.int) *C.char {
	mu.Lock()
	defer mu.Unlock()
	time.Local = time.FixedZone("local", int(tzOffset))
	protectFn = protect
	logcat := func(e logx.Entry) {
		cs, cm := C.CString(e.Src), C.CString(e.Msg)
		C.zv_call_log(log, C.int(e.Level), cs, cm)
		C.free(unsafe.Pointer(cs))
		C.free(unsafe.Pointer(cm))
	}
	if jrn == nil {
		j, err := journal.Open(C.GoString(dir))
		if err != nil {
			logx.SetSinks(logcat)
			logx.Errorf("журнал не открылся: %v", err)
			return cerr(err)
		}
		jrn = j
	}
	logx.SetSinks(jrn.Write, logcat)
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

// zvStart запускает туннель на TUN-fd; dnsCsv — DNS-серверы текущей сети.
// Возвращает NULL при успехе или текст ошибки (free()).
//
//export zvStart
func zvStart(fd C.int, mtu C.int, dnsCsv *C.char) *C.char {
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		return C.CString("core already running")
	}
	counters = &stats.Counters{}
	d := dialer.New(protect)
	forwarder = dns.NewForwarder(d, counters)
	forwarder.SetUpstreams(dns.ParseServers(C.GoString(dnsCsv)))
	t, err := tunnel.Start(tunnel.Config{
		FD:      int(fd),
		MTU:     uint32(mtu),
		Dialer:  d,
		Stats:   counters,
		DNS:     forwarder,
		DNSAddr: dnsAddr,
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
func zvNetworkChanged(dnsCsv *C.char, reset C.int) {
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

//export zvStop
func zvStop() {
	mu.Lock()
	t := current
	current = nil
	mu.Unlock()
	if t != nil {
		t.Close()
	}
	if jrn != nil {
		jrn.Flush()
	}
}

// zvStats возвращает JSON со счётчиками (free()).
//
//export zvStats
func zvStats() *C.char {
	mu.Lock()
	c := counters
	mu.Unlock()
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
