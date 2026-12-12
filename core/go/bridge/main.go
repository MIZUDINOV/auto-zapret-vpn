//go:build linux

// Command bridge собирается в libzvgo.so (-buildmode=c-shared) и даёт C-слою
// JNI (core/src/main/cpp/core_jni.c) функции запуска и остановки ядра.
// Прототипы продублированы в core/src/main/cpp/zvgo.h.
package main

/*
#include <stdlib.h>

typedef int (*zv_protect_fn)(int fd);
typedef void (*zv_log_fn)(int level, const char *msg);

static inline int zv_call_protect(zv_protect_fn f, int fd) { return f ? f(fd) : 0; }
static inline void zv_call_log(zv_log_fn f, int level, const char *msg) { if (f) f(level, msg); }
*/
import "C"

import (
	"encoding/json"
	"runtime/debug"
	"sync"
	"unsafe"

	"dev.zvpn/core/internal/dialer"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/stats"
	"dev.zvpn/core/internal/tunnel"
)

var (
	mu        sync.Mutex
	protectFn C.zv_protect_fn
	current   *tunnel.Tunnel
	counters  = &stats.Counters{}
)

func main() {}

//export zvInit
func zvInit(protect C.zv_protect_fn, log C.zv_log_fn) {
	mu.Lock()
	protectFn = protect
	mu.Unlock()
	logx.SetSink(func(level logx.Level, msg string) {
		cs := C.CString(msg)
		C.zv_call_log(log, C.int(level), cs)
		C.free(unsafe.Pointer(cs))
	})
	// Ядро живёт в процессе приложения рядом с UI: ограничиваем аппетит GC.
	debug.SetMemoryLimit(96 << 20)
}

//export zvSetLogLevel
func zvSetLogLevel(level C.int) { logx.SetLevel(logx.Level(level)) }

func protect(fd int) bool {
	mu.Lock()
	f := protectFn
	mu.Unlock()
	return C.zv_call_protect(f, C.int(fd)) != 0
}

// zvStart запускает туннель на TUN-fd. Возвращает NULL при успехе или текст
// ошибки (освобождает вызывающий через free).
//
//export zvStart
func zvStart(fd C.int, mtu C.int) *C.char {
	mu.Lock()
	defer mu.Unlock()
	if current != nil {
		return C.CString("core already running")
	}
	counters = &stats.Counters{}
	t, err := tunnel.Start(tunnel.Config{
		FD:     int(fd),
		MTU:    uint32(mtu),
		Dialer: dialer.New(protect),
		Stats:  counters,
	})
	if err != nil {
		logx.Errorf("start failed: %v", err)
		return C.CString(err.Error())
	}
	current = t
	return nil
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
}

// zvStats возвращает JSON со счётчиками (освобождает вызывающий через free).
//
//export zvStats
func zvStats() *C.char {
	mu.Lock()
	c := counters
	mu.Unlock()
	b, _ := json.Marshal(c.Snapshot())
	return C.CString(string(b))
}
