// Package logx — журнал ядра «причина → следствие».
//
// Правило проекта: в журнал не попадают содержимое трафика, ключи WireGuard,
// пароли и токены. Пишем только адреса, порты, протокол, длительность, объём
// и причину ошибки.
package logx

import (
	"fmt"
	"log"
	"sync/atomic"
)

type Level int32

const (
	Debug Level = iota
	Info
	Warn
	Error
)

// Sink получает уже отформатированную строку. На Android это __android_log_print.
type Sink func(level Level, msg string)

var (
	sink     atomic.Pointer[Sink]
	minLevel atomic.Int32
)

func init() {
	var s Sink = func(level Level, msg string) { log.Printf("[%d] %s", level, msg) }
	sink.Store(&s)
	minLevel.Store(int32(Info))
}

func SetSink(s Sink)       { sink.Store(&s) }
func SetLevel(l Level)     { minLevel.Store(int32(l)) }
func Enabled(l Level) bool { return int32(l) >= minLevel.Load() }

func logf(l Level, format string, args ...any) {
	if !Enabled(l) {
		return
	}
	(*sink.Load())(l, fmt.Sprintf(format, args...))
}

func Debugf(format string, args ...any) { logf(Debug, format, args...) }
func Infof(format string, args ...any)  { logf(Info, format, args...) }
func Warnf(format string, args ...any)  { logf(Warn, format, args...) }
func Errorf(format string, args ...any) { logf(Error, format, args...) }
