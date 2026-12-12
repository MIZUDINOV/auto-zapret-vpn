// Package logx — журнал ядра «причина → следствие».
//
// Правило проекта: в журнал не попадают содержимое трафика, ключи WireGuard,
// пароли и токены. Пишем только адреса, имена сайтов, порты, протокол,
// длительность, объём и причину ошибки.
package logx

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Level int32

const (
	Debug Level = iota
	Info
	Warn
	Error
)

func (l Level) Letter() string {
	switch l {
	case Debug:
		return "D"
	case Info:
		return "I"
	case Warn:
		return "W"
	default:
		return "E"
	}
}

// Entry — одна запись журнала. Seq назначает журнал (internal/journal).
type Entry struct {
	Seq   uint64
	Time  time.Time
	Level Level
	Src   string // "core" — ядро, "app" — Kotlin-часть приложения
	Msg   string
}

// Sink получает каждую запись не ниже текущего уровня.
type Sink func(e Entry)

var (
	sinks    atomic.Pointer[[]Sink]
	minLevel atomic.Int32
)

func init() {
	SetSinks(func(e Entry) { log.Printf("%s %s %s", e.Level.Letter(), e.Src, e.Msg) })
	minLevel.Store(int32(Info))
}

func SetSinks(s ...Sink)    { sinks.Store(&s) }
func SetLevel(l Level)      { minLevel.Store(int32(l)) }
func Enabled(l Level) bool  { return int32(l) >= minLevel.Load() }
func CurrentLevel() Level   { return Level(minLevel.Load()) }

// Emit пишет запись от источника src (используется и для сообщений Kotlin-части).
func Emit(l Level, src, msg string) {
	if !Enabled(l) {
		return
	}
	e := Entry{Time: time.Now(), Level: l, Src: src, Msg: sanitize(msg)}
	for _, s := range *sinks.Load() {
		s(e)
	}
}

// Одна запись — одна строка: переводы строк и табуляции заменяем пробелами.
func sanitize(s string) string {
	if strings.ContainsAny(s, "\n\r\t") {
		s = strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(s)
	}
	return s
}

func logf(l Level, format string, args ...any) {
	if !Enabled(l) {
		return
	}
	Emit(l, "core", fmt.Sprintf(format, args...))
}

func Debugf(format string, args ...any) { logf(Debug, format, args...) }
func Infof(format string, args ...any)  { logf(Info, format, args...) }
func Warnf(format string, args ...any)  { logf(Warn, format, args...) }
func Errorf(format string, args ...any) { logf(Error, format, args...) }

// Антиспам: одинаковые события (по ключу) пишем не чаще раза в интервал,
// а число пропущенных добавляем к следующей записи.
type limited struct {
	last       time.Time
	suppressed int
}

var (
	limMu sync.Mutex
	lim   = map[string]*limited{}
)

const maxLimitedKeys = 2048

// Every пишет запись не чаще раза в every для одного key.
func Every(key string, every time.Duration, l Level, format string, args ...any) {
	if !Enabled(l) {
		return
	}
	now := time.Now()
	limMu.Lock()
	st := lim[key]
	if st == nil {
		if len(lim) >= maxLimitedKeys {
			lim = map[string]*limited{}
		}
		st = &limited{}
		lim[key] = st
	}
	if !st.last.IsZero() && now.Sub(st.last) < every {
		st.suppressed++
		limMu.Unlock()
		return
	}
	suppressed := st.suppressed
	st.last, st.suppressed = now, 0
	limMu.Unlock()

	msg := fmt.Sprintf(format, args...)
	if suppressed > 0 {
		msg += fmt.Sprintf(" (+%d таких же за %s)", suppressed, every)
	}
	Emit(l, "core", msg)
}

// ResetLimits сбрасывает антиспам (для тестов).
func ResetLimits() {
	limMu.Lock()
	lim = map[string]*limited{}
	limMu.Unlock()
}

// Recover — для defer в горутинах соединений: паника в одном соединении
// не должна ронять процесс вместе с VPN.
func Recover(where string) {
	if r := recover(); r != nil {
		Errorf("panic в %s: %v", where, r)
	}
}
