package nodehealth

import "time"

// Clock — часы кэша. Now — монотонные наносекунды, идущие и во время сна
// (CLOCK_BOOTTIME на Linux/Android); Wall — стенное время, только для файла.
type Clock interface {
	Now() int64
	Wall() time.Time
}

// SystemClock — системные часы: BOOTTIME на Linux, иначе монотонные от старта.
func SystemClock() Clock { return sysClock{} }

type sysClock struct{}

func (sysClock) Now() int64      { return bootNow() }
func (sysClock) Wall() time.Time { return time.Now() }

var monoStart = time.Now()

// monoNow — монотонное время от старта процесса (во сне может стоять).
func monoNow() int64 { return int64(time.Since(monoStart)) }
