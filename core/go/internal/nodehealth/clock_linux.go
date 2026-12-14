//go:build linux

package nodehealth

import "golang.org/x/sys/unix"

// bootNow — CLOCK_BOOTTIME: идёт во время сна Android и не зависит от
// перевода стенных часов.
func bootNow() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return monoNow()
	}
	return ts.Nano()
}
