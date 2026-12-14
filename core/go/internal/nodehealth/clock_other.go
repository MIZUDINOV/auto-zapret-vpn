//go:build !linux

package nodehealth

// bootNow — вне Linux BOOTTIME нет: монотонное время от старта (для тестов на Windows).
func bootNow() int64 { return monoNow() }
