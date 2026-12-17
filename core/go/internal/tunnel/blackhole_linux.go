//go:build linux

package tunnel

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// blackhole — отладка: фильтр сокета (SO_ATTACH_FILTER) отбрасывает все
// входящие пакеты соединения до TCP — для ядра это как DPI, выкидывающий
// ответы узла: нет данных, нет подтверждений, растут повторы. Исходящее не
// трогается.
func blackhole(c net.Conn) error {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return errors.New("не сокет")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	drop := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: 0}}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
			&unix.SockFprog{Len: uint16(len(drop)), Filter: &drop[0]})
	}); err != nil {
		return err
	}
	return serr
}
