//go:build linux

package dialer

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// DialTCPTTL — пробное подключение с заданным TTL (hop limit) пакетов: для
// замера числа хопов до сервера. Если TTL кончится по дороге, роутер ответит
// ICMP Time Exceeded и подключение сразу упадёт с EHOSTUNREACH.
func (d *Dialer) DialTCPTTL(ctx context.Context, dst netip.AddrPort, ttl int) (net.Conn, error) {
	nd := d.d
	nd.KeepAlive = -1
	protect := d.d.Control
	nd.Control = func(network, addr string, c syscall.RawConn) error {
		if err := protect(network, addr, c); err != nil {
			return err
		}
		var serr error
		err := c.Control(func(fd uintptr) {
			if dst.Addr().Is4() {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
			} else {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
	return nd.DialContext(ctx, network("tcp", dst), dst.String())
}
