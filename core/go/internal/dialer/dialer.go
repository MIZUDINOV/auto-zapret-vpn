// Package dialer открывает исходящие соединения ядра мимо нашего же VPN.
//
// Каждый сокет до connect() передаётся в VpnService.protect(): иначе система
// отправила бы его обратно в TUN и получилась бы петля.
package dialer

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"

	"dev.zvpn/core/internal/stats"
)

// Protector вызывает VpnService.protect(fd). Возвращает false при отказе.
type Protector func(fd int) bool

type Dialer struct {
	d net.Dialer
}

const connectTimeout = 10 * time.Second

func New(protect Protector) *Dialer {
	control := func(_, _ string, c syscall.RawConn) error {
		ok := false
		if err := c.Control(func(fd uintptr) { ok = protect(int(fd)) }); err != nil {
			return err
		}
		if !ok {
			return stats.ErrProtect
		}
		return nil
	}
	return &Dialer{d: net.Dialer{
		Timeout:   connectTimeout,
		Control:   control,
		KeepAlive: 30 * time.Second,
	}}
}

func network(base string, a netip.AddrPort) string {
	if a.Addr().Is4() {
		return base + "4"
	}
	return base + "6"
}

// DialTCP открывает TCP-соединение напрямую через текущую сеть телефона.
func (d *Dialer) DialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	return d.d.DialContext(ctx, network("tcp", dst), dst.String())
}

// DialUDP открывает «подключённый» UDP-сокет к dst.
func (d *Dialer) DialUDP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	return d.d.DialContext(ctx, network("udp", dst), dst.String())
}
