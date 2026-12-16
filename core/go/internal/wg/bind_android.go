//go:build android

package wg

import "github.com/amnezia-vpn/amneziawg-go/v3/conn"

// protectSockets защищает IPv4- и IPv6-сокет транспорта (как wireguard-android).
// Сокета семейства может не быть (нет IPv6) — тогда и защищать нечего.
func protectSockets(b *conn.StdNetBind, protect Protector) error {
	ok := false
	for _, peek := range []func() (int, error){b.PeekLookAtSocketFd4, b.PeekLookAtSocketFd6} {
		fd, err := peek()
		if err != nil || fd < 0 {
			continue
		}
		if !protect(fd) {
			return errProtect
		}
		ok = true
	}
	if !ok {
		return errProtect
	}
	return nil
}
