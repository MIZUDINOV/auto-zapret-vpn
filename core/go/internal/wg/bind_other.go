//go:build !android

package wg

import "github.com/amnezia-vpn/amneziawg-go/v3/conn"

// protectSockets вне Android не нужен: VPN-петли нет (тесты на компьютере).
func protectSockets(*conn.StdNetBind, Protector) error { return nil }
