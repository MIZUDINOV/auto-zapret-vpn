package wg

import (
	"errors"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// Protector — VpnService.protect(fd): сокет идёт мимо нашего же VPN.
type Protector func(fd int) bool

// errProtect — система не дала вывести сокет WireGuard из VPN.
var errProtect = errors.New("VpnService.protect отказал для сокета WireGuard")

// protectedBind — обычный UDP-транспорт wireguard-go, у которого каждый
// открытый сокет сразу передаётся в protect. Без этого пакеты к серверу
// система вернула бы в наш же TUN — петля. Open зовётся и при старте, и при
// каждом BindUpdate (смена сети), поэтому новые сокеты тоже защищены.
type protectedBind struct {
	*conn.StdNetBind
	protect Protector
}

func newProtectedBind(protect Protector) *protectedBind {
	return &protectedBind{StdNetBind: conn.NewStdNetBind().(*conn.StdNetBind), protect: protect}
}

func (b *protectedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.StdNetBind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	if b.protect != nil {
		if err := protectSockets(b.StdNetBind, b.protect); err != nil {
			b.StdNetBind.Close()
			return nil, 0, err
		}
	}
	return fns, actual, nil
}
