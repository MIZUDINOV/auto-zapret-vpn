//go:build !linux

package desync

import (
	"errors"
	"net"
)

// NewSock на не-Linux (сборка тестов на ПК): обход работает только на Android/Linux.
func NewSock(c net.Conn) (Sock, error) { return nil, errors.New("desync: только Linux/Android") }
