// Package stats — счётчики ядра для UI и журнала.
package stats

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
)

// ErrProtect — VpnService.protect() отказал: такой сокет ушёл бы обратно в наш VPN.
var ErrProtect = errors.New("protect() failed")

type Counters struct {
	BytesUp   atomic.Int64 // приложение → интернет
	BytesDown atomic.Int64 // интернет → приложение

	TCPActive atomic.Int64
	TCPTotal  atomic.Int64
	UDPActive atomic.Int64
	UDPTotal  atomic.Int64

	DialTimeout     atomic.Int64
	DialRefused     atomic.Int64
	DialUnreachable atomic.Int64
	DialProtect     atomic.Int64
	DialOther       atomic.Int64
}

type Snapshot struct {
	BytesUp         int64 `json:"bytesUp"`
	BytesDown       int64 `json:"bytesDown"`
	TCPActive       int64 `json:"tcpActive"`
	TCPTotal        int64 `json:"tcpTotal"`
	UDPActive       int64 `json:"udpActive"`
	UDPTotal        int64 `json:"udpTotal"`
	DialTimeout     int64 `json:"dialTimeout"`
	DialRefused     int64 `json:"dialRefused"`
	DialUnreachable int64 `json:"dialUnreachable"`
	DialProtect     int64 `json:"dialProtect"`
	DialOther       int64 `json:"dialOther"`
}

func (c *Counters) Snapshot() Snapshot {
	return Snapshot{
		BytesUp:         c.BytesUp.Load(),
		BytesDown:       c.BytesDown.Load(),
		TCPActive:       c.TCPActive.Load(),
		TCPTotal:        c.TCPTotal.Load(),
		UDPActive:       c.UDPActive.Load(),
		UDPTotal:        c.UDPTotal.Load(),
		DialTimeout:     c.DialTimeout.Load(),
		DialRefused:     c.DialRefused.Load(),
		DialUnreachable: c.DialUnreachable.Load(),
		DialProtect:     c.DialProtect.Load(),
		DialOther:       c.DialOther.Load(),
	}
}

// DialError учитывает неудачное подключение и возвращает короткую причину для журнала.
func (c *Counters) DialError(err error) string {
	reason := Classify(err)
	switch reason {
	case "timeout":
		c.DialTimeout.Add(1)
	case "refused":
		c.DialRefused.Add(1)
	case "unreachable":
		c.DialUnreachable.Add(1)
	case "protect":
		c.DialProtect.Add(1)
	default:
		c.DialOther.Add(1)
	}
	return reason
}

// Classify сводит ошибку подключения к одной из причин: timeout, refused,
// unreachable, protect, canceled, other.
func Classify(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, ErrProtect):
		return "protect"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	default:
		return "other"
	}
}
