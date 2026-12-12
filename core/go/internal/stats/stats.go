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
	// Весь трафик приложений: Up — приложение → интернет, Down — обратно.
	BytesUp   atomic.Int64
	BytesDown atomic.Int64
	// По маршрутам (ТЗ: «статистика трафика напрямую и через сервер»).
	DirectUp   atomic.Int64
	DirectDown atomic.Int64
	ServerUp   atomic.Int64 // WireGuard — появится на этапе WireGuard
	ServerDown atomic.Int64

	TCPActive atomic.Int64
	TCPTotal  atomic.Int64
	UDPActive atomic.Int64
	UDPTotal  atomic.Int64

	DialTimeout     atomic.Int64
	DialRefused     atomic.Int64
	DialUnreachable atomic.Int64
	DialProtect     atomic.Int64
	DialOther       atomic.Int64

	// Приложение бросило соединение, пока ядро подключалось к серверу
	// (обычно проиграло гонку адресов IPv4/IPv6) — это не ошибка.
	AppAbandoned atomic.Int64

	DNSQueries  atomic.Int64
	DNSFailures atomic.Int64

	NetworkResets  atomic.Int64 // сколько раз сеть менялась с обрывом соединений
	ResetConns     atomic.Int64 // сколько соединений оборвано из-за смены сети
	HalfCloseIdles atomic.Int64 // закрыто за простой после полузакрытия
}

type Snapshot struct {
	BytesUp         int64 `json:"bytesUp"`
	BytesDown       int64 `json:"bytesDown"`
	DirectUp        int64 `json:"directUp"`
	DirectDown      int64 `json:"directDown"`
	ServerUp        int64 `json:"serverUp"`
	ServerDown      int64 `json:"serverDown"`
	TCPActive       int64 `json:"tcpActive"`
	TCPTotal        int64 `json:"tcpTotal"`
	UDPActive       int64 `json:"udpActive"`
	UDPTotal        int64 `json:"udpTotal"`
	DialTimeout     int64 `json:"dialTimeout"`
	DialRefused     int64 `json:"dialRefused"`
	DialUnreachable int64 `json:"dialUnreachable"`
	DialProtect     int64 `json:"dialProtect"`
	DialOther       int64 `json:"dialOther"`
	AppAbandoned    int64 `json:"appAbandoned"`
	DNSQueries      int64 `json:"dnsQueries"`
	DNSFailures     int64 `json:"dnsFailures"`
	NetworkResets   int64 `json:"networkResets"`
	ResetConns      int64 `json:"resetConns"`
	HalfCloseIdles  int64 `json:"halfCloseIdles"`
}

func (c *Counters) Snapshot() Snapshot {
	return Snapshot{
		BytesUp:         c.BytesUp.Load(),
		BytesDown:       c.BytesDown.Load(),
		DirectUp:        c.DirectUp.Load(),
		DirectDown:      c.DirectDown.Load(),
		ServerUp:        c.ServerUp.Load(),
		ServerDown:      c.ServerDown.Load(),
		TCPActive:       c.TCPActive.Load(),
		TCPTotal:        c.TCPTotal.Load(),
		UDPActive:       c.UDPActive.Load(),
		UDPTotal:        c.UDPTotal.Load(),
		DialTimeout:     c.DialTimeout.Load(),
		DialRefused:     c.DialRefused.Load(),
		DialUnreachable: c.DialUnreachable.Load(),
		DialProtect:     c.DialProtect.Load(),
		DialOther:       c.DialOther.Load(),
		AppAbandoned:    c.AppAbandoned.Load(),
		DNSQueries:      c.DNSQueries.Load(),
		DNSFailures:     c.DNSFailures.Load(),
		NetworkResets:   c.NetworkResets.Load(),
		ResetConns:      c.ResetConns.Load(),
		HalfCloseIdles:  c.HalfCloseIdles.Load(),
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
	case "canceled":
		// остановка VPN или смена сети — не ошибка сети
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
