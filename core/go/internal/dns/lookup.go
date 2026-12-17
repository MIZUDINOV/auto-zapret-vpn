package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// LookupIP узнаёт адреса имени через DNS текущей сети (с той же подстраховкой,
// что и запросы приложений). Нужен ядру для себя — адрес сервера WireGuard из
// Endpoint: системного резолвера у Go на Android нет (нет /etc/resolv.conf).
// IPv4-адреса — первыми: через IPv4 сервер доступен почти в любой сети.
func (f *Forwarder) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.lookup(ctx, host, func(q []byte) ([]byte, error) {
		return f.exchange(ctx, q, false) // адрес сервера WireGuard через сам сервер не узнать
	})
}

// LookupIPServer — адреса имени по DNS сервера WireGuard (режим AUTO: адрес
// от DNS провайдера оказался его встроенным кэш-узлом, через сервер
// недоступным). Без пути через сервер — ошибка.
func (f *Forwarder) LookupIPServer(ctx context.Context, host string) ([]netip.Addr, error) {
	v := f.serverVia.Load()
	if v == nil {
		v = f.via.Load()
	}
	if v == nil {
		return nil, ErrNoUpstream
	}
	return f.lookup(ctx, host, func(q []byte) ([]byte, error) { return f.exchangeVia(ctx, v, q) })
}

func (f *Forwarder) lookup(ctx context.Context, host string, exchange func(q []byte) ([]byte, error)) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, fmt.Errorf("имя %q: %w", host, err)
	}
	var v4, v6 []netip.Addr
	var lastErr error
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		q, err := buildQuery(name, typ)
		if err != nil {
			return nil, err
		}
		resp, err := exchange(q)
		if err != nil {
			lastErr = err
			continue
		}
		a4, a6, err := answers(resp)
		if err != nil {
			lastErr = err
			continue
		}
		v4 = append(v4, a4...)
		v6 = append(v6, a6...)
		if typ == dnsmessage.TypeA && len(v4) > 0 {
			break // IPv4 есть — AAAA не ждём
		}
	}
	if out := append(v4, v6...); len(out) > 0 {
		return out, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("у имени %s нет адресов", host)
}

func buildQuery(name dnsmessage.Name, typ dnsmessage.Type) ([]byte, error) {
	var id [2]byte
	rand.Read(id[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	return b.Finish()
}

// answers — A и AAAA из ответа; RCode, отличный от успеха, — ошибка.
func answers(resp []byte) (v4, v6 []netip.Addr, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil, nil, err
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return nil, nil, fmt.Errorf("DNS ответил %v", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, nil, err
	}
	for {
		rh, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			return v4, v6, nil
		}
		if err != nil {
			return v4, v6, err
		}
		switch rh.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return v4, v6, err
			}
			v4 = append(v4, netip.AddrFrom4(r.A))
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return v4, v6, err
			}
			v6 = append(v6, netip.AddrFrom16(r.AAAA).Unmap())
		default:
			if err := p.SkipAnswer(); err != nil {
				return v4, v6, err
			}
		}
	}
}
