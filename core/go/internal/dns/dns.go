// Package dns — DNS-сервер ядра на виртуальном адресе внутри VPN.
//
// Android отправляет все DNS-запросы на этот адрес, а ядро пересылает их в DNS
// текущей физической сети. Так DNS продолжает работать после смены сети
// (Wi-Fi ↔ мобильная) без пересоздания VPN, а ядро узнаёт, какой IP какому
// сайту принадлежит (для журнала, а позже — для выбора маршрута по сервису).
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"dev.zvpn/core/internal/dialer"
	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/stats"
)

const (
	tryTimeout   = 2 * time.Second // ожидание ответа одного сервера
	totalTimeout = 5 * time.Second // на весь запрос
	maxMsg       = 64 << 10
)

var ErrNoUpstream = errors.New("no DNS servers")

type Forwarder struct {
	dial  *dialer.Dialer
	st    *stats.Counters
	ups   atomic.Pointer[[]netip.AddrPort]
	pref  atomic.Int32 // индекс сервера, ответившего последним
	names *Names
}

func NewForwarder(d *dialer.Dialer, st *stats.Counters) *Forwarder {
	f := &Forwarder{dial: d, st: st, names: NewNames(4096)}
	f.ups.Store(&[]netip.AddrPort{})
	return f
}

func (f *Forwarder) Names() *Names { return f.names }

// ParseServers разбирает «192.168.88.1,2001:db8::1» в адреса с портом 53.
func ParseServers(csv string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range strings.Split(csv, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}

// SetUpstreams задаёт DNS-серверы текущей сети.
func (f *Forwarder) SetUpstreams(list []netip.AddrPort) {
	cp := append([]netip.AddrPort(nil), list...)
	f.ups.Store(&cp)
	f.pref.Store(0)
}

func (f *Forwarder) Upstreams() []netip.AddrPort { return *f.ups.Load() }

// order — серверы, начиная с последнего ответившего.
func (f *Forwarder) order() []netip.AddrPort {
	ups := f.Upstreams()
	if len(ups) == 0 {
		return nil
	}
	p := int(f.pref.Load()) % len(ups)
	return append(append([]netip.AddrPort(nil), ups[p:]...), ups[:p]...)
}

// Exchange отправляет запрос по UDP серверам сети по очереди и возвращает ответ.
func (f *Forwarder) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	if len(q) < 12 {
		return nil, errors.New("short query")
	}
	f.st.DNSQueries.Add(1)
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	ups := f.order()
	if len(ups) == 0 {
		f.st.DNSFailures.Add(1)
		return nil, ErrNoUpstream
	}
	var lastErr error
	for _, up := range ups {
		resp, err := f.exchangeOne(ctx, up, q)
		if err == nil {
			f.prefer(up)
			f.names.Learn(resp)
			return resp, nil
		}
		lastErr = fmt.Errorf("%s: %w", up.Addr(), err)
		if ctx.Err() != nil {
			break
		}
	}
	f.st.DNSFailures.Add(1)
	return nil, lastErr
}

func (f *Forwarder) prefer(up netip.AddrPort) {
	for i, u := range f.Upstreams() {
		if u == up {
			f.pref.Store(int32(i))
			return
		}
	}
}

func (f *Forwarder) exchangeOne(ctx context.Context, up netip.AddrPort, q []byte) ([]byte, error) {
	tctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	c, err := f.dial.DialUDP(tctx, up)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	deadline, _ := tctx.Deadline()
	c.SetDeadline(deadline)
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, maxMsg)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		// Ответ должен относиться к нашему запросу (тот же ID).
		if n >= 12 && buf[0] == q[0] && buf[1] == q[1] {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

// ServeUDP отвечает на запросы приложения, пришедшие на виртуальный DNS,
// пока клиент не замолчит дольше idle.
func (f *Forwarder) ServeUDP(ctx context.Context, client net.Conn, idle time.Duration) {
	defer client.Close()
	var wmu sync.Mutex
	buf := make([]byte, maxMsg)
	for {
		client.SetReadDeadline(time.Now().Add(idle))
		n, err := client.Read(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			defer logx.Recover("dns")
			resp, err := f.Exchange(ctx, q)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				logx.Every("dns-fail", 10*time.Second, logx.Warn,
					"dns: нет ответа (%v) → SERVFAIL приложению", err)
				resp = servfail(q)
				if resp == nil {
					return
				}
			} else if logx.Enabled(logx.Debug) {
				logx.Debugf("dns: %s", questionName(q))
			}
			wmu.Lock()
			client.Write(resp)
			wmu.Unlock()
		}()
	}
}

// DialTCP — соединение с DNS-сервером сети для DNS через TCP (порт 53).
func (f *Forwarder) DialTCP(ctx context.Context) (net.Conn, netip.AddrPort, error) {
	var lastErr error = ErrNoUpstream
	for _, up := range f.order() {
		c, err := f.dial.DialTCP(ctx, up)
		if err == nil {
			f.prefer(up)
			return c, up, nil
		}
		lastErr = err
	}
	return nil, netip.AddrPort{}, lastErr
}

// servfail строит ответ SERVFAIL на запрос q, чтобы приложение не ждало таймаута.
func servfail(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	h.Response = true
	h.RecursionAvailable = true
	h.RCode = dnsmessage.RCodeServerFailure
	b := dnsmessage.NewBuilder(nil, h)
	b.StartQuestions()
	for _, x := range qs {
		b.Question(x)
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func questionName(q []byte) string {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return "?"
	}
	x, err := p.Question()
	if err != nil {
		return "?"
	}
	return strings.TrimSuffix(x.Name.String(), ".") + " " + strings.TrimPrefix(x.Type.String(), "Type")
}

// Names — какой IP какому имени принадлежит, по ответам DNS.
// Храним имя, которое спросило приложение (www.youtube.com), а не конец
// цепочки CNAME (youtube-ui.l.google.com): оно понятнее в журнале.
type Names struct {
	mu    sync.Mutex
	m     map[netip.Addr]string
	order []netip.Addr
	next  int
}

func NewNames(capacity int) *Names {
	return &Names{m: make(map[netip.Addr]string, capacity), order: make([]netip.Addr, capacity)}
}

func (n *Names) Learn(resp []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		return
	}
	q, err := p.Question()
	if err != nil {
		return
	}
	name := strings.TrimSuffix(q.Name.String(), ".")
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return
		}
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return
			}
			n.put(netip.AddrFrom4(r.A), name)
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return
			}
			n.put(netip.AddrFrom16(r.AAAA), name)
		default:
			if err := p.SkipAnswer(); err != nil {
				return
			}
		}
	}
}

func (n *Names) put(ip netip.Addr, name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.m[ip]; !ok {
		if old := n.order[n.next]; old.IsValid() {
			delete(n.m, old)
		}
		n.order[n.next] = ip
		n.next = (n.next + 1) % len(n.order)
	}
	n.m[ip] = name
}

// Lookup возвращает имя сайта для IP или пустую строку.
func (n *Names) Lookup(ip netip.Addr) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.m[ip.Unmap()]
}
