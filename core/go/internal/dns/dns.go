// Package dns — DNS-сервер ядра на виртуальном адресе внутри VPN.
//
// Android отправляет все DNS-запросы на этот адрес, а ядро пересылает их в DNS
// текущей физической сети. Так DNS продолжает работать после смены сети
// (Wi-Fi ↔ мобильная) без пересоздания VPN, а ядро узнаёт, какой IP какому
// сайту принадлежит (для журнала, а позже — для выбора маршрута по сервису).
package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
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
	hedgeStep    = time.Second     // через сколько подстраховывать молчащий сервер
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
	// Protected — имя относится к сервису из настроек (YouTube и т. п.). Если
	// DNS сети на такое имя отказал (NXDOMAIN, REFUSED, SERVFAIL, пустой ответ
	// на A, 0.0.0.0 или частный адрес) — спрашиваем запасной DNS: так блокируют
	// youtube.com у Tele2 (2026-12-13). Для остальных имён ответ сети не трогаем.
	Protected func(name string) bool

	dohOnce   sync.Once
	dohClient *http.Client
	// refusing: DNS этой сети уже отказывал в именах сервисов — такие имена
	// сразу спрашиваем через DoH, не тратя время на отказ сети и перехваченный
	// 1.1.1.1:53 (Tele2: цепочка занимала до ~2 с).
	refusing atomic.Bool

	via atomic.Pointer[Via]
	// AUTO: DNS через сервер для имён, трафик к которым идёт через сервер.
	serverVia atomic.Pointer[Via]
	viaFor    atomic.Pointer[func(string) bool]
}

// Via — DNS через сервер (режим WIREGUARD): запросы приложений идут к Servers
// через туннель, без DNS сети, запасных и DoH, — ни один запрос не уходит мимо
// сервера, а подменённые провайдером ответы не ломают сайты.
type Via struct {
	// NoAAAA — у туннеля нет IPv6: на AAAA через сервер отвечаем пусто
	// (NOERROR без записей), иначе приложения пойдут по IPv6, которого у
	// сервера для них нет, и будут ждать отказа.
	NoAAAA  bool
	Servers []netip.AddrPort
	DialUDP func(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
	DialTCP func(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
}

// SetVia включает DNS через сервер (nil — обычный путь через DNS сети).
func (f *Forwarder) SetVia(v *Via) { f.via.Store(v) }

// SetServerVia — режим AUTO: имена, для которых viaFor(name) == true (трафик
// к ним пойдёт через сервер), разрешаются через сервер. Иначе DNS провайдера
// отдаёт адреса для его сети — встроенные у провайдера кэш-узлы (YouTube,
// Facebook), которые через зарубежный сервер недоступны. Не ответил сервер —
// обычный путь. nil — выключено.
func (f *Forwarder) SetServerVia(v *Via, viaFor func(name string) bool) {
	if v == nil || viaFor == nil {
		f.serverVia.Store(nil)
		f.viaFor.Store(nil)
		return
	}
	f.viaFor.Store(&viaFor)
	f.serverVia.Store(v)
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
	f.refusing.Store(false) // новая сеть — заново узнаём, отказывает ли её DNS
}

func (f *Forwarder) Upstreams() []netip.AddrPort { return *f.ups.Load() }

// Fallback — запасные DNS, если серверы сети не ответили (роутеры теряют
// запросы под нагрузкой). Идут напрямую защищённым сокетом, как и всё ядро.
var Fallback = []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("8.8.8.8:53")}

// order — серверы сети, начиная с последнего ответившего.
func (f *Forwarder) order() []netip.AddrPort {
	ups := f.Upstreams()
	if len(ups) == 0 {
		return nil
	}
	p := int(f.pref.Load()) % len(ups)
	return append(append([]netip.AddrPort(nil), ups[p:]...), ups[:p]...)
}

// Exchange отправляет запрос по UDP и возвращает первый пришедший ответ.
//
// Запросы с подстраховкой: первый сервер сети ждёт ответа до конца общего срока
// (медленный, но живой DNS не теряется), через hedgeStep параллельно уходит
// повтор и запросы к остальным серверам сети, через 2·hedgeStep — к запасным.
func (f *Forwarder) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	return f.exchange(ctx, q, true)
}

// exchange — Exchange; useVia == false — всегда через DNS сети, даже в режиме
// WIREGUARD (адрес самого сервера через сервер не узнать).
func (f *Forwarder) exchange(ctx context.Context, q []byte, useVia bool) ([]byte, error) {
	if len(q) < 12 {
		return nil, errors.New("short query")
	}
	f.st.DNSQueries.Add(1)
	f.countType(q)
	if v := f.via.Load(); v != nil && useVia {
		return f.exchangeVia(ctx, v, q)
	}
	if sv, fn := f.serverVia.Load(), f.viaFor.Load(); useVia && sv != nil && fn != nil {
		if name, ok := queryName(q); ok && (*fn)(name) {
			if resp, err := f.exchangeVia(ctx, sv, q); err == nil {
				f.st.DNSViaServer.Add(1)
				return resp, nil
			}
			f.st.DNSViaServerFail.Add(1) // сервер не ответил — через DNS сети
		}
	}
	ups := f.order()
	if len(ups) == 0 {
		f.st.DNSFailures.Add(1)
		return nil, ErrNoUpstream
	}
	parent := ctx
	if f.refusing.Load() && f.Protected != nil {
		if name, ok := queryName(q); ok && f.Protected(name) {
			dctx, dcancel := context.WithTimeout(ctx, 2*hedgeStep)
			resp := f.viaDoH(dctx, q)
			dcancel()
			if resp != nil {
				f.st.DNSFallback.Add(1)
				f.learn(resp)
				return resp, nil
			}
			f.refusing.Store(false) // DoH не ответил — снова обычный путь (и проверка отказа)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	type try struct {
		after time.Duration
		up    netip.AddrPort
	}
	tries := []try{{0, ups[0]}, {hedgeStep, ups[0]}}
	for _, u := range ups[1:] {
		tries = append(tries, try{hedgeStep, u})
	}
	for _, fb := range Fallback {
		if !slices.Contains(ups, fb) {
			tries = append(tries, try{2 * hedgeStep, fb})
		}
	}
	type result struct {
		resp []byte
		up   netip.AddrPort
		err  error
	}
	results := make(chan result, len(tries))
	for _, tr := range tries {
		go func() {
			if tr.after > 0 {
				timer := time.NewTimer(tr.after)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					results <- result{err: ctx.Err()}
					return
				}
			}
			resp, err := f.exchangeOne(ctx, f.dial.DialUDP, tr.up, q)
			results <- result{resp, tr.up, err}
		}()
	}
	var lastErr error
	for range tries {
		r := <-results
		if r.err != nil {
			if !errors.Is(r.err, context.Canceled) && !errors.Is(r.err, context.DeadlineExceeded) || lastErr == nil {
				lastErr = fmt.Errorf("%s: %w", r.up.Addr(), r.err)
			}
			continue
		}
		cancel() // остальные попытки больше не нужны
		if slices.Contains(ups, r.up) {
			f.prefer(r.up)
			if name, bad := refusal(r.resp); bad && f.Protected != nil && f.Protected(name) {
				if fb := f.viaFallback(parent, q); fb != nil {
					f.refusing.Store(true)
					f.st.DNSFallback.Add(1)
					logx.Every("dns-refused "+name, 10*time.Minute, logx.Info,
						"DNS: сеть отказала в имени %s (сервис из настроек) → ответ запасного DNS", name)
					f.learn(fb)
					return fb, nil
				}
			}
		} else {
			f.st.DNSFallback.Add(1)
			logx.Every("dns-fallback", time.Minute, logx.Info,
				"DNS: серверы сети %v не ответили за %s, ответил запасной %s", ups, 2*hedgeStep, r.up.Addr())
		}
		f.learn(r.resp)
		return r.resp, nil
	}
	f.st.DNSFailures.Add(1)
	return nil, lastErr
}

// DoH — запасной DNS поверх HTTPS (RFC 8484): мобильные операторы перехватывают
// весь DNS на порту 53, и запасной 1.1.1.1:53 отвечает тем же отказом (Tele2,
// 2026-12-13).
var DoH = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"}

// viaFallback — тот же запрос к запасным DNS (обычный DNS, затем DoH); ответ —
// только если в нём есть адреса.
func (f *Forwarder) viaFallback(ctx context.Context, q []byte) []byte {
	ctx, cancel := context.WithTimeout(ctx, 2*hedgeStep)
	defer cancel()
	for _, fb := range Fallback {
		resp, err := f.exchangeOne(ctx, f.dial.DialUDP, fb, q)
		if err != nil {
			continue
		}
		if _, bad := refusal(resp); !bad {
			return resp
		}
	}
	return f.viaDoH(ctx, q)
}

// viaDoH — запрос к DoH-серверам по очереди; ответ — только если в нём есть адреса.
func (f *Forwarder) viaDoH(ctx context.Context, q []byte) []byte {
	for _, u := range DoH {
		resp, err := f.doh(ctx, u, q)
		if err != nil {
			logx.Every("doh-err "+u, 10*time.Minute, logx.Warn, "DNS: DoH %s: %v", u, err)
			continue
		}
		if _, bad := refusal(resp); !bad {
			// id ответа — как у запроса (по RFC 8484 клиент шлёт id 0, ответ повторяет его).
			if len(resp) >= 2 {
				resp[0], resp[1] = q[0], q[1]
			}
			return resp
		}
	}
	return nil
}

// doh — запрос DNS поверх HTTPS через защищённый сокет (мимо нашего VPN).
func (f *Forwarder) doh(ctx context.Context, url string, q []byte) ([]byte, error) {
	f.dohOnce.Do(func() {
		f.dohClient = &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				ap, err := netip.ParseAddrPort(addr)
				if err != nil {
					return nil, err
				}
				return f.dial.DialTCP(ctx, ap)
			},
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     90 * time.Second,
		}}
	})
	body := slices.Clone(q)
	body[0], body[1] = 0, 0
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := f.dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}

// queryName — имя из вопроса запроса (нормализованное).
func queryName(q []byte) (string, bool) {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return "", false
	}
	qs, err := p.Question()
	if err != nil {
		return "", false
	}
	return normalize(qs.Name.String()), true
}

// refusal: ответ — отказ в имени (для запроса A/AAAA). Пустой ответ на AAAA
// отказом не считается: у многих имён просто нет IPv6.
func refusal(resp []byte) (string, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return "", false
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return "", false
	}
	q := qs[0]
	name := normalize(q.Name.String())
	if q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return name, false
	}
	switch h.RCode {
	case dnsmessage.RCodeNameError, dnsmessage.RCodeRefused, dnsmessage.RCodeServerFailure:
		return name, true
	case dnsmessage.RCodeSuccess:
	default:
		return name, false
	}
	ans, err := p.AllAnswers()
	if err != nil {
		return name, false
	}
	addrs := 0
	for _, a := range ans {
		var ip netip.Addr
		switch b := a.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(b.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(b.AAAA)
		default:
			continue
		}
		addrs++
		if ip.IsUnspecified() || suspicious(ip) {
			return name, true
		}
	}
	return name, addrs == 0 && q.Type == dnsmessage.TypeA
}

func (f *Forwarder) prefer(up netip.AddrPort) {
	for i, u := range f.Upstreams() {
		if u == up {
			f.pref.Store(int32(i))
			return
		}
	}
}

// exchangeVia — запрос через сервер: серверы DNS по очереди с подстраховкой
// (следующий — через hedgeStep), первый ответ побеждает.
func (f *Forwarder) exchangeVia(ctx context.Context, v *Via, q []byte) ([]byte, error) {
	if v.NoAAAA && queryType(q) == dnsmessage.TypeAAAA {
		if resp := emptyAnswer(q); resp != nil {
			f.st.DNSNoAAAA.Add(1)
			return resp, nil
		}
	}
	if len(v.Servers) == 0 {
		f.st.DNSFailures.Add(1)
		return nil, ErrNoUpstream
	}
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	type result struct {
		resp []byte
		err  error
	}
	results := make(chan result, len(v.Servers))
	for i, up := range v.Servers {
		go func() {
			if i > 0 {
				timer := time.NewTimer(time.Duration(i) * hedgeStep)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					results <- result{err: ctx.Err()}
					return
				}
			}
			resp, err := f.exchangeOne(ctx, v.DialUDP, up, q)
			if err != nil {
				err = fmt.Errorf("%s через сервер: %w", up.Addr(), err)
			}
			results <- result{resp, err}
		}()
	}
	var lastErr error
	for range v.Servers {
		r := <-results
		if r.err == nil {
			f.learn(r.resp)
			return r.resp, nil
		}
		if lastErr == nil || !errors.Is(r.err, context.Canceled) {
			lastErr = r.err
		}
	}
	f.st.DNSFailures.Add(1)
	logx.Every("dns-via-fail", time.Minute, logx.Warn, "DNS через сервер WireGuard не ответил: %v", lastErr)
	return nil, lastErr
}

// exchangeOne — запрос к одному серверу через dial (напрямую через сеть —
// f.dial.DialUDP, через сервер — Via.DialUDP).
func (f *Forwarder) exchangeOne(ctx context.Context, dial func(context.Context, netip.AddrPort) (net.Conn, error), up netip.AddrPort, q []byte) ([]byte, error) {
	c, err := dial(ctx, up)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if deadline, ok := ctx.Deadline(); ok {
		c.SetDeadline(deadline)
	}
	// Отмена (ответил другой сервер) прерывает ожидание сразу.
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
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

// learn запоминает имена из ответа и считает подозрительные ответы.
func (f *Forwarder) learn(resp []byte) {
	l := f.names.Learn(resp)
	if l.BlockedByResolver {
		f.st.DNSBlockedByResolver.Add(1)
	}
	if len(l.Suspicious) > 0 {
		f.st.DNSSuspicious.Add(1)
		// Один ключ на все имена: блокировщики и подмена дают поток разных имён.
		logx.Every("dns-spoof", time.Minute, logx.Warn,
			"DNS: подозрение на подмену ответа: %s → %v (служебный или частный адрес)", l.Question, l.Suspicious)
	}
}

// WrapTCP оборачивает соединение с DNS-сервером для DNS через TCP: ответы
// (сообщения с 2-байтовой длиной) по пути разбираются и учат кэш имён.
// Данные проходят без изменений.
func (f *Forwarder) WrapTCP(c net.Conn) net.Conn { return &tcpLearner{Conn: c, f: f} }

type tcpLearner struct {
	net.Conn
	f   *Forwarder
	buf []byte
	bad bool // поток не похож на DNS через TCP — больше не разбираем
}

func (t *tcpLearner) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 && !t.bad {
		t.buf = append(t.buf, p[:n]...)
		for len(t.buf) >= 2 {
			l := int(t.buf[0])<<8 | int(t.buf[1])
			if l < 12 {
				t.bad, t.buf = true, nil
				break
			}
			if len(t.buf) < 2+l {
				break
			}
			t.f.learn(t.buf[2 : 2+l])
			t.buf = t.buf[2+l:]
		}
		if len(t.buf) == 0 {
			t.buf = nil
		}
	}
	return n, err
}

func (t *tcpLearner) CloseWrite() error {
	if cw, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return t.Conn.Close()
}

// Abort — сброс (RST), как у обычного TCP-соединения в relay.
func (t *tcpLearner) Abort() {
	if tc, ok := t.Conn.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	t.Conn.Close()
}

// countType считает запросы по типам: A, AAAA, HTTPS и прочие (без разбора имени).
func (f *Forwarder) countType(q []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return
	}
	x, err := p.Question()
	if err != nil {
		return
	}
	switch x.Type {
	case dnsmessage.TypeA:
		f.st.DNSTypeA.Add(1)
	case dnsmessage.TypeAAAA:
		f.st.DNSTypeAAAA.Add(1)
	case dnsmessage.TypeHTTPS:
		f.st.DNSTypeHTTPS.Add(1)
	default:
		f.st.DNSTypeOther.Add(1)
	}
}

// DialTCP — соединение с DNS-сервером сети для DNS через TCP (порт 53).
func (f *Forwarder) DialTCP(ctx context.Context) (net.Conn, netip.AddrPort, error) {
	var lastErr error = ErrNoUpstream
	if v := f.via.Load(); v != nil {
		for _, up := range v.Servers {
			c, err := v.DialTCP(ctx, up)
			if err == nil {
				return c, up, nil
			}
			lastErr = err
		}
		return nil, netip.AddrPort{}, lastErr
	}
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
// queryType — тип первого вопроса (0 — не разобрать).
func queryType(q []byte) dnsmessage.Type {
	var p dnsmessage.Parser
	if _, err := p.Start(q); err != nil {
		return 0
	}
	x, err := p.Question()
	if err != nil {
		return 0
	}
	return x.Type
}

// emptyAnswer — NOERROR без записей на тот же вопрос («адресов этого типа нет»).
func emptyAnswer(q []byte) []byte {
	resp := servfail(q)
	if resp == nil {
		return nil
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	h.RCode = dnsmessage.RCodeSuccess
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
