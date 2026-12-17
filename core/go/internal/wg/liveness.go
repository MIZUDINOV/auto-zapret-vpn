package wg

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/wg/netstack"
)

// Живость пути через сервер. Рукопожатия мало: после него сеть может умереть
// (белые списки оператора, роутер без интернета), а ключи сессии живут
// 2 минуты — всё это время wireguard-go нового рукопожатия не начнёт. Поэтому
// сторож смотрит на сами данные: пакеты к серверу уходят без ответа дольше
// probeQuiet — открывается эпизод проб (DNS-запрос «. NS» через туннель,
// повторы — reprobeAfter); ни ответа, ни данных за probeTimeout — «сервер не
// отвечает»; первый ответ или данные — снова «отвечает».
//
// Проба — мерило, только когда на этом устройстве она уже хоть раз получила
// ответ (proven): DNS из конфига может молчать при живом сервере. До того —
// прежнее правило по возрасту рукопожатия. Время — монотонное (netstack.Mono).
const (
	watchTick    = 500 * time.Millisecond
	probeQuiet   = 2 * time.Second
	probeTimeout = 3 * time.Second
	hsRefresh    = 2 * time.Second // время рукопожатия из wireguard-go — не чаще
)

type liveness struct {
	alive  atomic.Bool
	proven atomic.Bool // проба хоть раз получила ответ

	epStart   atomic.Int64 // Mono начала эпизода проб (0 — эпизода нет)
	lastProbe atomic.Int64 // Mono последней пробы эпизода
	probes    atomic.Int32 // проб в эпизоде
	answered  atomic.Int64 // Mono последнего ответа на пробу
	hsAt      atomic.Int64 // Mono последнего рукопожатия (0 — не было)
	hsReadAt  int64        // Mono последнего чтения hsAt (только сторож)
	startMono int64

	sock net.Conn // сокет проб; nil — пробу не проверить (толчок не DNS)
	done chan struct{}
}

// start — при подъёме устройства: сокет проб, первый эпизод, сторож.
func (l *liveness) start(d *Device) {
	l.startMono = netstack.Mono()
	l.done = make(chan struct{})
	l.alive.Store(true)
	if d.kickTo.Port() == 53 {
		if c, err := d.net.DialUDPAddrPort(netip.AddrPort{}, d.kickTo); err == nil {
			l.sock = c
			go l.drain()
		}
	}
	l.episode(d, true)
	go l.watch(d)
}

func (l *liveness) stop() {
	close(l.done)
	if l.sock != nil {
		l.sock.Close()
	}
}

// sendProbe — DNS-запрос в сокет проб; false — сокета нет (толчок иначе).
func (l *liveness) sendProbe(id uint16) bool {
	if l.sock == nil {
		return false
	}
	l.sock.Write([]byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1})
	return true
}

// drain — ответы на пробы: сокет открыт всё время (ответ на закрытый порт
// вызвал бы ICMP «порт недоступен» — новый неотвеченный пакет).
func (l *liveness) drain() {
	defer logx.Recover("WireGuard: ответы на пробы")
	buf := make([]byte, 1500)
	for {
		n, err := l.sock.Read(buf)
		if err != nil {
			select {
			case <-l.done:
				return
			default:
			}
			time.Sleep(watchTick) // ICMP-ошибка и т. п. — сокет жив, читаем дальше
			continue
		}
		if n >= 12 && buf[2]&0x80 != 0 { // ответ DNS (QR)
			l.answered.Store(netstack.Mono())
			l.proven.Store(true)
		}
	}
}

// episode — открыть эпизод проб (fresh — заново: после смены сети прежние
// пробы ушли по старой сети) и отправить пробу.
func (l *liveness) episode(d *Device, fresh bool) {
	now := netstack.Mono()
	if fresh || l.epStart.Load() == 0 {
		l.probes.Store(0)
		l.epStart.Store(now)
	}
	l.lastProbe.Store(now)
	l.probes.Add(1)
	d.kick(true)
}

// reprobeAfter — повтор пробы эпизода: первые пакеты в только что появившейся
// сети часто теряются — сначала часто; сервер не отвечает — всё реже (сеть
// оживёт — новый эпизод откроет смена сети или трафик приложений).
func reprobeAfter(n int32) time.Duration {
	switch {
	case n <= 2:
		return time.Second
	case n == 3:
		return 2 * time.Second
	case n <= 5:
		return kickEvery
	case n <= 7:
		return 15 * time.Second
	}
	return 30 * time.Second
}

func (l *liveness) watch(d *Device) {
	defer logx.Recover("WireGuard: сторож живости")
	tick := time.NewTicker(watchTick)
	defer tick.Stop()
	for {
		select {
		case <-l.done:
			return
		case <-tick.C:
			l.step(d, netstack.Mono())
		}
	}
}

func (l *liveness) step(d *Device, now int64) {
	ep := l.epStart.Load()
	if ep == 0 && !l.proven.Load() && now-l.hsReadAt >= int64(hsRefresh) {
		l.readHandshake(d, now) // правило по рукопожатию (Healthy) — без IpcGet на горячем пути
	}
	if ep == 0 {
		if pend := d.net.PendingTx(); pend != 0 && now-pend >= int64(probeQuiet) {
			l.episode(d, false)
		}
		return
	}
	if now-l.hsReadAt >= int64(time.Second) {
		l.readHandshake(d, now)
	}
	if heard := max(d.net.LastRx(), l.answered.Load(), l.hsAt.Load()); heard >= ep {
		l.epStart.CompareAndSwap(ep, 0)
		if !l.alive.Swap(true) {
			logx.Infof("WireGuard: сервер «%s» снова отвечает (через %d мс после первой пробы, проб %d)",
				d.name, time.Duration(heard-ep).Milliseconds(), l.probes.Load())
		}
		return
	}
	if age := time.Duration(now - ep); age >= probeTimeout && l.proven.Load() && l.alive.Swap(false) {
		logx.Warnf("WireGuard: сервер «%s» не отвечает — %d проб(ы) через туннель без ответа %d мс (сеть не пропускает трафик к серверу или сервер недоступен)",
			d.name, l.probes.Load(), age.Milliseconds())
	}
	if time.Duration(now-l.lastProbe.Load()) >= reprobeAfter(l.probes.Load()) {
		l.episode(d, false) // повтор: пакет мог потеряться, сеть могла ожить
	}
}

// readHandshake — время последнего рукопожатия из wireguard-go (в Mono).
func (l *liveness) readHandshake(d *Device, now int64) {
	l.hsReadAt = now
	dump, err := d.dev.IpcGet()
	if err != nil {
		return
	}
	var latest, sec, nsec int64
	for line := range strings.SplitSeq(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key": // следующий пир
			latest, sec, nsec = max(latest, sec*1e9+nsec), 0, 0
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if latest = max(latest, sec*1e9+nsec); latest > 0 {
		ago := time.Since(time.Unix(0, latest)) // стенные часы — один раз, при чтении
		l.hsAt.Store(max(1, now-int64(ago)))
	}
}

// Healthy — путь через сервер передаёт данные: так режим AUTO решает, можно
// ли уводить на сервер YouTube и Instagram. Проба ещё ни разу не отвечала
// (или её нет) — по рукопожатию: было и не старше порога «не отвечает», или
// устройство только поднялось и ждёт первого.
func (d *Device) Healthy() bool {
	l := &d.live
	if l.proven.Load() {
		return l.alive.Load()
	}
	now := netstack.Mono()
	if hs := l.hsAt.Load(); hs != 0 {
		return time.Duration(now-hs) <= d.timing.staleAfter
	}
	return time.Duration(now-l.startMono) < d.timing.connectTimeout
}

// ServerHeard — от сервера приходили данные не раньше, чем within назад:
// путь через сервер работает прямо сейчас (неудача через него в это время —
// вина адреса, а не пути).
func (d *Device) ServerHeard(within time.Duration) bool {
	rx := d.net.LastRx()
	return rx != 0 && time.Duration(netstack.Mono()-rx) <= within
}
