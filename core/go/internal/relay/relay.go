// Package relay пересылает данные между соединением приложения (из стека)
// и исходящим соединением ядра.
package relay

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const bufSize = 32 << 10

var bufPool = sync.Pool{New: func() any { b := make([]byte, bufSize); return &b }}

// ErrHalfCloseIdle — одна сторона закончила передачу, а вторая слишком долго молчит.
var ErrHalfCloseIdle = errors.New("idle after half-close")

// Стороны соединения для журнала.
const (
	SideApp    = "app"
	SideServer = "server"
)

type closeWriter interface{ CloseWrite() error }

// Aborter — соединение, которое умеет оборваться сбросом (RST), а не FIN.
type Aborter interface{ Abort() }

// Abort обрывает соединение так, чтобы другая сторона сразу узнала об ошибке.
func Abort(c net.Conn) {
	switch v := c.(type) {
	case Aborter:
		v.Abort()
	case *net.TCPConn:
		v.SetLinger(0)
		v.Close()
	default:
		c.Close()
	}
}

// Flow — активность одного соединения; её читает журнал, а позже —
// детектор зависших соединений модуля обхода.
type Flow struct {
	Up, Down         atomic.Int64 // байт приложение → сервер и обратно
	LastUp, LastDown atomic.Int64 // UnixNano последней передачи в каждую сторону
	UpPkts, DownPkts atomic.Int64 // датаграмм (только UDP)
	// FirstUpAt — UnixNano первой датаграммы приложения; FirstUpByte — её первый
	// байт (+1, 0 — не было): по нему видно длинный заголовок QUIC Initial.
	FirstUpAt   atomic.Int64
	FirstUpByte atomic.Int32
	// DownWriteAt — UnixNano начала записи куска сервера приложению (только TCP);
	// 0 — запись не идёт. Долго ненулевое значение — подпор со стороны
	// приложения: оно не читает, и тишина вниз — не вина сервера.
	DownWriteAt atomic.Int64
}

// LastActivity — время последней передачи в любую сторону.
func (f *Flow) LastActivity() time.Time {
	return time.Unix(0, max(f.LastUp.Load(), f.LastDown.Load()))
}

// Opts — куда считать байты и как долго ждать после полузакрытия.
type Opts struct {
	Flow          *Flow           // может быть nil
	Up, Down      []*atomic.Int64 // общие счётчики (всего, по маршруту)
	HalfCloseIdle time.Duration   // 0 — не ограничивать
	// PrefixUp — байты приложения, уже прочитанные до relay (первый пакет):
	// отправляются серверу первыми. PrefixDown — так же байты сервера для приложения.
	PrefixUp, PrefixDown []byte
	// ObserveDown — видит байты сервера (включая PrefixDown) до записи
	// приложению; не должен блокироваться. nil — не нужно.
	ObserveDown func([]byte)
	// ObserveUp — так же байты приложения (включая PrefixUp) до записи серверу.
	ObserveUp func([]byte)
	// ObserveEOF — сторона side (SideApp/SideServer) штатно закончила передачу:
	// EOF прочитан, до полузакрытия второй. Только TCP; не должен блокироваться.
	ObserveEOF func(side string)
	// BeforeClose — один раз, синхронно, перед тем как relay закроет или
	// оборвёт соединения (первая ошибка, простой после полузакрытия, конец
	// обоих направлений): сокеты ещё открыты. Только TCP; должен быть быстрым.
	// Принудительный обрыв снаружи (session.abort) его не вызывает.
	BeforeClose func()
}

// Result — итог пересылки для журнала.
type Result struct {
	Up, Down int64
	Err      error  // первая настоящая ошибка (не EOF и не наше закрытие)
	ErrSide  string // SideApp или SideServer: на чьей стороне ошибка
	FirstEOF string // кто первым закончил передачу штатно
}

type direction struct {
	name     string // сторона-источник
	last     *atomic.Int64
	bytes    *atomic.Int64
	counters []*atomic.Int64
	pkts     *atomic.Int64 // только UDP
	observe  func([]byte)  // только TCP: наблюдатель (Opts.ObserveUp / ObserveDown)
	writeAt  *atomic.Int64 // только TCP вниз: Flow.DownWriteAt на время записи; nil — не отмечать
}

// TCP копирует данные в обе стороны до конца обоих направлений.
//
//   - Конец передачи одной стороны (EOF) передаётся второй полузакрытием (CloseWrite).
//   - Ошибка на одной стороне обрывает вторую сбросом (RST): приложение сразу
//     видит обрыв, как если бы сервер сбросил соединение напрямую.
//   - После полузакрытия соединение закрывается, если оставшаяся сторона молчит
//     дольше HalfCloseIdle.
func TCP(client, remote net.Conn, o Opts) Result {
	flow := o.Flow
	if flow == nil {
		flow = &Flow{}
	}
	now := time.Now().UnixNano()
	flow.LastUp.Store(now)
	flow.LastDown.Store(now)

	var (
		res      Result
		mu       sync.Mutex
		failed   bool
		wg       sync.WaitGroup
		done     = make(chan struct{})
		eofOnce  sync.Once
		watchdog sync.Once
		closing  sync.Once
	)
	beforeClose := func() {
		if o.BeforeClose != nil {
			closing.Do(o.BeforeClose)
		}
	}
	conns := map[string]net.Conn{SideApp: client, SideServer: remote}
	other := map[string]string{SideApp: SideServer, SideServer: SideApp}

	// fail фиксирует первую ошибку: сторона side закрывается, другая обрывается.
	fail := func(side string, err error) {
		mu.Lock()
		if failed {
			mu.Unlock()
			return
		}
		failed = true
		res.Err, res.ErrSide = err, side
		mu.Unlock()
		beforeClose()
		if side == "" {
			Abort(client)
			Abort(remote)
			return
		}
		Abort(conns[other[side]])
		conns[side].Close()
	}

	startWatchdog := func() {
		if o.HalfCloseIdle <= 0 {
			return
		}
		watchdog.Do(func() {
			go func() {
				tick := max(o.HalfCloseIdle/4, 100*time.Millisecond)
				t := time.NewTicker(tick)
				defer t.Stop()
				for {
					select {
					case <-done:
						return
					case <-t.C:
						if time.Since(flow.LastActivity()) > o.HalfCloseIdle {
							fail("", ErrHalfCloseIdle)
							return
						}
					}
				}
			}()
		})
	}

	pipe := func(d direction, dst, src net.Conn, dstSide string) {
		defer wg.Done()
		rerr, werr := copyCounting(dst, src, d)
		switch {
		case rerr != nil:
			fail(d.name, rerr) // источник сломался
		case werr != nil:
			fail(dstSide, werr) // получатель сломался
		default:
			// Источник штатно закончил передачу.
			if o.ObserveEOF != nil {
				o.ObserveEOF(d.name)
			}
			eofOnce.Do(func() { res.FirstEOF = d.name })
			if cw, ok := dst.(closeWriter); ok && cw.CloseWrite() == nil {
				startWatchdog()
				return
			}
			fail("", nil)
		}
	}

	up := direction{SideApp, &flow.LastUp, &flow.Up, o.Up, &flow.UpPkts, o.ObserveUp, nil}
	down := direction{SideServer, &flow.LastDown, &flow.Down, o.Down, &flow.DownPkts, o.ObserveDown, &flow.DownWriteAt}
	// Сначала байты, прочитанные до relay: ответ сервера приложению, затем
	// первый пакет приложения серверу.
	if !writePrefix(client, o.PrefixDown, down) {
		fail(SideApp, errPrefix)
	} else if !writePrefix(remote, o.PrefixUp, up) {
		fail(SideServer, errPrefix)
	}

	wg.Add(2)
	go pipe(up, remote, client, SideServer)
	go pipe(down, client, remote, SideApp)
	wg.Wait()
	mu.Lock()
	failed = true // сторож больше ничего не меняет
	out := res
	mu.Unlock()
	close(done)
	beforeClose()
	client.Close()
	remote.Close()

	out.Up, out.Down = flow.Up.Load(), flow.Down.Load()
	if out.Err != nil && isClosedErr(out.Err) {
		out.Err, out.ErrSide = nil, ""
	}
	return out
}

var errPrefix = errors.New("write of already-read bytes failed")

func writePrefix(dst net.Conn, b []byte, d direction) bool {
	if len(b) == 0 {
		return true
	}
	if d.observe != nil {
		d.observe(b)
	}
	if d.writeAt != nil {
		d.writeAt.Store(time.Now().UnixNano())
	}
	n, err := dst.Write(b)
	if d.writeAt != nil {
		d.writeAt.Store(0)
	}
	if n > 0 {
		d.last.Store(time.Now().UnixNano())
		d.bytes.Add(int64(n))
		for _, c := range d.counters {
			c.Add(int64(n))
		}
	}
	return err == nil
}

// copyCounting копирует src → dst; rerr — ошибка чтения (кроме EOF), werr — записи.
func copyCounting(dst io.Writer, src io.Reader, d direction) (rerr, werr error) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	for {
		n, err := src.Read(buf)
		if n > 0 {
			now := time.Now().UnixNano()
			d.last.Store(now)
			if d.observe != nil {
				d.observe(buf[:n])
			}
			// Наблюдатель не блокируется, поэтому время чтения годится и как
			// начало записи: без второго чтения часов на кусок.
			if d.writeAt != nil {
				d.writeAt.Store(now)
			}
			w, e := dst.Write(buf[:n])
			if d.writeAt != nil {
				d.writeAt.Store(0)
			}
			if w > 0 {
				d.bytes.Add(int64(w))
				for _, c := range d.counters {
					c.Add(int64(w))
				}
			}
			if e != nil {
				return nil, e
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil, nil
			}
			return err, nil
		}
	}
}

// UDP пересылает датаграммы между двумя «подключёнными» UDP-соединениями,
// пока обе стороны молчат не дольше idle. Затем закрывает оба.
func UDP(client, remote net.Conn, idle time.Duration, o Opts) Result {
	flow := o.Flow
	if flow == nil {
		flow = &Flow{}
	}
	now := time.Now().UnixNano()
	flow.LastUp.Store(now)
	flow.LastDown.Store(now)

	var (
		res     Result
		errOnce sync.Once
		wg      sync.WaitGroup
	)
	fail := func(side string, err error) {
		errOnce.Do(func() {
			res.Err, res.ErrSide = err, side
			client.Close()
			remote.Close()
		})
	}
	pipe := func(d direction, dst, src net.Conn, dstSide string) {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		buf := *bp
		for {
			src.SetReadDeadline(flow.LastActivity().Add(idle))
			n, err := src.Read(buf)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					if time.Since(flow.LastActivity()) < idle {
						continue // другая сторона была активна — ждём дальше
					}
					fail("", nil) // простой — нормальное завершение
					return
				}
				fail(d.name, err)
				return
			}
			d.last.Store(time.Now().UnixNano())
			if _, err := dst.Write(buf[:n]); err != nil {
				fail(dstSide, err)
				return
			}
			if d.name == SideApp && d.pkts.Load() == 0 && n > 0 {
				flow.FirstUpAt.Store(time.Now().UnixNano())
				flow.FirstUpByte.Store(int32(buf[0]) + 1)
			}
			d.bytes.Add(int64(n))
			d.pkts.Add(1)
			for _, c := range d.counters {
				c.Add(int64(n))
			}
		}
	}
	wg.Add(2)
	go pipe(direction{SideApp, &flow.LastUp, &flow.Up, o.Up, &flow.UpPkts, nil, nil}, remote, client, SideServer)
	go pipe(direction{SideServer, &flow.LastDown, &flow.Down, o.Down, &flow.DownPkts, nil, nil}, client, remote, SideApp)
	wg.Wait()

	res.Up, res.Down = flow.Up.Load(), flow.Down.Load()
	if res.Err != nil && isClosedErr(res.Err) {
		res.Err, res.ErrSide = nil, ""
	}
	return res
}

func isClosedErr(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}
