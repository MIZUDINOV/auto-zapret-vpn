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

type closeWriter interface{ CloseWrite() error }

// Result — итог пересылки для журнала.
type Result struct {
	Up, Down int64 // байт приложение → сеть и обратно
	Err      error // первая «настоящая» ошибка (не EOF и не закрытие)
}

// TCP копирует данные в обе стороны до конца обоих направлений.
// Конец одного направления передаётся дальше полузакрытием (CloseWrite),
// ошибка в любом направлении закрывает оба соединения. Счётчики up/down
// увеличиваются по мере передачи, чтобы UI видел скорость.
func TCP(client, remote net.Conn, up, down *atomic.Int64) Result {
	var (
		res     Result
		errOnce sync.Once
		wg      sync.WaitGroup
	)
	fail := func(err error) {
		errOnce.Do(func() {
			res.Err = err
			client.Close()
			remote.Close()
		})
	}
	pipe := func(dst, src net.Conn, total *int64, counter *atomic.Int64) {
		defer wg.Done()
		n, err := copyCounting(dst, src, counter)
		*total = n
		if err != nil {
			fail(err)
			return
		}
		// src закончил передачу: сообщаем об этом второй стороне.
		if cw, ok := dst.(closeWriter); ok {
			if cw.CloseWrite() == nil {
				return
			}
		}
		fail(nil)
	}
	wg.Add(2)
	go pipe(remote, client, &res.Up, up)
	go pipe(client, remote, &res.Down, down)
	wg.Wait()
	client.Close()
	remote.Close()
	if isClosedErr(res.Err) {
		res.Err = nil
	}
	return res
}

func copyCounting(dst io.Writer, src io.Reader, counter *atomic.Int64) (int64, error) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp
	var total int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			w, werr := dst.Write(buf[:n])
			total += int64(w)
			if counter != nil {
				counter.Add(int64(w))
			}
			if werr != nil {
				return total, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

// UDP пересылает датаграммы между двумя «подключёнными» UDP-соединениями,
// пока обе стороны молчат не дольше idle. Затем закрывает оба.
func UDP(client, remote net.Conn, idle time.Duration, up, down *atomic.Int64) Result {
	var (
		res     Result
		last    atomic.Int64
		errOnce sync.Once
		wg      sync.WaitGroup
	)
	last.Store(time.Now().UnixNano())
	fail := func(err error) {
		errOnce.Do(func() {
			res.Err = err
			client.Close()
			remote.Close()
		})
	}
	pipe := func(dst, src net.Conn, total *int64, counter *atomic.Int64) {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		buf := *bp
		for {
			src.SetReadDeadline(time.Unix(0, last.Load()).Add(idle))
			n, err := src.Read(buf)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) &&
					time.Since(time.Unix(0, last.Load())) < idle {
					continue // другая сторона была активна — ждём дальше
				}
				if errors.Is(err, os.ErrDeadlineExceeded) {
					err = nil // простой — нормальное завершение
				}
				fail(err)
				return
			}
			last.Store(time.Now().UnixNano())
			if _, err := dst.Write(buf[:n]); err != nil {
				fail(err)
				return
			}
			*total += int64(n)
			if counter != nil {
				counter.Add(int64(n))
			}
		}
	}
	wg.Add(2)
	go pipe(remote, client, &res.Up, up)
	go pipe(client, remote, &res.Down, down)
	wg.Wait()
	if isClosedErr(res.Err) {
		res.Err = nil
	}
	return res
}

func isClosedErr(err error) bool {
	return err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}
