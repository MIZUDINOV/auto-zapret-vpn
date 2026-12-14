//go:build linux

package desync

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// tcpSock — Sock поверх исходящего *net.TCPConn ядра. Запись — через обычный
// Write (планировщик Go), OOB и TCP_INFO — через RawConn, без борьбы с ним.
type tcpSock struct {
	c      *net.TCPConn
	rc     syscall.RawConn
	v6     bool
	defTTL int // TTL до наших изменений
}

// NewSock оборачивает исходящее соединение. Включает TCP_NODELAY: части не
// должны склеиваться алгоритмом Нейгла.
func NewSock(c net.Conn) (Sock, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return nil, errors.New("не TCP-соединение")
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return nil, err
	}
	tc.SetNoDelay(true)
	s := &tcpSock{c: tc, rc: rc, defTTL: 64}
	if a, ok := tc.LocalAddr().(*net.TCPAddr); ok && a.IP.To4() == nil {
		s.v6 = true
	}
	rc.Control(func(fd uintptr) {
		level, opt := unix.IPPROTO_IP, unix.IP_TTL
		if s.v6 {
			level, opt = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
		}
		if v, err := unix.GetsockoptInt(int(fd), level, opt); err == nil && v > 0 {
			s.defTTL = v
		}
	})
	return s, nil
}

func (s *tcpSock) SetTTL(ttl int) error {
	if ttl <= 0 {
		ttl = s.defTTL
	}
	var serr error
	err := s.rc.Control(func(fd uintptr) {
		if s.v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

// WriteFake — трюк byedpi (desync.c: send_fake, restore_state): подделка
// кладётся в собственную страницу памяти, vmsplice отдаёт ссылку на страницу в
// pipe, splice — из pipe в сокет. Ядро держит в очереди сокета ссылку на ту же
// страницу, а не копию: после отправки подделки с малым TTL мы пишем в
// страницу настоящие байты, и повтор ядра уйдёт уже с ними.
//
// Если сетевой интерфейс не умеет scatter-gather, ядро копирует данные — тогда
// повтор унесёт подделку; это видно по session id в ответе сервера.
func (s *tcpSock) WriteFake(fake, real []byte, ttl int) (func(), error) {
	if len(fake) != len(real) || len(fake) == 0 {
		return nil, errors.New("подделка другой длины")
	}
	page := unix.Getpagesize()
	mem, err := unix.Mmap(-1, 0, (len(fake)+page-1)/page*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("%w: mmap: %v", ErrSetup, err)
	}
	// Страница должна остаться той же физической страницей до подмены:
	// без копирования при fork и (если позволит лимит) без вытеснения.
	unix.Madvise(mem, unix.MADV_DONTFORK)
	unix.Mlock(mem)
	copy(mem, fake)
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		unix.Munmap(mem)
		return nil, fmt.Errorf("%w: pipe: %v", ErrSetup, err)
	}
	done := false
	restore := func() {
		if done {
			return
		}
		done = true
		copy(mem, real)
		unix.Munmap(mem) // ядро держит свои ссылки на страницы
		mem = nil
		unix.Close(p[0])
		unix.Close(p[1])
		s.SetTTL(0)
	}
	sent := 0
	fail := func(err error) (func(), error) {
		restore()
		if sent == 0 {
			err = fmt.Errorf("%w: %v", ErrSetup, err)
		}
		return nil, err
	}
	if err := s.SetTTL(ttl); err != nil {
		return fail(err)
	}
	iov := []unix.Iovec{{Base: &mem[0]}}
	iov[0].SetLen(len(fake))
	n, err := unix.Vmsplice(p[1], iov, unix.SPLICE_F_GIFT)
	if err != nil {
		return fail(err)
	}
	if n != len(fake) {
		return fail(errors.New("vmsplice: не всё"))
	}
	var serr error
	err = s.rc.Write(func(fd uintptr) bool {
		for sent < n {
			m, e := unix.Splice(p[0], nil, int(fd), nil, n-sent, 0)
			if e == unix.EAGAIN {
				return false // ждать готовности сокета
			}
			if e != nil {
				serr = e
				return true
			}
			if m == 0 {
				serr = errors.New("splice: 0 байт")
				return true
			}
			sent += int(m)
		}
		return true
	})
	if err == nil {
		err = serr
	}
	if err != nil {
		return fail(err)
	}
	return restore, nil
}

func (s *tcpSock) Write(b []byte) (int, error) { return s.c.Write(b) }

func (s *tcpSock) WriteOOB(b []byte) (int, error) {
	var n int
	var serr error
	err := s.rc.Write(func(fd uintptr) bool {
		n, serr = unix.SendmsgN(int(fd), b, nil, nil, unix.MSG_OOB)
		return serr != unix.EAGAIN // EAGAIN — ждать готовности и повторить
	})
	if err != nil {
		return n, err
	}
	if serr == nil && n < len(b) {
		// «Срочным» стал бы не наш байт, а байт ClientHello — сервер его выбросит.
		return n, errors.New("MSG_OOB: отправлено не всё")
	}
	return n, serr
}

// Info читает TCP_INFO с проверкой, какие поля ядро действительно заполнило
// (старые ядра отдают структуру короче). Разбор — DecodeTCPInfo по смещениям
// uapi (tcpinfo.go); буфер — unix.TCPInfo (полная структура новых ядер).
func (s *tcpSock) Info() (TCPInfo, error) {
	var ti unix.TCPInfo
	l := uint32(unsafe.Sizeof(ti))
	var serr error
	err := s.rc.Control(func(fd uintptr) {
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_INFO,
			uintptr(unsafe.Pointer(&ti)), uintptr(unsafe.Pointer(&l)), 0)
		if e != 0 {
			serr = e
		}
	})
	if err != nil {
		return TCPInfo{}, err
	}
	if serr != nil {
		return TCPInfo{}, serr
	}
	l = min(l, uint32(unsafe.Sizeof(ti)))
	return DecodeTCPInfo(unsafe.Slice((*byte)(unsafe.Pointer(&ti)), l)), nil
}

// Keepalive читает настройки keepalive сокета.
func (s *tcpSock) Keepalive() (Keepalive, error) {
	var k Keepalive
	var serr error
	err := s.rc.Control(func(fd uintptr) {
		get := func(level, opt int) int {
			v, e := unix.GetsockoptInt(int(fd), level, opt)
			if e != nil && serr == nil {
				serr = e
			}
			return v
		}
		k.On = get(unix.SOL_SOCKET, unix.SO_KEEPALIVE) != 0
		k.Idle = get(unix.IPPROTO_TCP, unix.TCP_KEEPIDLE)
		k.Intvl = get(unix.IPPROTO_TCP, unix.TCP_KEEPINTVL)
		k.Cnt = get(unix.IPPROTO_TCP, unix.TCP_KEEPCNT)
	})
	if err == nil {
		err = serr
	}
	return k, err
}

// SetKeepalive — см. KeepaliveSock. Порядок: SO_KEEPALIVE, TCP_KEEPINTVL,
// TCP_KEEPCNT, TCP_KEEPIDLE (net/ipv4/tcp.c: TCP_KEEPIDLE при включённом
// keepalive взводит таймер на max(0, idle − время с последнего приёма)).
// Ошибка — первая, но остальные параметры всё равно ставятся.
func (s *tcpSock) SetKeepalive(k Keepalive) error {
	var serr error
	err := s.rc.Control(func(fd uintptr) {
		set := func(level, opt, v int) {
			if e := unix.SetsockoptInt(int(fd), level, opt, v); e != nil && serr == nil {
				serr = e
			}
		}
		on := 0
		if k.On {
			on = 1
		}
		set(unix.SOL_SOCKET, unix.SO_KEEPALIVE, on)
		if k.Intvl > 0 {
			set(unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, k.Intvl)
		}
		if k.Cnt > 0 {
			set(unix.IPPROTO_TCP, unix.TCP_KEEPCNT, k.Cnt)
		}
		if k.Idle > 0 {
			set(unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, k.Idle)
		}
	})
	if err == nil {
		err = serr
	}
	return err
}
