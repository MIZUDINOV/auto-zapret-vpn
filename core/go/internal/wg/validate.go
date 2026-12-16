package wg

import (
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// libraryCheck применяет конфиг к устройству amneziawg-go без подъёма: сокеты
// не открываются (их открывает только Up), сеть не нужна. Так при импорте
// ловится всё, что библиотека не примет при подключении, — на случай, если наши
// правила в Parse разойдутся с её проверками.
func libraryCheck(c *Config) error {
	eps := make([]netip.AddrPort, len(c.Peers))
	for i, p := range c.Peers {
		a, err := netip.ParseAddr(p.Host)
		if err != nil {
			a = netip.MustParseAddr("192.0.2.1") // имя сервера в проверке не нужно
		}
		eps[i] = netip.AddrPortFrom(a.Unmap(), p.Port)
	}
	uapi, err := c.UAPI(eps)
	if err != nil {
		return err
	}
	quiet := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	dev := device.NewDevice(newIdleTun(c.mtu()), conn.NewStdNetBind(), quiet)
	defer dev.Close()
	return dev.IpcSet(uapi)
}

// hexRun — длинные hex-последовательности в тексте ошибки библиотеки (ключи
// в UAPI — hex): в UI не показываем.
var hexRun = regexp.MustCompile(`[0-9a-fA-F]{32,}`)

// libraryMessage — текст ошибки библиотеки для человека, без ключей.
func libraryMessage(err error) string {
	s := strings.TrimPrefix(err.Error(), "IPC error -22: ")
	s = strings.TrimPrefix(s, "failed to merge with device: ")
	return hexRun.ReplaceAllString(s, "…")
}

// idleTun — TUN, через который ничего не идёт: устройство для проверки
// конфига. Read ждёт закрытия (читающая горутина устройства живёт до Close).
type idleTun struct {
	mtu    int
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newIdleTun(mtu int) *idleTun {
	return &idleTun{mtu: mtu, events: make(chan tun.Event), closed: make(chan struct{})}
}

func (t *idleTun) File() *os.File           { return nil }
func (t *idleTun) MTU() (int, error)        { return t.mtu, nil }
func (t *idleTun) Name() (string, error)    { return "check", nil }
func (t *idleTun) Events() <-chan tun.Event { return t.events }
func (t *idleTun) BatchSize() int           { return 1 }

func (t *idleTun) Read([][]byte, []int, int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}

func (t *idleTun) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }

func (t *idleTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}
