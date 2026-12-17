package tunnel

import (
	"net"
	"sync"
)

// debugStallBytes — отладочная поломка stall: столько узел отдаёт после
// рукопожатия (меньше порога подтверждения видео 64 КБ), затем — тишина.
const debugStallBytes = 48 << 10

// afterBytes — соединение, которое один раз вызывает hook, когда из него
// прочитано не меньше limit байт. Чтение и всё остальное — как у исходного.
type afterBytes struct {
	net.Conn
	mu   sync.Mutex
	left int
	hook func()
}

func newAfterBytes(c net.Conn, limit int, hook func()) *afterBytes {
	return &afterBytes{Conn: c, left: limit, hook: hook}
}

func (c *afterBytes) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	var fire func()
	if c.hook != nil {
		if c.left -= n; c.left <= 0 {
			fire, c.hook = c.hook, nil
		}
	}
	c.mu.Unlock()
	if fire != nil {
		fire()
	}
	return n, err
}
