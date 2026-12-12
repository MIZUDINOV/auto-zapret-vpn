// Package journal — диагностический журнал приложения: кольцевой буфер в памяти
// для экрана «Журнал» и файл с ротацией для выгрузки.
//
// В журнал пишут и ядро (Go), и Kotlin-часть (через logx.Emit со Src "app"),
// поэтому события идут в одном порядке и с общей нумерацией.
package journal

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"dev.zvpn/core/internal/logx"
)

const (
	ringCap       = 1500
	fileMax       = 1 << 20 // после 1 МБ текущий файл становится journal.1.log
	flushInterval = 2 * time.Second

	curName = "journal.log"
	oldName = "journal.1.log"
)

type Journal struct {
	mu   sync.Mutex
	ring []logx.Entry
	next int // куда писать следующую запись в ring
	full bool
	seq  uint64

	dir  string
	f    *os.File
	w    *bufio.Writer
	size int64

	stop chan struct{}
}

func Open(dir string) (*Journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	j := &Journal{ring: make([]logx.Entry, ringCap), dir: dir, stop: make(chan struct{})}
	if err := j.openFile(); err != nil {
		return nil, err
	}
	go j.flusher()
	return j, nil
}

func (j *Journal) openFile() error {
	f, err := os.OpenFile(filepath.Join(j.dir, curName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	j.f, j.w, j.size = f, bufio.NewWriterSize(f, 32<<10), st.Size()
	return nil
}

// Write — logx.Sink: добавляет запись в память и в файл.
func (j *Journal) Write(e logx.Entry) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seq++
	e.Seq = j.seq
	j.ring[j.next] = e
	j.next = (j.next + 1) % ringCap
	if j.next == 0 {
		j.full = true
	}
	if j.w == nil {
		return
	}
	line := Format(e)
	n, _ := j.w.WriteString(line)
	j.size += int64(n)
	if e.Level >= logx.Warn {
		j.w.Flush()
	}
	if j.size >= fileMax {
		j.rotate()
	}
}

// Format — строка файла: «2026-12-12 21:01:25.016 I core сообщение».
func Format(e logx.Entry) string {
	return fmt.Sprintf("%s %s %-4s %s\n", e.Time.Format("2006-01-02 15:04:05.000"), e.Level.Letter(), e.Src, e.Msg)
}

func (j *Journal) rotate() {
	j.w.Flush()
	j.f.Close()
	os.Rename(filepath.Join(j.dir, curName), filepath.Join(j.dir, oldName))
	if err := j.openFile(); err != nil {
		j.f, j.w = nil, nil
	}
}

// Since возвращает записи с номером больше seq (не больше max последних).
func (j *Journal) Since(seq uint64, max int) []logx.Entry {
	j.mu.Lock()
	defer j.mu.Unlock()
	var all []logx.Entry
	if j.full {
		all = append(all, j.ring[j.next:]...)
	}
	all = append(all, j.ring[:j.next]...)
	start := len(all)
	for start > 0 && all[start-1].Seq > seq {
		start--
	}
	out := all[start:]
	if max > 0 && len(out) > max {
		out = out[len(out)-max:]
	}
	return append([]logx.Entry(nil), out...)
}

// Flush дописывает буфер в файл (перед выгрузкой и при остановке VPN).
func (j *Journal) Flush() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.w != nil {
		j.w.Flush()
	}
}

// Files — файлы журнала от старого к новому.
func (j *Journal) Files() []string {
	var out []string
	for _, n := range []string{oldName, curName} {
		p := filepath.Join(j.dir, n)
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (j *Journal) flusher() {
	t := time.NewTicker(flushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			j.Flush()
		case <-j.stop:
			return
		}
	}
}

func (j *Journal) Close() {
	close(j.stop)
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.w != nil {
		j.w.Flush()
		j.f.Close()
		j.f, j.w = nil, nil
	}
}
