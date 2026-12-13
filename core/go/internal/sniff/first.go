package sniff

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Kind — что приложение прислало первым.
type Kind int

const (
	KindOther Kind = iota
	KindTLS
	KindHTTP
)

func (k Kind) String() string {
	switch k {
	case KindTLS:
		return "tls"
	case KindHTTP:
		return "http"
	default:
		return "other"
	}
}

// DeadlineReader — соединение приложения (gonet.TCPConn или net.Conn в тестах).
type DeadlineReader interface {
	io.Reader
	SetReadDeadline(time.Time) error
}

// DefaultMax — предел чтения первого пакета по умолчанию (ClientHello до 16 КБ).
const DefaultMax = 16 << 10

// First — первый пакет приложения и его разбор.
//
// Raw — данные приложения: их нужно переслать серверу, но нельзя печатать.
// String() печатает только метаданные; не форматируйте First через %v/%+v полей.
type First struct {
	Raw     []byte
	Kind    Kind
	Hello   Hello  // для KindTLS
	Host    string // SNI или имя из HTTP-запроса
	Reads   int    // сколько чтений понадобилось
	Elapsed time.Duration
	// Incomplete: за отведённое время или объём пакет не дочитан целиком
	// (или приложение закрыло передачу). Raw всё равно нужно переслать.
	Incomplete bool
}

// String — только метаданные, без байтов нагрузки.
func (f First) String() string {
	return fmt.Sprintf("%s host=%q len=%d reads=%d %s incomplete=%v hello={%s}",
		f.Kind, f.Host, len(f.Raw), f.Reads, f.Elapsed.Round(time.Millisecond), f.Incomplete, f.Hello.String())
}

// String — только метаданные ClientHello (без session id и байтов).
func (h Hello) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "sni=%q off=%d end=%d split=%v msg=%d flight=%d records=%d complete=%v",
		h.SNI, h.SNIOff, h.SNIEnd, h.SNISplit, h.MsgLen, h.FlightLen, h.Records, h.Complete)
	fmt.Fprintf(&b, " pq=%v ech=%v psk=%v early=%v alpn=%v", h.HasPQ, h.HasECH, h.HasPSK, h.EarlyData, h.ALPN)
	return b.String()
}

// GoString не даёт %#v распечатать байты.
func (f First) GoString() string { return f.String() }
func (h Hello) GoString() string { return h.String() }

// ReadFirst дочитывает первый пакет приложения, начиная с уже прочитанных байт first:
// TLS — до конца ClientHello (он может занимать несколько записей), HTTP — до конца
// заголовков. Ждёт не дольше timeout и читает не больше max байт.
// Ошибка возвращается, только если соединение приложения сломалось (не таймаут
// и не EOF). Дедлайн чтения после возврата сброшен.
func ReadFirst(c DeadlineReader, first []byte, timeout time.Duration, max int) (First, error) {
	start := time.Now()
	if max <= 0 {
		max = DefaultMax
	}
	max = maxInt(max, len(first))
	f := First{Raw: make([]byte, len(first), min(max, maxInt(4096, len(first))))}
	copy(f.Raw, first)
	switch {
	case IsTLSHandshakeStart(f.Raw):
		f.Kind = KindTLS
	case IsHTTPStart(f.Raw):
		f.Kind = KindHTTP
	default:
		f.Kind = KindOther
		return f, nil
	}

	c.SetReadDeadline(start.Add(timeout))
	defer c.SetReadDeadline(time.Time{})
	for {
		if done, kind := f.check(); done {
			f.Kind = kind
			break
		}
		if len(f.Raw) >= max {
			f.Incomplete = true
			break
		}
		// Читаем прямо в Raw, расширяя его до max.
		if len(f.Raw) == cap(f.Raw) {
			grown := make([]byte, len(f.Raw), min(max, 2*cap(f.Raw)))
			copy(grown, f.Raw)
			f.Raw = grown
		}
		n, err := c.Read(f.Raw[len(f.Raw):cap(f.Raw)])
		if n > 0 {
			f.Raw = f.Raw[:len(f.Raw)+n]
			f.Reads++
		}
		if err == nil {
			continue
		}
		// Данные, пришедшие вместе с ошибкой, могли завершить пакет.
		if done, kind := f.check(); done {
			f.Kind = kind
			break
		}
		if isTimeout(err) || errors.Is(err, io.EOF) {
			f.Incomplete = true
			break
		}
		f.Elapsed = time.Since(start)
		return f, err
	}
	f.Elapsed = time.Since(start)
	return f, nil
}

// isTimeout: дедлайн чтения. У gVisor (gonet) свой тип ошибки — не
// os.ErrDeadlineExceeded, но с Timeout() == true.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// check разбирает накопленное; done — разбор закончен (целиком или окончательно не TLS/HTTP).
func (f *First) check() (done bool, kind Kind) {
	switch f.Kind {
	case KindTLS:
		h, err := ParseClientHello(f.Raw)
		f.Hello = h
		f.Host = h.SNI
		switch {
		case err == nil:
			return true, KindTLS
		case errors.Is(err, ErrIncomplete):
			return false, KindTLS
		default:
			f.Host = ""
			return true, KindOther // не ClientHello или испорчен — пересылаем как есть
		}
	case KindHTTP:
		if !IsHTTPStart(f.Raw) {
			return true, KindOther
		}
		host, complete := ParseHTTPHost(f.Raw)
		f.Host = host
		return complete, KindHTTP
	}
	return true, f.Kind
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
