package desync

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// TCPInfo — нужное из TCP_INFO исходящего сокета.
type TCPInfo struct {
	RTT          time.Duration // сглаженный RTT
	Unacked      uint32        // сегментов отправлено, но не подтверждено
	Retrans      uint32        // сегментов сейчас в повторной передаче
	TotalRetrans uint32
	BytesAcked   uint64 // подтверждено байт за всё время (включая SYN: у нового сокета 1)
	NotSent      uint32 // байт в очереди, ещё не отправленных в сеть
	Sacked       uint32 // сегментов подтверждено SACK (пришли не по порядку)
	Lost         uint32 // сегментов считается потерянными
	RTO          time.Duration
	SndMSS       uint32
	HasAcked     bool // ядро сообщает bytes_acked
	HasNotSent   bool // ядро сообщает notsent_bytes
	// Для пробы пути сторожа (tcpinfo.go).
	State         uint8         // состояние TCP (1 — ESTABLISHED)
	Retransmits   uint8         // повторов по RTO подряд (icsk_retransmits)
	Probes        uint8         // keepalive/zero-window проб без ответа (icsk_probes_out)
	Backoff       uint8         // удвоений RTO (icsk_backoff)
	LastDataSent  time.Duration // назад: последние данные отправлены
	LastDataRecv  time.Duration // назад: последние данные получены
	LastAckRecv   time.Duration // назад: последний ACK получен (и на keepalive)
	BytesReceived uint64
	HasReceived   bool // ядро сообщает bytes_received
}

// Sock — исходящий сокет для отправки частей.
type Sock interface {
	Write(b []byte) (int, error)
	// WriteOOB отправляет b одним send(MSG_OOB): последний байт — «срочный».
	WriteOOB(b []byte) (int, error)
	Info() (TCPInfo, error)
	// SetTTL меняет TTL (hop limit) следующих пакетов; ttl <= 0 — вернуть обычный.
	SetTTL(ttl int) error
	// WriteFake отправляет fake с TTL ttl так, чтобы при повторе ядро отправило
	// real (той же длины). restore вызывается после отправки fake в сеть:
	// подменяет байты на настоящие и возвращает обычный TTL.
	WriteFake(fake, real []byte, ttl int) (restore func(), err error)
}

// oobByte — подменный «срочный» байт (как в byedpi по умолчанию).
const oobByte = 'a'

// Ожидание отправки части: ядро должно выпустить её в сеть, прежде чем мы
// отдадим следующую, иначе части слипнутся в один сегмент.
const (
	notSentPoll = 2 * time.Millisecond
	notSentMax  = 200 * time.Millisecond
	// fakeSettle — пауза перед подменой страницы подделки: notsent == 0 значит
	// лишь, что TCP передал сегмент вниз; очередь и драйвер сетевого интерфейса
	// читают страницу позже. Повтор ядра раньше не случится (RACK — не раньше
	// RTT после следующей части, TLP/RTO — от 200 мс).
	fakeSettle = 10 * time.Millisecond
)

// ErrLocalWait — часть не ушла в сеть за отведённое время (перегрузка или
// маленькое окно): разрез не гарантирован.
var ErrLocalWait = errors.New("часть не отправлена ядром вовремя")

// ErrSetup — приём недоступен на этом устройстве (TTL, mmap, pipe, splice),
// в сокет из этой части ничего не ушло.
var ErrSetup = errors.New("приём недоступен на устройстве")

// Trace — что было отправлено (для журнала): длины частей и ожидание.
type Trace struct {
	Parts  []int
	Waited time.Duration
}

// Apply отправляет план частями. После каждой части, кроме последней, ждёт,
// пока ядро отправит её в сеть (TCP_INFO.notsent_bytes == 0): если поле
// недоступно — короткая пауза. ctx прерывает ожидание.
func Apply(ctx context.Context, s Sock, p Plan) (Trace, error) {
	var tr Trace
	prev := 0
	bounds := append(append([]int(nil), p.Cuts...), len(p.Data))
	for i, c := range bounds {
		part := p.Data[prev:c]
		var err error
		var restore func()
		switch {
		case p.Fake[c]:
			if p.FakeTTL < 1 || len(p.FakeData) != len(p.Data) {
				return tr, errors.New("подделка без TTL")
			}
			restore, err = s.WriteFake(p.FakeData[prev:c], part, p.FakeTTL)
		case p.Disorder[c]:
			if err = s.SetTTL(1); err != nil {
				err = fmt.Errorf("%w: TTL: %v", ErrSetup, err)
			} else {
				restore = func() { s.SetTTL(0) }
				_, err = writeAll(s.Write, part)
			}
		case p.OOB[c]:
			buf := make([]byte, 0, len(part)+1)
			buf = append(append(buf, part...), oobByte)
			_, err = writeAll(func(b []byte) (int, error) { return s.WriteOOB(b) }, buf)
		default:
			_, err = writeAll(s.Write, part)
		}
		if err != nil {
			if restore != nil {
				restore()
			}
			return tr, fmt.Errorf("отправка части %d/%d: %w", i+1, len(bounds), err)
		}
		tr.Parts = append(tr.Parts, len(part))
		prev = c
		if i == len(bounds)-1 && restore == nil {
			break
		}
		// Следующая часть (и возврат TTL/подмена байтов) — только после того,
		// как ядро выпустило эту часть в сеть.
		w, err := waitSent(ctx, s)
		if p.Fake[c] && err == nil {
			time.Sleep(fakeSettle)
			w += fakeSettle
		}
		tr.Waited += w
		if restore != nil {
			restore()
		}
		if err != nil {
			return tr, err
		}
	}
	return tr, nil
}

func writeAll(write func([]byte) (int, error), b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := write(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, errors.New("запись 0 байт")
		}
	}
	return total, nil
}

func waitSent(ctx context.Context, s Sock) (time.Duration, error) {
	start := time.Now()
	for {
		info, err := s.Info()
		if err != nil || !info.HasNotSent {
			// Без notsent_bytes не узнать, ушла ли часть: короткая пауза, как запасной путь.
			select {
			case <-time.After(5 * time.Millisecond):
			case <-ctx.Done():
				return time.Since(start), ctx.Err()
			}
			return time.Since(start), nil
		}
		if info.NotSent == 0 {
			return time.Since(start), nil
		}
		if time.Since(start) > notSentMax {
			return time.Since(start), ErrLocalWait
		}
		select {
		case <-time.After(notSentPoll):
		case <-ctx.Done():
			return time.Since(start), ctx.Err()
		}
	}
}
