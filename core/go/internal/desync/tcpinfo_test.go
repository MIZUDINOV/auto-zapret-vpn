package desync

import (
	"encoding/binary"
	"testing"
	"time"
)

// Смещения struct tcp_info закреплены по uapi <linux/tcp.h> (Linux 4.14):
// буфер с метками на своих местах разбирается в нужные поля.
func TestDecodeTCPInfoOffsets(t *testing.T) {
	b := make([]byte, 192) // длина структуры ядра 4.14
	put32 := func(off int, v uint32) { binary.NativeEndian.PutUint32(b[off:], v) }
	put64 := func(off int, v uint64) { binary.NativeEndian.PutUint64(b[off:], v) }
	b[0], b[1], b[2], b[3], b[4], b[5] = 1, 4, 3, 2, 5, 7 // state, ca_state, retransmits, probes, backoff, options
	put32(8, 204000)                                      // rto, мкс
	put32(12, 40000)                                      // ato
	put32(16, 1400)                                       // snd_mss
	put32(20, 1300)                                       // rcv_mss
	put32(24, 11)                                         // unacked
	put32(28, 12)                                         // sacked
	put32(32, 13)                                         // lost
	put32(36, 14)                                         // retrans
	put32(40, 15)                                         // fackets
	put32(44, 1001)                                       // last_data_sent, мс
	put32(48, 1002)                                       // last_ack_sent
	put32(52, 1003)                                       // last_data_recv
	put32(56, 1004)                                       // last_ack_recv
	put32(60, 1500)                                       // pmtu
	put32(68, 25000)                                      // rtt, мкс
	put32(72, 5000)                                       // rttvar
	put32(100, 21)                                        // total_retrans
	put64(104, 1<<40)                                     // pacing_rate
	put64(120, 777777)                                    // bytes_acked
	put64(128, 888888)                                    // bytes_received
	put32(144, 99)                                        // notsent_bytes
	put32(148, 20000)                                     // min_rtt
	i := DecodeTCPInfo(b)
	want := TCPInfo{
		State: 1, Retransmits: 3, Probes: 2, Backoff: 5,
		RTO: 204 * time.Millisecond, SndMSS: 1400, Unacked: 11, Sacked: 12, Lost: 13, Retrans: 14,
		LastDataSent: 1001 * time.Millisecond, LastDataRecv: 1003 * time.Millisecond, LastAckRecv: 1004 * time.Millisecond,
		RTT: 25 * time.Millisecond, TotalRetrans: 21,
		BytesAcked: 777777, BytesReceived: 888888, NotSent: 99,
		HasAcked: true, HasReceived: true, HasNotSent: true,
	}
	if i != want {
		t.Fatalf("\n got %+v\nwant %+v", i, want)
	}
	// Старое ядро (структура до total_retrans): новых полей нет.
	i = DecodeTCPInfo(b[:tiBaseLen])
	if i.HasAcked || i.HasReceived || i.HasNotSent || i.BytesAcked != 0 || i.NotSent != 0 || i.TotalRetrans != 21 || i.Unacked != 11 {
		t.Fatalf("короткая: %+v", i)
	}
	// Ядро 4.1–4.5: bytes_received есть, notsent_bytes нет.
	i = DecodeTCPInfo(b[:136])
	if !i.HasAcked || !i.HasReceived || i.HasNotSent || i.BytesReceived != 888888 {
		t.Fatalf("4.1: %+v", i)
	}
	// Пустой и обрезанный буфер — без паники.
	if i = DecodeTCPInfo(nil); i != (TCPInfo{}) {
		t.Fatalf("nil: %+v", i)
	}
	_ = DecodeTCPInfo(b[:30])
	if TCPStateName(TCPEstablished) != "ESTABLISHED" || TCPStateName(TCPCloseWait) != "CLOSE_WAIT" || TCPStateName(7) != "CLOSE" {
		t.Fatal("имена состояний")
	}
}
