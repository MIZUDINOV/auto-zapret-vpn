package desync

// Разбор TCP_INFO по смещениям uapi <linux/tcp.h> (struct tcp_info) — без
// сборочных тегов: смещения закреплены тестом и на Windows (tcpinfo_test.go),
// а на Linux тест сверяет их ещё и с unix.TCPInfo (tcpinfo_linux_test.go).
//
// Порядок полей struct tcp_info (Linux 4.14, ядро Redmi Note 8T, и новее):
//
//	 0 u8  state            1 u8 ca_state      2 u8 retransmits   3 u8 probes
//	 4 u8  backoff          5 u8 options       6 u8 snd_wscale:4, rcv_wscale:4
//	 7 u8  delivery_rate_app_limited:1 (4.9+)
//	 8 u32 rto             12 ato             16 snd_mss          20 rcv_mss
//	24 u32 unacked         28 sacked          32 lost             36 retrans
//	40 u32 fackets         44 last_data_sent  48 last_ack_sent    52 last_data_recv
//	56 u32 last_ack_recv   60 pmtu            64 rcv_ssthresh     68 rtt
//	72 u32 rttvar          76 snd_ssthresh    80 snd_cwnd         84 advmss
//	88 u32 reordering      92 rcv_rtt         96 rcv_space       100 total_retrans
//	104 u64 pacing_rate   112 max_pacing_rate 120 bytes_acked (4.1+) 128 bytes_received (4.1+)
//	136 u32 segs_out      140 segs_in        144 notsent_bytes (4.6+) 148 min_rtt
//	152 u32 data_segs_in  156 data_segs_out  160 u64 delivery_rate  168 busy_time
//	176 u64 rwnd_limited  184 sndbuf_limited (конец структуры 4.14 — 192 байта)
//
// Времена last_* — миллисекунды назад (jiffies_to_msecs: точность 1/HZ),
// rto и rtt — микросекунды. Ядро отдаёт min(длина своей структуры, длина
// буфера): поля за концом отданного считаются отсутствующими.

import (
	"encoding/binary"
	"time"
)

// Смещения полей struct tcp_info (см. таблицу выше).
const (
	tiState         = 0
	tiRetransmits   = 2
	tiProbes        = 3
	tiBackoff       = 4
	tiRTO           = 8
	tiSndMSS        = 16
	tiUnacked       = 24
	tiSacked        = 28
	tiLost          = 32
	tiRetrans       = 36
	tiLastDataSent  = 44
	tiLastDataRecv  = 52
	tiLastAckRecv   = 56
	tiRTT           = 68
	tiTotalRetrans  = 100
	tiBytesAcked    = 120
	tiBytesReceived = 128
	tiNotSent       = 144
	// tiBaseLen — до total_retrans включительно: столько отдаёт любое ядро 3.x+.
	tiBaseLen = tiTotalRetrans + 4
)

// Состояния TCP (include/net/tcp_states.h) — для журнала.
const (
	TCPEstablished = 1
	TCPCloseWait   = 8
)

// TCPStateName — имя состояния TCP для журнала.
func TCPStateName(s uint8) string {
	switch s {
	case 1:
		return "ESTABLISHED"
	case 2:
		return "SYN_SENT"
	case 3:
		return "SYN_RECV"
	case 4:
		return "FIN_WAIT1"
	case 5:
		return "FIN_WAIT2"
	case 6:
		return "TIME_WAIT"
	case 7:
		return "CLOSE"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "LAST_ACK"
	case 10:
		return "LISTEN"
	case 11:
		return "CLOSING"
	}
	return "?"
}

// DecodeTCPInfo разбирает байты TCP_INFO (b — ровно столько, сколько отдало
// ядро, в порядке байт машины). Короче tiBaseLen — недостающие поля нулевые
// (как прежде с unix.TCPInfo); HasAcked/HasNotSent/HasReceived — поле отдано.
func DecodeTCPInfo(b []byte) TCPInfo {
	var buf [tiNotSent + 4]byte
	n := copy(buf[:], b)
	u8 := func(off int) uint8 { return buf[off] }
	u32 := func(off int) uint32 { return binary.NativeEndian.Uint32(buf[off:]) }
	u64 := func(off int) uint64 { return binary.NativeEndian.Uint64(buf[off:]) }
	ms := func(off int) time.Duration { return time.Duration(u32(off)) * time.Millisecond }
	info := TCPInfo{
		State:        u8(tiState),
		Retransmits:  u8(tiRetransmits),
		Probes:       u8(tiProbes),
		Backoff:      u8(tiBackoff),
		RTT:          time.Duration(u32(tiRTT)) * time.Microsecond,
		Unacked:      u32(tiUnacked),
		Retrans:      u32(tiRetrans),
		TotalRetrans: u32(tiTotalRetrans),
		Sacked:       u32(tiSacked),
		Lost:         u32(tiLost),
		RTO:          time.Duration(u32(tiRTO)) * time.Microsecond,
		SndMSS:       u32(tiSndMSS),
		LastDataSent: ms(tiLastDataSent),
		LastDataRecv: ms(tiLastDataRecv),
		LastAckRecv:  ms(tiLastAckRecv),
		HasAcked:     n >= tiBytesAcked+8,
		HasReceived:  n >= tiBytesReceived+8,
		HasNotSent:   n >= tiNotSent+4,
	}
	if info.HasAcked {
		info.BytesAcked = u64(tiBytesAcked)
	}
	if info.HasReceived {
		info.BytesReceived = u64(tiBytesReceived)
	}
	if info.HasNotSent {
		info.NotSent = u32(tiNotSent)
	}
	return info
}

// Keepalive — настройки keepalive сокета (SO_KEEPALIVE, TCP_KEEPIDLE,
// TCP_KEEPINTVL в секундах, TCP_KEEPCNT).
type Keepalive struct {
	On               bool
	Idle, Intvl, Cnt int
}

// KeepaliveSock — сокет, у которого можно прочитать и поменять keepalive
// (только Linux/Android; проба пути сторожа).
type KeepaliveSock interface {
	Keepalive() (Keepalive, error)
	// SetKeepalive ставит все четыре параметра. Включение — SO_KEEPALIVE первым,
	// TCP_KEEPIDLE последним: при уже включённом keepalive ядро пересчитывает
	// таймер от последнего приёма, и после тишины дольше Idle проба уходит сразу.
	SetKeepalive(k Keepalive) error
}
