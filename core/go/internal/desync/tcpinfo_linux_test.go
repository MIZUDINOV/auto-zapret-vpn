//go:build linux

package desync

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Смещения tcpinfo.go совпадают с unix.TCPInfo (та же struct tcp_info).
func TestTCPInfoOffsetsMatchUnix(t *testing.T) {
	var ti unix.TCPInfo
	for name, c := range map[string][2]uintptr{
		"state":          {tiState, unsafe.Offsetof(ti.State)},
		"retransmits":    {tiRetransmits, unsafe.Offsetof(ti.Retransmits)},
		"probes":         {tiProbes, unsafe.Offsetof(ti.Probes)},
		"backoff":        {tiBackoff, unsafe.Offsetof(ti.Backoff)},
		"rto":            {tiRTO, unsafe.Offsetof(ti.Rto)},
		"snd_mss":        {tiSndMSS, unsafe.Offsetof(ti.Snd_mss)},
		"unacked":        {tiUnacked, unsafe.Offsetof(ti.Unacked)},
		"sacked":         {tiSacked, unsafe.Offsetof(ti.Sacked)},
		"lost":           {tiLost, unsafe.Offsetof(ti.Lost)},
		"retrans":        {tiRetrans, unsafe.Offsetof(ti.Retrans)},
		"last_data_sent": {tiLastDataSent, unsafe.Offsetof(ti.Last_data_sent)},
		"last_data_recv": {tiLastDataRecv, unsafe.Offsetof(ti.Last_data_recv)},
		"last_ack_recv":  {tiLastAckRecv, unsafe.Offsetof(ti.Last_ack_recv)},
		"rtt":            {tiRTT, unsafe.Offsetof(ti.Rtt)},
		"total_retrans":  {tiTotalRetrans, unsafe.Offsetof(ti.Total_retrans)},
		"bytes_acked":    {tiBytesAcked, unsafe.Offsetof(ti.Bytes_acked)},
		"bytes_received": {tiBytesReceived, unsafe.Offsetof(ti.Bytes_received)},
		"notsent_bytes":  {tiNotSent, unsafe.Offsetof(ti.Notsent_bytes)},
	} {
		if c[0] != c[1] {
			t.Errorf("%s: %d, в unix.TCPInfo %d", name, c[0], c[1])
		}
	}
}
