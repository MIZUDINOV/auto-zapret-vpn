package stats

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	cases := map[string]error{
		"protect":     fmt.Errorf("dial: %w", ErrProtect),
		"refused":     &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		"unreachable": &net.OpError{Op: "dial", Err: syscall.ENETUNREACH},
		"timeout":     context.DeadlineExceeded,
		"canceled":    context.Canceled,
		"other":       fmt.Errorf("boom"),
	}
	for want, err := range cases {
		if got := Classify(err); got != want {
			t.Errorf("Classify(%v) = %s, want %s", err, got, want)
		}
	}
}

func TestDialTimeoutIsClassified(t *testing.T) {
	// 192.0.2.0/24 (TEST-NET-1) не маршрутизируется: получаем таймаут или «недоступно».
	d := net.Dialer{Timeout: 50 * time.Millisecond}
	_, err := d.Dial("tcp", "192.0.2.1:9")
	if err == nil {
		t.Skip("unexpectedly connected")
	}
	if r := Classify(err); r != "timeout" && r != "unreachable" {
		t.Fatalf("got %s for %v", r, err)
	}
}

func TestCounters(t *testing.T) {
	var c Counters
	c.DialError(context.DeadlineExceeded)
	c.DialError(ErrProtect)
	c.BytesUp.Add(10)
	s := c.Snapshot()
	if s["dialTimeout"] != 1 || s["dialProtect"] != 1 || s["bytesUp"] != 10 {
		t.Fatalf("snapshot %+v", s)
	}
}

func TestSnapshotHasEveryCounter(t *testing.T) {
	var c Counters
	s := c.Snapshot()
	for _, k := range []string{"quicRejected", "quicFallbacks", "dnsTypeA", "dnsTypeAAAA", "tcpTotal", "echSeen", "ownerUnknown", "blocked", "halfCloseIdles", "dnsBlockedByResolver",
		"onesieSeen", "onesieKnown", "onesieWouldCut", "onesieCut", "onesieSelfEnd", "onesieSpared", "onesieRepeat", "onesieRetryAfterCut", "onesieSaveMsSum", "onesieSaveN", "onesieLearned", "onesieSparedKill", "onesieSpareServed", "onesieSpareSilent",
		"pathProbeDead", "pathProbeAliveSilent", "pathProbeNoKeepaliveAck", "pathProbeAliveData", "pathProbeNoData", "pathProbeLimited", "pathProbeBusy",
		"liveQrSeen", "liveQrQuarRight", "liveQrQuarWrong", "liveQrQuarUnknown", "liveQrSuspRight", "liveQrSuspWrong", "liveQrSuspUnknown", "liveQrSaveMsSum", "liveQrSaveN",
		"liveQrReqHealthy", "liveQrReqProbation", "liveQrKilled", "liveQrKilledSusp", "liveQrLimited", "liveQrLateData"} {
		if _, ok := s[k]; !ok {
			t.Errorf("snapshot lacks %q", k)
		}
	}
	if camel("QUICRejected") != "quicRejected" || camel("DNSTypeA") != "dnsTypeA" || camel("BytesUp") != "bytesUp" || camel("ECHSeen") != "echSeen" {
		t.Fatal("camel")
	}
}
