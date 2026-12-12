package journal

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dev.zvpn/core/internal/logx"
)

func entry(msg string) logx.Entry {
	return logx.Entry{Time: time.Now(), Level: logx.Info, Src: "core", Msg: msg}
}

func TestSinceAndFile(t *testing.T) {
	dir := t.TempDir()
	j, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	for i := 1; i <= 5; i++ {
		j.Write(entry(fmt.Sprintf("m%d", i)))
	}
	got := j.Since(3, 0)
	if len(got) != 2 || got[0].Msg != "m4" || got[1].Seq != 5 {
		t.Fatalf("since: %+v", got)
	}
	if got := j.Since(0, 2); len(got) != 2 || got[1].Msg != "m5" {
		t.Fatalf("max: %+v", got)
	}
	j.Flush()
	b, _ := os.ReadFile(filepath.Join(dir, curName))
	if !strings.Contains(string(b), " I core m5\n") {
		t.Fatalf("file: %q", b)
	}
}

func TestRingWrapsAround(t *testing.T) {
	j, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	for i := 0; i < ringCap+10; i++ {
		j.Write(entry("x"))
	}
	all := j.Since(0, 0)
	if len(all) != ringCap || all[0].Seq != 11 || all[len(all)-1].Seq != ringCap+10 {
		t.Fatalf("len=%d first=%d last=%d", len(all), all[0].Seq, all[len(all)-1].Seq)
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	j, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	big := strings.Repeat("a", 1000)
	for i := 0; i < fileMax/1000+50; i++ {
		j.Write(entry(big))
	}
	if files := j.Files(); len(files) != 2 {
		t.Fatalf("files: %v", files)
	}
}

func TestEveryCollapsesRepeats(t *testing.T) {
	logx.ResetLimits()
	var got []string
	logx.SetSinks(func(e logx.Entry) { got = append(got, e.Msg) })
	for i := 0; i < 5; i++ {
		logx.Every("k", 100*time.Millisecond, logx.Info, "fail")
	}
	time.Sleep(120 * time.Millisecond)
	logx.Every("k", 100*time.Millisecond, logx.Info, "fail")
	if len(got) != 2 || !strings.Contains(got[1], "+4") {
		t.Fatalf("got %q", got)
	}
}
