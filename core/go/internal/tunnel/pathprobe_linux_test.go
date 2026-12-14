//go:build linux

package tunnel

import (
	"context"
	"strings"
	"testing"
	"time"

	"dev.zvpn/core/internal/desync"
	"dev.zvpn/core/internal/stats"
)

// Проба на эпизод: быстрый D2-заголовки в тени не пробуется, тот же запрос —
// один раз, следующий — только после конца прежней (иначе PathProbeBusy).
func TestPathProbePerEpisode(t *testing.T) {
	tn := &Tunnel{cfg: Config{Stats: &stats.Counters{}}, ctx: context.Background()}
	hang := snapAt(0, func(i *desync.TCPInfo) { i.Unacked = 2 }).TCPInfo // без keepalive
	w := &bypassWatch{sock: &fakeKASock{infos: []desync.TCPInfo{hang}}}
	done := make(chan struct{})
	tn.pathProbeStart(w, verdict{Kind: vD2Hdr, Act: actShadow, Pos: 1, Fast: true}, done)
	if w.probe.Load() != nil {
		t.Fatal("проба на тени быстрого D2-заголовки")
	}
	tn.pathProbeStart(w, verdict{Kind: vD2None, Act: actShadow, Pos: 1}, done)
	p1 := w.probe.Load()
	if p1 == nil {
		t.Fatal("нет пробы")
	}
	tn.pathProbeStart(w, verdict{Kind: vD3, Act: actShadow, Pos: 2}, done)
	if w.probe.Load() != p1 || tn.cfg.Stats.PathProbeBusy.Load() != 1 {
		t.Fatal("вторая проба при идущей")
	}
	close(done) // конец соединения — проба кончается
	select {
	case <-p1.fin:
	case <-time.After(time.Second):
		t.Fatal("проба не кончилась")
	}
	tn.pathProbeStart(w, verdict{Kind: vD2None, Act: actShadow, Pos: 1}, done)
	if w.probe.Load() != p1 {
		t.Fatal("вторая проба того же эпизода")
	}
	tn.pathProbeStart(w, verdict{Kind: vD3, Act: actKill, Pos: 3}, done)
	p3 := w.probe.Load()
	if p3 == p1 || p3.prev != p1 || tn.cfg.Stats.PathProbeBusy.Load() != 1 {
		t.Fatal("проба следующего эпизода")
	}
	if s := p3.summary(0); !strings.HasPrefix(s, "проба пути №1 D2-пусто: нет данных: мало времени; проба пути №3 D3 ") ||
		!strings.HasSuffix(s, ": нет данных: убит") {
		t.Fatalf("summary %q", s)
	}
}
