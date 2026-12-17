//go:build linux

package tunnel

// Склейка туннеля с кэшем здоровья узлов (internal/nodehealth, этап 2 плана
// docs/plan-node-health-2026-12-14.md): отказ на SYN узлу в карантине (RST без
// подключения — приложение быстрее уходит на запасной узел), события сторожа →
// здоровье узла, журнал переходов, счётчики.

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"dev.zvpn/core/internal/logx"
	"dev.zvpn/core/internal/nodehealth"
	"dev.zvpn/core/internal/policy"
)

// nodeCtx — соединение с видеоузлом под учётом здоровья.
type nodeCtx struct {
	ok     bool
	key    nodehealth.Key
	conn   uint64
	shadow bool // допущено, хотя режим on отказал бы: исход — только в точность тени
	q, c   nodehealth.Mode
	probe  bool // занят слот пробы — освободить ConnEnd
	// Пишут горутины relay (активность), сторожа и обработчика — атомики.
	lastSrv    atomic.Int64 // UnixNano последнего EvServed (не чаще раза в секунду)
	shadowDone atomic.Bool  // исход тени уже учтён: один на соединение
	hardDone   atomic.Bool  // жёсткое событие соединения уже отправлено
}

// nodeModes — режимы кэша здоровья узлов. Карантин включён по умолчанию (ABBA
// 2026-12-14: Jojo — тапы ≤3 с 11/20 против 4/20 в тени, Tele2 — Shorts ≤2 с 13/20
// против 6/20, ухудшений нет); откат — watch.quarantine: observe|off.
// Хронический уровень — выключен (этап 4).
func nodeModes(wm policy.Watch) (q, c nodehealth.Mode) {
	return nodehealth.ParseMode(wm.Quarantine, nodehealth.On), nodehealth.ParseMode(wm.Chronic, nodehealth.Off)
}

// allNodes — все DNS-имена IP — узлы раздачи группы (иначе отказ на SYN недопустим).
func allNodes(g *policy.Group, names []string) bool {
	if len(names) == 0 {
		return false
	}
	for _, n := range names {
		if !g.IsNode(n) {
			return false
		}
	}
	return true
}

// admitNode решает на SYN: пропустить, отказать (RST) или пустить пробой.
// refuse=true — вызывающий отвечает приложению RST и выходит.
func (t *Tunnel) admitNode(nc *nodeCtx, pol *policy.Engine, in policy.Input, label policy.Label, dec policy.Decision, dst netip.AddrPort) (refuse bool) {
	s := t.cfg.Nodes
	if s == nil || dst.Port() != 443 {
		return false
	}
	names := in.DNSNames
	g := pol.Group(label.Service, label.Group)
	if !(dec.Bypass && g.IsMedia() && !in.DNSPartial && allNodes(g, names)) {
		// Наш DNS этот адрес не выдавал (у приложения свой кэш DNS): имя узла —
		// по SNI прошлых соединений к этому IP (на GGC имя ↔ IP один к одному).
		h := t.videoHost(t.netKey(), dst.Addr())
		if h == "" {
			return false
		}
		names = []string{h}
	}
	wm := pol.Watch()
	q, c := nodeModes(wm)
	if q == nodehealth.Off {
		return false
	}
	// Правки настроек: список исключений — только из действующих (обработчик со
	// старыми настройками не должен затереть новый список).
	if cur := t.cfg.Policy.Load(); cur == pol && t.nodePol.Load() != pol {
		t.nodePol.Store(pol)
		s.SetExempt(wm.NodeExempt)
	}
	*nc = nodeCtx{ok: true, key: nodehealth.Key{Net: t.netKey(), IP: dst.Addr()}, conn: s.NextConn(), q: q, c: c}
	d := s.Admit(nc.key, names, nc.conn, q, c)
	nc.probe = d.Action == nodehealth.Probe || d.Would == nodehealth.Probe
	switch {
	case d.Action == nodehealth.Refuse:
		logx.Every("node-refuse "+dst.Addr().String(), 10*time.Second, logx.Info,
			"узел %s @%s: отказ на SYN (%s, осталось %s, отказ №%d) — %s", dst.Addr(), nc.key.Net, d.State,
			d.Left.Round(time.Second), d.N, d.Reason)
		return true
	case d.Would == nodehealth.Refuse:
		nc.shadow = true
		logx.Every("node-shadow "+dst.Addr().String(), 10*time.Second, logx.Info,
			"узел %s @%s: тень — отказал бы на SYN (%s, осталось %s) — %s", dst.Addr(), nc.key.Net, d.State,
			d.Left.Round(time.Second), d.Reason)
	case d.Action == nodehealth.Probe:
		logx.Infof("узел %s @%s: проба (%s) — %s", dst.Addr(), nc.key.Net, d.State, d.Reason)
	}
	return false
}

// nodeSeen — SNI соединения (каноническое имя записи). Соединение к видеоузлу,
// не опознанному на SYN (без DNS-имён), берётся на учёт здесь — без отказа.
func (t *Tunnel) nodeSeen(nc *nodeCtx, pol *policy.Engine, label policy.Label, dst netip.AddrPort, host string) {
	s := t.cfg.Nodes
	if g := pol.Group(label.Service, label.Group); s == nil || !g.IsMedia() || !g.IsNode(host) {
		return
	}
	if !nc.ok {
		q, c := nodeModes(pol.Watch())
		if q == nodehealth.Off {
			return
		}
		*nc = nodeCtx{ok: true, key: nodehealth.Key{Net: t.netKey(), IP: dst.Addr()}, conn: s.NextConn(), q: q, c: c}
	}
	t.rememberVideoHost(nc.key, host)
	s.Seen(nc.key, host, nc.conn)
}

// videoHost / rememberVideoHost — имя видеоузла по IP в сети (из SNI).
func (t *Tunnel) videoHost(nk string, ip netip.Addr) string {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	return t.vhosts[nk+"|"+ip.String()]
}

func (t *Tunnel) rememberVideoHost(k nodehealth.Key, host string) {
	t.hopsMu.Lock()
	defer t.hopsMu.Unlock()
	if len(t.vhosts) > 4096 {
		clear(t.vhosts)
	}
	t.vhosts[k.Net+"|"+k.IP.String()] = host
}

// nodeEnd — соединение закрыто: освободить слот пробы.
func (t *Tunnel) nodeEnd(nc *nodeCtx) {
	if nc.ok && nc.probe {
		t.cfg.Nodes.ConnEnd(nc.key, nc.conn)
	}
}

// nodeReport — событие сторожа для здоровья узла; переходы — в журнал.
func (t *Tunnel) nodeReport(nc *nodeCtx, ev nodehealth.Event, why string) {
	if !nc.ok {
		return
	}
	if ev == nodehealth.EvServed { // данные — не чаще раза в секунду на соединение
		now := time.Now().UnixNano()
		if last := nc.lastSrv.Load(); now-last < int64(time.Second) || !nc.lastSrv.CompareAndSwap(last, now) {
			return
		}
	} else if ev.Hard() && nc.hardDone.Swap(true) {
		return // одна жёсткая смерть на соединение (сторож или итог)
	}
	if nc.shadow && nc.shadowDone.Swap(true) {
		return // тень: один исход на соединение — первый (данные или смерть)
	}
	ch := t.cfg.Nodes.Report(nc.key, nc.conn, ev, nc.shadow, nc.q, nc.c)
	switch {
	case ch.Veto != "":
		logx.Every("node-veto "+nc.key.IP.String(), 10*time.Second, logx.Info,
			"узел %s @%s: в карантин не ставим — %s (событие: %s, %s)", nc.key.IP, nc.key.Net, ch.Veto, ev, why)
	case ch.From != ch.To:
		ttl := ""
		if ch.TTL > 0 {
			ttl = fmt.Sprintf(" на %s", ch.TTL.Round(time.Second))
		}
		mode := ""
		if nc.q == nodehealth.Observe {
			mode = " [тень: отказов не будет]"
		}
		logx.Infof("узел %s @%s: %s → %s%s (уровень %d) — %s: %s%s", nc.key.IP, nc.key.Net, ch.From, ch.To, ttl,
			ch.Level, ev, why, mode)
	}
}

// nodeActive — по соединению идут данные (крупный кусок): узел жив. Вызывается
// из relay (горячий путь): дальше — не чаще раза в секунду на соединение.
func (t *Tunnel) nodeActive(nc *nodeCtx, n int, now time.Time) {
	if !nc.ok || n < nodeActiveChunk || now.UnixNano()-nc.lastSrv.Load() < int64(time.Second) {
		return
	}
	t.nodeReport(nc, nodehealth.EvServed, "идут данные")
}

// nodeActiveChunk — кусок вниз от этого размера — данные (служебные записи мельче).
const nodeActiveChunk = 4 << 10

// liveNodeLookup — узел соединения для карантина открытого соединения
// (livequar.go): уровень — снимок кэша здоровья (Store.Peek) с режимами и пробой
// соединения, предел RST — на узел.
type liveNodeLookup struct {
	t  *Tunnel
	nc *nodeCtx
}

func (l liveNodeLookup) State() liveNode {
	return classifyLive(l.t.cfg.Nodes.Peek(l.nc.key), l.nc.q, l.nc.c, l.nc.probe)
}

func (l liveNodeLookup) TakeKill(now time.Time) bool {
	return l.t.liveKills.take(l.nc.key, now, liveKillGap)
}

// nodeEvent — вид события здоровья узла по вердикту сторожа.
func nodeEvent(k verdictKind, late, fromEnd bool) (nodehealth.Event, bool) {
	switch k {
	case vD1:
		return nodehealth.EvD1, true
	case vD2None:
		if fromEnd && late {
			return nodehealth.EvSilentAbort, true
		}
		return nodehealth.EvD2None, true
	case vD2Hdr:
		return nodehealth.EvD2Hdr, true
	case vD3:
		return nodehealth.EvD3, true
	case vLateStall:
		return nodehealth.EvLateStall, true
	}
	return 0, false
}

// SyncNodeStats переносит счётчики кэша здоровья (живёт дольше туннеля) в
// счётчики сеанса: разница с базой на момент старта туннеля. Вызывается при
// запросе статистики, не на горячем пути.
func (t *Tunnel) SyncNodeStats() {
	if t.cfg.Nodes == nil {
		return
	}
	cur := t.cfg.Nodes.Stats()
	b := t.nodeBase
	s := nodehealth.StatsSnapshot{
		NodeStrikes: cur.NodeStrikes - b.NodeStrikes, NodeQuarantines: cur.NodeQuarantines - b.NodeQuarantines,
		NodeChronic: cur.NodeChronic - b.NodeChronic, NodeRefused: cur.NodeRefused - b.NodeRefused,
		NodeRefusedChronic: cur.NodeRefusedChronic - b.NodeRefusedChronic, NodeShadowRefuse: cur.NodeShadowRefuse - b.NodeShadowRefuse,
		NodeShadowDead: cur.NodeShadowDead - b.NodeShadowDead, NodeShadowServed: cur.NodeShadowServed - b.NodeShadowServed,
		NodeInsistProbe: cur.NodeInsistProbe - b.NodeInsistProbe, NodeProbeOK: cur.NodeProbeOK - b.NodeProbeOK,
		NodeProbeFail: cur.NodeProbeFail - b.NodeProbeFail, NodeVeto: cur.NodeVeto - b.NodeVeto,
		NodeOverCap: cur.NodeOverCap - b.NodeOverCap, NodeBreaker: cur.NodeBreaker - b.NodeBreaker,
		NodeSkipActive: cur.NodeSkipActive - b.NodeSkipActive, NodeLoaded: cur.NodeLoaded,
		NodeRefusingNow: cur.NodeRefusingNow,
	}
	st := t.cfg.Stats
	st.NodeStrikes.Store(int64(s.NodeStrikes))
	st.NodeQuarantines.Store(int64(s.NodeQuarantines))
	st.NodeChronic.Store(int64(s.NodeChronic))
	st.NodeRefused.Store(int64(s.NodeRefused))
	st.NodeRefusedChronic.Store(int64(s.NodeRefusedChronic))
	st.NodeShadowRefuse.Store(int64(s.NodeShadowRefuse))
	st.NodeShadowDead.Store(int64(s.NodeShadowDead))
	st.NodeShadowServed.Store(int64(s.NodeShadowServed))
	st.NodeInsistProbe.Store(int64(s.NodeInsistProbe))
	st.NodeProbeOK.Store(int64(s.NodeProbeOK))
	st.NodeProbeFail.Store(int64(s.NodeProbeFail))
	st.NodeVeto.Store(int64(s.NodeVeto))
	st.NodeOverCap.Store(int64(s.NodeOverCap))
	st.NodeBreaker.Store(int64(s.NodeBreaker))
	st.NodeSkipActive.Store(int64(s.NodeSkipActive))
	st.NodeLoaded.Store(int64(s.NodeLoaded))
	st.NodeRefusingNow.Store(int64(s.NodeRefusingNow))
}
