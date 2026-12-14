package nodehealth

import "time"

var chronicReason = [4]string{"хронический", "хронический L1", "хронический L2", "хронический L3"}

// Admit — решение для нового TCP-соединения к узлу k (SYN). dnsNames — имена,
// под которыми DNS выдавал этот IP: отказ только если каноническое имя записи
// совпадает с одним из них. Горячий путь: когда ни в одной сети никто не
// отказывает — одна атомарная загрузка, без аллокаций.
func (s *Store) Admit(k Key, dnsNames []string, conn uint64, q, chronic Mode) Decision {
	if q == Off || s.refusing.Load() <= 0 {
		return Decision{}
	}
	return s.admitSlow(k, dnsNames, conn, q, chronic)
}

func (s *Store) admitSlow(k Key, dnsNames []string, conn uint64, q, chronic Mode) Decision {
	p := &s.p
	now := s.clk.Now()
	s.mu.Lock()
	defer s.unlock()
	e := s.lookup(k, now)
	if chronic == Off && s.chronicOff(s.nets[k.Net], e, now) {
		return Decision{State: e.state, Reason: whyChronicOff}
	}
	if e == nil {
		return Decision{}
	}
	d := Decision{State: e.state}
	var m Mode
	switch e.state {
	case Quarantined:
		m = q
	case Chronic, ChronicProbe:
		m = chronic
	default:
		return d
	}
	if e.until > now {
		d.Left = time.Duration(e.until - now)
	}
	switch {
	case m == Off:
		d.Reason = "режим off"
		return d
	case e.overCap:
		// NodeOverCap считается при переходе (загрузка, карантин), не на каждый SYN.
		d.Reason = "сверх лимита сети"
		return d
	case e.canon == "":
		d.Reason = "нет канонического имени"
		return d
	case len(dnsNames) == 0:
		d.Reason = "нет DNS-имён"
		return d
	}
	match := false
	for _, n := range dnsNames {
		if CanonNode(n) == e.canon {
			match = true
			break
		}
	}
	if !match {
		// DNS называет за этим IP другой узел: переназначен, запись удаляется.
		s.remove(e)
		return Decision{Reason: "узел переназначен"}
	}
	switch {
	case s.isExempt(e):
		d.Reason = "в списке исключений"
		return d
	case now < e.ns.breakerUntil:
		d.Reason = "предохранитель сети"
		return d
	case now-e.lastServed < int64(p.ActiveGrace):
		s.c.skipActive.Add(1)
		d.Reason = "живой поток"
		return d
	}
	would := Refuse
	if e.state == ChronicProbe {
		switch {
		case e.probeConn == 0:
			would = Probe
			d.Reason = "проба хронического"
		case now-e.probeAt >= int64(p.ProbeHold):
			d.Reason = "проба висит дольше " + fmtDur(int64(p.ProbeHold))
			return d
		}
	} else if s.insists(e, now) {
		would = Probe
		s.c.insistProbe.Add(1)
		d.Reason = "приложение настаивает"
	}
	if would == Probe {
		e.probeConn, e.probeAt, e.lastProbe = conn, now, now
	} else {
		if !s.bucket.take(now, p.RefusePerMin) {
			s.c.rateLimited.Add(1)
			d.Reason = "глобальный предел отказов"
			return d
		}
		e.refusedAt[e.refusedIdx%uint8(len(e.refusedAt))] = now
		e.refusedIdx++
		e.refusals++
		d.N = e.refusals
		if e.state == Quarantined {
			d.Reason = "карантин"
		} else {
			d.Reason = chronicReason[e.level&3]
		}
	}
	d.Would = would
	if m == On {
		d.Action = would
	}
	switch {
	case d.Action == Refuse:
		s.c.refused.Add(1)
		if e.state != Quarantined {
			s.c.refusedChronic.Add(1)
		}
	case would == Refuse:
		s.c.shadowRefuse.Add(1)
	}
	return d
}

// insists — ≥InsistRefusals отказов этому IP за InsistWindow и последняя проба
// была не раньше InsistGap назад: приложение долбит узел, пропустим одну пробу.
func (s *Store) insists(e *entry, now int64) bool {
	if now-e.lastProbe < int64(s.p.InsistGap) {
		return false
	}
	n := 0
	for _, t := range e.refusedAt {
		if now-t < int64(s.p.InsistWindow) {
			n++
		}
	}
	return n >= s.p.InsistRefusals
}
