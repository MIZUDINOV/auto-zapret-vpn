package nodehealth

import "time"

// NodeView — снимок записи узла для чтения (Peek): уровень и то, что мешало бы
// отказу на SYN. Known=false — записи нет (узел здоров).
type NodeView struct {
	Known   bool
	State   State
	Left    time.Duration // до конца срока подозрения/карантина/испытания/хронического
	Level   uint8         // хронический уровень L0–L3
	Exempt  bool          // в списке исключений watch.nodeExempt
	OverCap bool          // отказывающий сверх лимита сети: не отказывает
	Breaker bool          // предохранитель сети: отказов нет
	Active  bool          // данные за последние ActiveGrace: отказа на SYN не было бы
}

// Peek — текущий уровень узла k без событий и решений: ни отказов, ни
// счётчиков, ни проб. Переходы по времени применяются лениво (как в Admit и
// Counts) — это не меняет смысла записи. Потокобезопасно: одна блокировка-лист
// и поиск в карте, без аллокаций.
func (s *Store) Peek(k Key) NodeView {
	now := s.clk.Now()
	s.mu.Lock()
	defer s.unlock()
	e := s.lookup(k, now)
	if e == nil {
		return NodeView{}
	}
	v := NodeView{Known: true, State: e.state, Level: e.level, Exempt: s.isExempt(e), OverCap: e.overCap,
		Breaker: now < e.ns.breakerUntil, Active: now-e.lastServed < int64(s.p.ActiveGrace)}
	if e.until > now {
		v.Left = time.Duration(e.until - now)
	}
	return v
}
