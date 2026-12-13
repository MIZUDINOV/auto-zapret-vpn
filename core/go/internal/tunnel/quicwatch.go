package tunnel

// Чистая логика без gVisor: файл без build-тега, тесты идут и на Windows.

import (
	"fmt"
	"time"
)

// Пороги детектора «QUIC без ответа» (план, шаг 2.5; по мотивам zapret2:
// UDP ≥ 4 пакетов вверх при ≤ 1 вниз — признак блокировки).
const (
	quicSilentEarly   = 500 * time.Millisecond // окно для «ответа нет совсем»
	quicSilentUpPkts  = 4
	quicSilentMaxDown = 1
	quicStallQuiet    = 1500 * time.Millisecond // тишина вниз при продолжающейся отправке
	quicStallMaxBytes = 2 << 10                 // меньше этого вниз — рукопожатие не прошло
)

// quicState — снимок счётчиков потока для детектора.
// Start — время первой датаграммы приложения (а не начала обработки: ожидание
// ответа системы о владельце не должно входить в окно ответа сервера).
type quicState struct {
	Start            time.Time
	QUICInitial      bool // первая датаграмма — длинный заголовок QUIC (первый байт 11xxxxxx)
	UpPkts, DownPkts int64
	DownBytes        int64
	LastUp, LastDown time.Time // нулевое время — передачи не было
}

// quicSilent: похоже ли, что QUIC-поток блокируется. Возвращает причину для журнала.
//   - за первые 500 мс ушло ≥ 4 пакета, а пришло ≤ 1 — ответа нет;
//   - вниз пришло < 2 КБ, вниз тихо > 1,5 с, а приложение продолжает слать — рукопожатие встало.
func quicSilent(s quicState, now time.Time) (bool, string) {
	if s.Start.IsZero() || !s.QUICInitial {
		return false, "" // приложение ещё ничего не слало или это не QUIC (WebRTC, TURN)
	}
	age := now.Sub(s.Start)
	if age >= quicSilentEarly && s.UpPkts >= quicSilentUpPkts && s.DownPkts <= quicSilentMaxDown {
		return true, fmt.Sprintf("за %d мс ушло %d пакетов, пришло %d", age.Milliseconds(), s.UpPkts, s.DownPkts)
	}
	lastDown := s.LastDown
	if lastDown.IsZero() {
		lastDown = s.Start
	}
	quiet := now.Sub(lastDown)
	sending := !s.LastUp.IsZero() && s.LastUp.After(lastDown) && now.Sub(s.LastUp) < quicStallQuiet
	if s.UpPkts >= 2 && s.DownBytes < quicStallMaxBytes && quiet > quicStallQuiet && sending {
		return true, fmt.Sprintf("вниз %d Б и тишина %d мс, приложение продолжает слать", s.DownBytes, quiet.Milliseconds())
	}
	return false, ""
}

// Заморозка QUIC после рукопожатия (правило fake): рукопожатие прошло (вниз
// ≥ 2 КБ), но поток встал, не дойдя до данных — ТСПУ на кэш-узлах замораживает
// QUIC на ~10 КБ так же, как TCP (2026-12-13).
const (
	quicFrozenQuiet = 1500 * time.Millisecond
	quicFrozenMax   = 64 << 10
)

// quicFrozen: вниз пришло от 2 до 64 КБ, вниз тихо > 1,5 с, а приложение
// продолжает слать (ждёт данных).
func quicFrozen(s quicState, now time.Time) (bool, string) {
	if s.Start.IsZero() || !s.QUICInitial || s.LastDown.IsZero() {
		return false, ""
	}
	quiet := now.Sub(s.LastDown)
	sending := !s.LastUp.IsZero() && s.LastUp.After(s.LastDown) && now.Sub(s.LastUp) < quicFrozenQuiet
	if s.DownBytes >= quicStallMaxBytes && s.DownBytes < quicFrozenMax && quiet > quicFrozenQuiet && sending {
		return true, fmt.Sprintf("вниз %d КБ и встал на %d мс, приложение продолжает слать", s.DownBytes>>10, quiet.Milliseconds())
	}
	return false, ""
}
