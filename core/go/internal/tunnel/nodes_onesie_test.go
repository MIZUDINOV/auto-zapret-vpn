//go:build linux

package tunnel

import "testing"

// Обрыв Onesie по сроку — не событие здоровья узла (ни сторожа, ни итога).
func TestOnesieCutNoNodeEvent(t *testing.T) {
	for _, late := range []bool{false, true} {
		for _, fromEnd := range []bool{false, true} {
			if ev, ok := nodeEvent(vOnesieCut, late, fromEnd); ok {
				t.Fatalf("late=%v fromEnd=%v: событие %v", late, fromEnd, ev)
			}
		}
	}
}
