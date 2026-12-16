// Package jni — строки на границе с JNI. NewStringUTF и GetStringUTFChars
// работают с «modified UTF-8»: NUL записан как C0 80, а символ вне BMP (эмодзи) —
// суррогатной парой, каждая половина по 3 байта. Обычный UTF-8 с 4-байтовыми
// символами NewStringUTF не принимает (проверка JNI роняет процесс), а строки из
// GetStringUTFChars с эмодзи — невалидный UTF-8 для Go.
package jni

import (
	"strings"
	"unicode/utf8"
)

// ToModified — строка Go (UTF-8) → modified UTF-8 для NewStringUTF.
// Невалидные байты заменяются на U+FFFD.
func ToModified(s string) string {
	if !needsModified(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		switch {
		case r == 0:
			b.WriteString("\xC0\x80")
		case r > 0xFFFF:
			r -= 0x10000
			writeSurrogate(&b, 0xD800+(r>>10))
			writeSurrogate(&b, 0xDC00+(r&0x3FF))
		default:
			b.WriteRune(r) // RuneError для невалидных байтов — тоже 3 байта, BMP
		}
	}
	return b.String()
}

func needsModified(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == 0 || c >= 0xF0 {
			return true
		}
	}
	return !utf8.ValidString(s)
}

func writeSurrogate(b *strings.Builder, u rune) {
	b.WriteByte(byte(0xE0 | u>>12))
	b.WriteByte(byte(0x80 | (u>>6)&0x3F))
	b.WriteByte(byte(0x80 | u&0x3F))
}

// FromModified — modified UTF-8 из GetStringUTFChars → обычный UTF-8:
// суррогатные пары склеиваются в один символ, C0 80 — в NUL.
func FromModified(s string) string {
	if utf8.ValidString(s) {
		return s // ни эмодзи, ни NUL: modified UTF-8 совпадает с обычным
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if hi, ok := surrogateAt(s, i, 0xD800); ok {
			if lo, ok := surrogateAt(s, i+3, 0xDC00); ok {
				b.WriteRune(0x10000 + (hi-0xD800)<<10 + (lo - 0xDC00))
				i += 6
				continue
			}
		}
		if i+1 < len(s) && s[i] == 0xC0 && s[i+1] == 0x80 {
			b.WriteByte(0)
			i += 2
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		b.WriteRune(r)
		i += n
	}
	return b.String()
}

// surrogateAt — 3-байтовая половина суррогатной пары с началом base (D800 или DC00).
func surrogateAt(s string, i int, base rune) (rune, bool) {
	if i+2 >= len(s) || s[i] != 0xED || s[i+1]&0xC0 != 0x80 || s[i+2]&0xC0 != 0x80 {
		return 0, false
	}
	u := rune(s[i]&0x0F)<<12 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F)
	if u < base || u > base+0x3FF {
		return 0, false
	}
	return u, true
}
