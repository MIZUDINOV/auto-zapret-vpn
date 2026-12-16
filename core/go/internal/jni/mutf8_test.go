package jni

import (
	"testing"
	"unicode/utf8"
)

func TestModifiedRoundTrip(t *testing.T) {
	cases := []string{
		"",
		"обычный текст ASCII",
		"Дом 🏠 и 👍🏽",
		"с\x00нулём",
		"𝄞 музыка",
	}
	for _, s := range cases {
		m := ToModified(s)
		for i := 0; i < len(m); i++ {
			if m[i] >= 0xF0 || m[i] == 0 {
				t.Fatalf("%q: modified form has 4-byte lead or raw NUL: % x", s, m)
			}
		}
		if got := FromModified(m); got != s {
			t.Fatalf("round trip %q → % x → %q", s, m, got)
		}
	}
}

func TestModifiedKnownBytes(t *testing.T) {
	// U+1F3E0 (🏠) = D83C DFE0 → ED A0 BC ED BF A0
	if got := ToModified("🏠"); got != "\xED\xA0\xBC\xED\xBF\xA0" {
		t.Fatalf("% x", got)
	}
	if got := FromModified("x\xED\xA0\xBC\xED\xBF\xA0y"); got != "x🏠y" {
		t.Fatalf("%q", got)
	}
}

func TestInvalidInput(t *testing.T) {
	// Невалидный UTF-8 не роняет и даёт валидную строку на выходе.
	if got := ToModified("a\xFFb"); !utf8.ValidString(got) || got != "a�b" {
		t.Fatalf("%q", got)
	}
	// Одинокая половина пары остаётся (как RuneError по байтам), без паники.
	if got := FromModified("a\xED\xA0\xBCb"); !utf8.ValidString(got) {
		t.Fatalf("%q", got)
	}
}
