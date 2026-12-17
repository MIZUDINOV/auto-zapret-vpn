package tunnel

import (
	"testing"
	"time"
)

const swLimit = 2500 * time.Millisecond

func TestServerWatch(t *testing.T) {
	var w serverWatch
	t0 := time.Unix(1_800_000_000, 0)
	w.observeUp(1500, t0) // ClientHello — до ответа сервера не запрос
	if w.dead(t0.Add(time.Hour), time.Second) {
		t.Fatal("ClientHello is armed only via armHello")
	}
	w.observeDown(5000) // ServerHello и сертификаты
	w.observeUp(80, t0) // Finished — служебное
	if w.dead(t0.Add(time.Hour), time.Second) {
		t.Fatal("no request yet")
	}
	w.observeUp(3000, t0.Add(time.Second)) // запрос видео
	if w.dead(t0.Add(3*time.Second), swLimit) {
		t.Fatal("2 s without answer is not dead yet")
	}
	if !w.dead(t0.Add(4*time.Second), swLimit) {
		t.Fatal("3 s without answer → dead")
	}
	w.observeDown(100) // ответ пошёл (не strict: любые байты)
	if w.dead(t0.Add(time.Hour), time.Second) {
		t.Fatal("answered")
	}
}

// Кэш-узел провайдера через сервер, замер 2026-12-17: на ClientHello — ни
// байта (↓0 Б за 2 мин). Ответ на ClientHello — любые байты.
func TestServerWatchHelloUnanswered(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	var w serverWatch
	w.armHello(t0)
	if w.dead(t0.Add(2*time.Second), swLimit) {
		t.Fatal("2 s — not yet")
	}
	if !w.dead(t0.Add(3*time.Second), swLimit) {
		t.Fatal("ClientHello without any answer → dead")
	}
	var ok serverWatch
	ok.armHello(t0)
	ok.observeDown(130) // ServerHello PSK — маленький, но ответ
	if ok.dead(t0.Add(time.Hour), swLimit) {
		t.Fatal("server answered the ClientHello")
	}
}

// Рукопожатие PSK (↓ < 1 КБ): запрос после него взводит сторож (раньше
// требовался 1 КБ ответа сервера, и сторож не взводился вовсе).
func TestServerWatchPSKRequest(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	var w serverWatch
	w.armHello(t0)
	w.observeDown(220)                             // ServerHello+EE+Finished (PSK)
	w.observeUp(900, t0.Add(310*time.Millisecond)) // запрос видео
	if !w.dead(t0.Add(3*time.Second), swLimit) {
		t.Fatal("request after a small PSK handshake, no answer → dead")
	}
}

// Соединение, открытое плеером заранее (телефон 2026-12-17, узлы Google через
// сервер): после рукопожатия — только пролог и SETTINGS HTTP/2 (~560 Б), в
// ответ — служебные записи (< 1 КБ), дальше тишина. Это не мёртвый узел.
func TestServerWatchPreconnectIdle(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	var w serverWatch
	w.armHello(t0)
	w.observeDown(5600)                            // рукопожатие (PQ, сертификаты)
	w.observeUp(566, t0.Add(308*time.Millisecond)) // пролог HTTP/2 + SETTINGS
	w.observeDown(300)                             // SETTINGS сервера и билеты
	if w.dead(t0.Add(time.Hour), swLimit) {
		t.Fatal("idle preconnected connection must not be dead")
	}
}
