package bypass

import "context"

// MaxHops — дальше не ищем: подделке с таким TTL всё равно не на что опереться.
const MaxHops = 24

// FindHops находит число хопов до сервера: наименьший TTL, с которым TCP-подключение
// доходит до сервера. probe(ttl) пробует подключиться с этим TTL: если по дороге
// TTL кончился, роутер отвечает ICMP Time Exceeded и подключение сразу падает
// (или истекает короткий срок, если роутер молчит). Двоичный поиск — 4–5 проб.
// 0 — не удалось (сервер не достижим и с MaxHops или ctx отменён).
func FindHops(ctx context.Context, probe func(ctx context.Context, ttl int) bool) int {
	return findHops(ctx, probe, 1, MaxHops)
}

// FindHopsGuess сначала проверяет догадку (число хопов до соседней подсети в
// этой сети) двумя пробами сразу: guess доходит, guess−1 — нет. Это один круг
// вместо 4–6 последовательных проб. Не сошлось — обычный поиск в сузившихся
// пределах.
func FindHopsGuess(ctx context.Context, probe func(ctx context.Context, ttl int) bool, guess int) int {
	if guess < 2 || guess > MaxHops {
		return FindHops(ctx, probe)
	}
	var at, below bool
	done := make(chan struct{})
	go func() { below = probe(ctx, guess-1); close(done) }()
	at = probe(ctx, guess)
	<-done
	switch {
	case ctx.Err() != nil:
		return 0
	case at && !below:
		return guess
	case !at:
		return findHops(ctx, probe, guess+1, MaxHops)
	default: // below дошло — сервер ближе
		return findHops(ctx, probe, 1, guess-1)
	}
}

func findHops(ctx context.Context, probe func(ctx context.Context, ttl int) bool, lo, hi int) int {
	maxTTL := hi
	for lo < hi && ctx.Err() == nil {
		mid := (lo + hi) / 2
		if probe(ctx, mid) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	if ctx.Err() != nil {
		return 0
	}
	if lo == maxTTL && !probe(ctx, maxTTL) {
		if maxTTL == MaxHops {
			return 0
		}
		return maxTTL + 1 // верхний предел — уже проверенная догадка: дошло на ней
	}
	return lo
}
