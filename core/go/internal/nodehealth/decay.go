package nodehealth

import (
	"math"
	"time"
)

// decayed — затухающий счётчик с полураспадом (served10, hard10, served60, judged60).
type decayed struct {
	v  float32
	at int64
}

func (d decayed) get(now int64, half time.Duration) float64 {
	if d.v == 0 {
		return 0
	}
	dt := now - d.at
	if dt <= 0 {
		return float64(d.v)
	}
	return float64(d.v) * math.Exp2(-float64(dt)/float64(half))
}

func (d *decayed) add(now int64, x float64, half time.Duration) {
	d.v = float32(d.get(now, half) + x)
	d.at = now
}

// tokenBucket — глобальный предел отказов: rate в минуту, запас rate.
type tokenBucket struct {
	tokens float64
	at     int64
	init   bool
}

func (b *tokenBucket) take(now int64, perMin int) bool {
	burst := float64(perMin)
	if !b.init {
		b.tokens, b.at, b.init = burst, now, true
	}
	if dt := now - b.at; dt > 0 {
		b.tokens = math.Min(burst, b.tokens+float64(dt)*burst/float64(time.Minute))
		b.at = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
