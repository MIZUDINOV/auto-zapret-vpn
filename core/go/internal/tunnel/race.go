package tunnel

// Гонка подключения в режиме AUTO (группа с обходом): прямой путь стартует
// сразу, путь через сервер — если прямой не подключился за hedge (несколько
// обычных времён подключения в этой сети). Побеждает первый подключившийся;
// приложение всё это время ждёт ответа на свой SYN и видит только задержку.
// Так блокировка по IP (SYN без ответа) стоит ~hedge + подключение к серверу,
// а не 2,5 с таймаута. Прямой путь, проигравший гонку, не бросаем: его итог
// (подключился позже — медленная сеть; таймаут/подложный RST — блокировка)
// приходит в Late для памяти неудач.
//
// Чистая логика без gVisor — тесты на любой ОС.

import (
	"context"
	"net"
	"time"

	"dev.zvpn/core/internal/logx"
)

type dialFunc func(ctx context.Context) (net.Conn, error)

// raceResult — итог гонки.
type raceResult struct {
	Conn      net.Conn
	Server    bool          // победил путь через сервер
	DirectErr error         // прямой путь уже завершился ошибкой (иначе nil)
	ServerErr error         // путь через сервер завершился ошибкой (иначе nil)
	Direct    time.Duration // сколько ждали прямой путь до итога или до победы сервера
	ServerAt  time.Duration // когда стартовал сервер (от начала гонки; 0 — не стартовал)
	ServerDur time.Duration // сколько подключался сервер
	Total     time.Duration // от начала до соединения
	// Late — итог прямого пути, проигравшего гонку (nil — прямой уже
	// завершён). Придёт ровно одно значение: nil — подключился позже (и уже
	// закрыт), иначе ошибка.
	Late <-chan lateDirect
}

type lateDirect struct {
	Err   error
	After time.Duration // от начала гонки
}

type dialOut struct {
	c   net.Conn
	err error
	at  time.Duration
}

// raceDial — гонка. bound — предел прямого пути; fallback(err) — стоит ли
// при этой ошибке прямого пути идти через сервер (признак блокировки);
// иначе гонка сразу возвращает ошибку прямого пути (например, «нет маршрута»
// для IPv6 — приложение само уйдёт на IPv4).
func raceDial(ctx context.Context, hedge, bound time.Duration, direct, server dialFunc, fallback func(error) bool) (raceResult, error) {
	start := time.Now()
	since := func() time.Duration { return time.Since(start) }

	dctx, dcancel := context.WithTimeout(ctx, bound)
	dch := make(chan dialOut, 1)
	go func() {
		defer logx.Recover("AUTO: гонка подключения")
		c, err := direct(dctx)
		if err != nil {
			c = nil
		}
		dch <- dialOut{c, err, since()}
	}()

	var res raceResult
	var sch chan dialOut
	serverStarted := false
	scancel := func() {}
	// Контекст подключения к серверу — дочерний контекста туннеля: снять на
	// любом выходе, иначе он висит в родителе до конца сеанса.
	defer func() { scancel() }()
	startServer := func() {
		if serverStarted {
			return
		}
		serverStarted = true
		var sctx context.Context
		sctx, scancel = context.WithCancel(ctx)
		sch = make(chan dialOut, 1)
		res.ServerAt = since()
		go func() {
			defer logx.Recover("AUTO: гонка подключения")
			c, err := server(sctx)
			if err != nil {
				c = nil // интерфейс с нулевым указателем внутри — не соединение
			}
			sch <- dialOut{c, err, since()}
		}()
	}
	// Закрыть то, что подключится после того, как гонка решена.
	drain := func(ch chan dialOut) {
		if ch == nil {
			return
		}
		go func() {
			defer logx.Recover("AUTO: гонка подключения")
			if o := <-ch; o.c != nil {
				o.c.Close()
			}
		}()
	}

	hedgeT := time.NewTimer(hedge)
	defer hedgeT.Stop()
	directDone := false
	var serverErr error
	for {
		select {
		case o := <-dch:
			directDone = true
			res.Direct = o.at
			if o.err == nil {
				dcancel()
				scancel()
				drain(sch)
				res.Conn, res.Total = o.c, o.at
				return res, nil
			}
			res.DirectErr = o.err
			if !fallback(o.err) {
				dcancel()
				scancel()
				drain(sch)
				return res, o.err
			}
			if serverErr != nil { // сервер уже не смог — второй раз не пробуем
				dcancel()
				return res, o.err
			}
			startServer() // блокировка — сервер немедленно, не дожидаясь hedge
		case <-hedgeT.C:
			startServer()
		case o := <-sch:
			res.ServerDur = o.at - res.ServerAt
			if o.err != nil {
				serverErr = o.err
				res.ServerErr = o.err
				sch = nil // сервер не подключился — ждём прямой путь до предела
				if directDone {
					dcancel()
					return res, res.DirectErr
				}
				continue
			}
			res.Conn, res.Server, res.Total = o.c, true, o.at
			if directDone {
				dcancel()
				return res, nil
			}
			// Прямой путь ещё идёт: его итог — в Late (для памяти неудач).
			res.Direct = o.at
			late := make(chan lateDirect, 1)
			res.Late = late
			go func() {
				defer logx.Recover("AUTO: гонка подключения")
				defer dcancel()
				d := <-dch
				if d.c != nil {
					d.c.Close()
				}
				late <- lateDirect{d.err, d.at}
			}()
			return res, nil
		case <-ctx.Done():
			dcancel()
			if !directDone {
				drain(dch) // прямой ещё идёт — его итог закроем, когда придёт
			}
			drain(sch)
			return res, ctx.Err()
		}
	}
}
