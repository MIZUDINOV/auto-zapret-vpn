package desync

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// DecoySNI — имя в шаблонной подделке: Google не блокируется, а на кэш-узлах
// Google у провайдеров DPI пропускает подделки только с именем Google.
const DecoySNI = "www.google.com"

// DecoyHello строит настоящий ClientHello стандартной библиотеки Go для имени
// sni (без постквантового ключа — короткий, ~300 Б, помещается в любую
// подделку) и возвращает его и его session id. Каждый вызов — свежие random,
// session id и ключ: одинаковые подделки DPI мог бы узнавать.
func DecoyHello(sni string) ([]byte, []byte, error) {
	cli, srv := net.Pipe()
	defer srv.Close()
	go func() {
		c := tls.Client(cli, &tls.Config{
			ServerName:       sni,
			CurvePreferences: []tls.CurveID{tls.X25519},
			NextProtos:       []string{"h2", "http/1.1"},
			MinVersion:       tls.VersionTLS12,
		})
		c.Handshake() // оборвётся, когда закроем srv
		cli.Close()
	}()
	srv.SetDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(srv, hdr); err != nil {
		return nil, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	rec := make([]byte, 5+n)
	copy(rec, hdr)
	if _, err := io.ReadFull(srv, rec[5:]); err != nil {
		return nil, nil, err
	}
	if len(rec) < sidAt+1 || rec[0] != 0x16 || rec[5] != 1 {
		return nil, nil, errors.New("не ClientHello")
	}
	l := int(rec[sidAt-1])
	if l == 0 || len(rec) < sidAt+l {
		return nil, nil, errors.New("нет session id")
	}
	return rec, rec[sidAt : sidAt+l : sidAt+l], nil
}
