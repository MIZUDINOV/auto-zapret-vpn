package policy

// testDefault — умолчания плюс тестовый сервис «telegram» (маршрут wg, сети
// CIDR, приложения): Telegram убран из умолчаний (v9), а тесты маршрутов
// и меток по сетям держатся на таком сервисе.
func testDefault() Config {
	c := Default()
	c.Services = append(c.Services, Service{
		ID: "telegram", Name: "Telegram", Enabled: true, Route: RouteWG,
		Apps: []string{"org.telegram.messenger", "org.telegram.messenger.web",
			"org.thunderdog.challegram", "org.telegram.plus"},
		Groups: []Group{
			{ID: "main", QUIC: QUICAllow, Domains: []string{
				"telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe", "tdesktop.com",
			}},
		},
		CIDRs: []string{
			"91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
			"91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20",
			"185.76.151.0/24",
			"2001:67c:4e8::/48", "2001:b28:f23c::/48", "2001:b28:f23d::/48",
			"2001:b28:f23f::/48", "2a0a:f280::/32",
		},
	})
	return c
}
