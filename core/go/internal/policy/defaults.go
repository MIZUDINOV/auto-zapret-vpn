package policy

// apiImgStrategies — API и картинки YouTube (Google FE: заморозки нет):
// короткий список вместо общего из 11 — меньше неудач на пути старта. Первой —
// дешёвая без подделки (дома подтверждена данными), затем аналог умолчания
// ByeByeDPI (-o1 -r-5+se), шаблонная подделка — последней.
var apiImgStrategies = []string{
	"longsplit",
	"oob(1)+tlsrec(endhost-5)",
	"tlsrec(sld+3)+fake(-1,tpl)",
}

// DefaultsVersion увеличивается при каждом изменении умолчаний: приложение
// видит, что умолчания обновились, и сливает с ними сохранённые правки.
const DefaultsVersion = 8

// Default — настройки по умолчанию.
//
// Домены YouTube и Instagram — по докладам исследования (docs/plan-stages-2-3.md,
// шаг 2.2) и спискам zapret2; уточняются по фактическим хостам на телефоне (шаг 2.10).
func Default() Config {
	return Config{
		DefaultsVersion: DefaultsVersion,
		Mode:            ModeDirect,
		DefaultRoute:    RouteDirect,
		Services: []Service{
			{
				ID: "youtube", Name: "YouTube", Enabled: true, Route: RouteBypass,
				Apps: []string{"com.google.android.youtube", "com.google.android.apps.youtube.music",
					"com.google.android.apps.youtube.kids", "app.revanced.android.youtube"},
				Groups: []Group{
					// Видеоузлы: только приёмы, при которых DPI первым видит подделку
					// с google.com и не собирает настоящее имя (2026-12-13: разрезы и
					// одиночный disorder показывают имя, а ТСПУ, по отчётам, помнит адрес).
					{ID: "video", QUIC: QUICReject, Domains: []string{"googlevideo.com"}, Strategies: []string{
						"tlsrec(sld+3)+fake(-1,tpl)",
						"tlsrec(endhost-5)+fake(-1,tpl)",
						"fake(s+1)+disorder(sld+2)",
					}, Together: []string{"api"}},
					{ID: "api", QUIC: QUICReject, Domains: []string{
						"youtube.com", "youtu.be", "yt.be", "youtube-nocookie.com", "youtubekids.com",
						"youtubei.googleapis.com", "youtube.googleapis.com",
						"youtubeembeddedplayer.googleapis.com", "jnn-pa.googleapis.com",
						"youtube-ui.l.google.com", "wide-youtube.l.google.com",
					}, Strategies: apiImgStrategies},
					{ID: "img", QUIC: QUICReject, Domains: []string{
						// ggpht.com целиком — это и Google Play; берём только хосты YouTube.
						"ytimg.com", "yt3.ggpht.com", "yt4.ggpht.com", "ytimg.l.google.com", "yt3.googleusercontent.com",
					}, Strategies: apiImgStrategies},
				},
			},
			{
				// Обход Instagram — этап 4 (у него свой TLS Fizz и QUIC mvfst), тогда маршрут
				// станет bypass. Пока wg: в режиме DIRECT — напрямую (только метки),
				// в AUTO — через сервер, а не напрямую без запасного пути.
				// ТЗ: в «Авто» Instagram, как YouTube, сначала пробует прямой обход,
				// при неудаче — сервер (переход незаметен приложению, AUTO→сервер);
				// в «Обходе» — только напрямую. QUIC напрямую отклоняется, чтобы
				// приложение шло по TCP, где работают обход и переход; через сервер
				// QUIC разрешён.
				ID: "instagram", Name: "Instagram", Enabled: true, Route: RouteBypass,
				Apps: []string{"com.instagram.android", "com.instagram.lite"},
				Groups: []Group{
					{ID: "main", QUIC: QUICReject, Domains: []string{"instagram.com", "cdninstagram.com"}},
					{ID: "cdn", QUIC: QUICReject, Domains: []string{"fbcdn.net"}},
					{ID: "aux", QUIC: QUICReject, Domains: []string{"facebook.com", "fbsbx.com"}},
				},
			},
			{
				// На тестовой сети заблокирован по IP: обход невозможен, нужен WireGuard.
				// В режиме DIRECT идёт напрямую (как без VPN).
				ID: "telegram", Name: "Telegram", Enabled: true, Route: RouteWG,
				Apps: []string{"org.telegram.messenger", "org.telegram.messenger.web",
					"org.thunderdog.challegram", "org.telegram.plus"},
				Groups: []Group{
					{ID: "main", QUIC: QUICAllow, Domains: []string{
						"telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe", "tdesktop.com",
					}},
				},
				// Запасной признак для трафика не из приложения Telegram.
				// Сверено с https://core.telegram.org/resources/cidr.txt 2026-12-13.
				CIDRs: []string{
					"91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
					"91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20",
					"185.76.151.0/24",
					"2001:67c:4e8::/48", "2001:b28:f23c::/48", "2001:b28:f23d::/48",
					"2001:b28:f23f::/48", "2a0a:f280::/32",
				},
			},
		},
		Bypass: Bypass{
			// Домашняя сеть с ТСПУ, 2026-12-13: для API и картинок YouTube проходит
			// longsplit. Видеоузлы провайдера (googlevideo, 6 хопов) ТСПУ собирает
			// из частей и режет — проходит только связка «подделка в начале +
			// disorder внутри имени» (fake(1|s+1|sld+1)+disorder(s+4|sld+2|sld+4),
			// TTL подделки = хопы−1; с хопы−2 и с tlsrec — нет). Одиночные disorder
			// и fake оставлены в конце — для других сетей. Порядок уточнит
			// калибровка (шаг 3.11).
			Strategies: []string{
				// Подделка — отдельный ClientHello www.google.com + нули (как в byedpi),
				// настоящее имя разрезано границей TLS-записи: рукопожатие с кэш-узлами
				// googlevideo — дома 25 из 26, на Tele2 — основная рабочая (2026-12-13).
				// Первыми: неудачная попытка показывает DPI настоящее имя, а ТСПУ, по
				// отчётам, помнит адрес ~10 минут.
				"tlsrec(sld+3)+fake(-1,tpl)",
				"tlsrec(endhost-5)+fake(-1,tpl)",
				"longsplit",
				"fake(1)+disorder(s+4)",
				"fake(s+1)+disorder(sld+2)",
				"fake(sld+1)+disorder(sld+4)",
				"split(1,s+1,s+4,sld-2,midsld,sld+2,endhost-1)",
				"tlsrec(s+1)+split(s+1)",
				"disorder(1)",
				"fake(-1)",
				"tlsrec(s+1)+oob(s+1)",
			},
			BudgetMs:      4000, // приёмы с TTL ждут повтора ядра: до ~1 с на попытку
			MaxAttempts:   3,
			SniffPorts:    []int{443, 80},
			FirstReadMs:   200,
			MaxFirstBytes: 16 << 10,
		},
	}
}
