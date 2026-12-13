# Эталонные пакеты для тестов `sniff`

Файлы `*.bin` взяты из zapret2 (`files/fake/`), https://github.com/bol-van/zapret2, коммит `d81c10c`, лицензия MIT, © bol-van. Это заготовки пакетов (fake), а не перехваченный трафик пользователей.

| Файл | Что внутри |
|---|---|
| `tls_clienthello_iana_org.bin` | ClientHello 517 Б, SNI iana.org |
| `tls_clienthello_iana_org_bigsize.bin` | ClientHello 517 Б, у заголовка handshake завышенная длина (неполное сообщение) |
| `tls_clienthello_www_google_com.bin` | ClientHello 681 Б, SNI www.google.com |
| `tls_clienthello_google_com_tlsrec.bin` | тот же ClientHello, разрезанный на две TLS-записи |
| `tls_clienthello_rutracker_org_kyber.bin` | ClientHello 1787 Б с ключом Kyber (постквантовый) |
| `tls_clienthello_vk_com_kyber.bin` | ClientHello 1812 Б с ключом Kyber |
| `http_iana_org.bin` | HTTP-запрос GET с заголовком Host |
| `tls_alert.bin` | TLS alert (не ClientHello) |
