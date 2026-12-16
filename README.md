# ZVPN

Android-приложение (без root): VPN, в котором YouTube и Instagram идут напрямую через провайдера с обходом блокировок, а при неудаче — через WireGuard. Задание — [TICKET.md](TICKET.md).

**Текущее состояние:** туннель с определением сервисов (по приложению, SNI, DNS), свой DNS, журнал; обход DPI для YouTube без сервера (разрезы, tlsrec, OOB, disorder, fake с TTL по числу хопов) с автоподбором стратегии и запоминанием её для сети и группы сервиса — на домашней сети с ТСПУ работают лента, API и видео; WireGuard и AmneziaWG 1–3.1 (amneziawg-go): импорт конфигов из файла, QR-кода или текста, несколько серверов, режимы «WireGuard» и «Авто» (остальной трафик через сервер). Переход на сервер зависших соединений обхода в «Авто» — следующий этап.

## Устройство

| Модуль | Что внутри |
|---|---|
| `app` | Интерфейс: Kotlin, Jetpack Compose, Material 3 Expressive |
| `vpn` | `VpnService`, маршруты, слежение за сетью, очередь запуска ядра |
| `core` | Нативное ядро: `libzvpncore.so` (C, JNI) и `libzvgo.so` (Go: стек TCP/IP gVisor, DNS, пересылка, журнал, WireGuard) |

Go-код ядра — в `core/go`, Gradle собирает его задачей `:core:buildGoCore`.

## Сборка

Нужно:

- Android Studio или Android SDK с платформой **Android 37.2** (`platforms;android-37.2`), NDK **28.2.13676358**, CMake **3.22.1**;
- JDK 17+;
- **Go 1.21+** в `PATH`. Тулчейн нужной версии (Go 1.27, его требует gVisor) Go скачает сам по `core/go/go.mod`, нужен интернет при первой сборке. Если Go не в `PATH`, укажите путь в `~/.gradle/gradle.properties`: `zvpn.go=C:/Go/bin/go.exe`.

```powershell
.\gradlew.bat :app:assembleDebug
```

APK: `app/build/outputs/apk/debug/app-debug.apk`. Сейчас собирается только под `arm64-v8a`.

Тесты:

```powershell
.\gradlew.bat :vpn:testDebugUnitTest
```

```powershell
cd core/go; go test ./internal/...
```

### Медленная сборка на Windows

Если даже пустая сборка идёт минутами, проверьте строки `org.gradle.vfs.watch=false` и `org.gradle.native=false` в `gradle.properties`: нативная часть Gradle опрашивает тома Windows, и недоступный сетевой диск (подключённая папка на сервере из другой сети) вешает этот опрос — сборка стоит без ввода-вывода.

На Windows ARM64 x64-JDK работает под эмуляцией; если Gradle выбирает не ту JDK (например, остаток старой Android Studio), укажите её явно в `~/.gradle/gradle.properties`: `org.gradle.java.installations.auto-detect=false` и `org.gradle.java.installations.paths=<путь к jbr>`.

## Установка и запуск

```powershell
adb install -r app\build\outputs\apk\debug\app-debug.apk
```

Откройте ZVPN, сдвиньте слайдер вправо и подтвердите системный запрос на VPN.

## WireGuard

Строка «Сервер WireGuard» на главном экране открывает список серверов: «+» добавляет конфиг (файл `.conf`, QR-код или вставка текста), переключатель выбирает активный (он один), меню строки — переименовать и удалить. Конфиг проверяет ядро (`core/go/internal/wg`): ошибки показываются с номером строки, ключи нигде не выводятся. Поддерживаются обычный WireGuard (формат wg-quick) и AmneziaWG до 3.1 — конфиги официальных клиентов Amnezia: маскировка Jc/Jmin/Jmax, S1–S4, H1–H4, I1–I5, защита заголовков (HeaderProtectionKey), ContentPaddingAddition, таймеры диапазонами, RandomTrailers, DisableCookies, PersistentKeepalive диапазоном. Ядро — amneziawg-go/v3: без параметров AmneziaWG это обычный WireGuard, байт в байт. При импорте конфиг дополнительно пробно применяется к библиотеке (без сокетов), чтобы ошибка была видна сразу, а не при подключении. Устаревшие J1–J3 и Itime (AmneziaWG 1.5) пропускаются с предупреждением.

У активного сервера показывается состояние, как в приложениях WireGuard/AmneziaWG: «Ожидает» (VPN выключен или режим «Обход»), «Подключается…», «Подключён · рукопожатие N с назад», «Сервер не отвечает» (нет рукопожатия 15 с после старта или оно старше 3 минут), «Ошибка» (например, не найден адрес сервера). Чтобы статус был честным и без трафика приложений, ядро само подталкивает рукопожатие однобайтовым UDP-пакетом в туннель — при старте, после смены сети и когда рукопожатие устарело.

Конфиги лежат в `noBackupFilesDir/wg` (не попадают в облачную копию). Устройство WireGuard поднимается только в режимах «WireGuard» и «Авто»; в режиме «Обход» сервер не нужен и не трогается. В режиме «WireGuard» DNS тоже идёт через сервер (DNS из конфига, иначе 1.1.1.1/8.8.8.8).

QR-сканер — Google Code Scanner из сервисов Google Play: разрешение на камеру не нужно, но без сервисов Google сканер недоступен (остаются файл и текст).

## Журнал

Кнопка «Журнал»: просмотр и выгрузка через «Поделиться». В журнале нет содержимого трафика, паролей, ключей WireGuard и токенов. Пишутся сайт и адрес соединения, маршрут, время подключения, объём, длительность, причина завершения, смены сети и ошибки DNS.

Тот же журнал попадает в logcat:

```powershell
adb logcat -s zv-core zv-app
```

## Лицензии зависимостей

| Проект | Лицензия |
|---|---|
| gVisor (netstack) | Apache-2.0 |
| golang.org/x/net, x/sys, x/time, x/exp | BSD-3-Clause |
| github.com/google/btree | Apache-2.0 |
| amneziawg-go/v3 (форк wireguard-go, github.com/amnezia-vpn/amneziawg-go); копия `tun/netstack` wireguard-go в `core/go/internal/wg/netstack` | MIT |
| golang.org/x/crypto | BSD-3-Clause |
| Google Play services code scanner | [Условия Google APIs](https://developers.google.com/terms) |
| AndroidX, Jetpack Compose, Material 3 | Apache-2.0 |
| Kotlin, kotlinx.coroutines | Apache-2.0 |

Код GPL-проектов (ByeDPIAndroid, ByeByeDPI) не используется.
