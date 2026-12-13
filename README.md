# ZVPN

Android-приложение (без root): VPN, в котором YouTube и Instagram идут напрямую через провайдера с обходом блокировок, а при неудаче — через WireGuard. Задание — [TICKET.md](TICKET.md).

**Текущее состояние:** туннель с определением сервисов (по приложению, SNI, DNS), свой DNS, журнал; обход DPI для YouTube без сервера (разрезы, tlsrec, OOB, disorder, fake с TTL по числу хопов) с автоподбором стратегии и запоминанием её для сети и группы сервиса — на домашней сети с ТСПУ работают лента, API и видео; WireGuard — позже.

## Устройство

| Модуль | Что внутри |
|---|---|
| `app` | Интерфейс: Kotlin, Jetpack Compose, Material 3 Expressive |
| `vpn` | `VpnService`, маршруты, слежение за сетью, очередь запуска ядра |
| `core` | Нативное ядро: `libzvpncore.so` (C, JNI) и `libzvgo.so` (Go: стек TCP/IP gVisor, DNS, пересылка, журнал) |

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

Если даже пустая сборка идёт минутами, проверьте строку `org.gradle.vfs.watch=false` в `gradle.properties`: на некоторых машинах опрос дисков Windows, который делает слежение за файлами Gradle, висит в начале каждой сборки.

## Установка и запуск

```powershell
adb install -r app\build\outputs\apk\debug\app-debug.apk
```

Откройте ZVPN, сдвиньте слайдер вправо и подтвердите системный запрос на VPN.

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
| AndroidX, Jetpack Compose, Material 3 | Apache-2.0 |
| Kotlin, kotlinx.coroutines | Apache-2.0 |

Код GPL-проектов (ByeDPIAndroid, ByeByeDPI) не используется.
