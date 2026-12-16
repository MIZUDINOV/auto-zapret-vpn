#ifndef ZVPN_ZVGO_H
#define ZVPN_ZVGO_H

/*
 * Функции Go-ядра (libzvgo.so, core/go/bridge/main.go).
 * Прототипы совпадают со сгенерированным build/go/<ABI>/libzvgo.h.
 * Строки, которые возвращает ядро, освобождает вызывающий через free().
 */

typedef int (*zv_protect_fn)(int fd);
typedef void (*zv_log_fn)(int level, const char *src, const char *msg);
/* Приложение-владелец соединения: пишет имя пакета в out, возвращает длину (0 — неизвестно). */
typedef int (*zv_owner_fn)(int proto, const char *src, int sport, const char *dst, int dport, char *out, int outlen);

/* Один раз при загрузке: protect(fd) → VpnService.protect, log → logcat,
 * dir — каталог файлов журнала, tzOffset — смещение часового пояса в секундах.
 * NULL — успех, иначе текст ошибки. */
extern char *zvInit(zv_protect_fn protect, zv_log_fn log, zv_owner_fn owner, char *dir, int tzOffset);
extern void zvSetLogLevel(int level); /* 0 debug, 1 info, 2 warn, 3 error */
extern void zvLog(int level, char *msg); /* запись Kotlin-части в общий журнал */

/* NULL — успех, иначе текст ошибки. fd переходит во владение ядра. */
/* key — ключ сети для кэша стратегий обхода («wifi:…», «cell:…»). */
extern char *zvStart(int fd, int mtu, char *dnsCsv, char *key);
extern void zvNetworkChanged(char *dnsCsv, int reset, char *key);
extern void zvForgetStrategies(void); /* заодно забывает и здоровье узлов */
extern void zvForgetNodes(void);      /* забыть здоровье узлов (карантины, хронические) */
/* Правки настроек (JSON) поверх умолчаний; wg — WireGuard настроен. NULL — успех. */
extern char *zvConfigure(char *overrides, int wg);
extern void zvStop(void);

extern char *zvStats(void);                                  /* JSON */
extern char *zvJournal(unsigned long long since, int max);   /* seq\tms\tlevel\tsrc\tmsg\n */
extern char *zvJournalFiles(void);                           /* пути через \n */
extern char *zvHealth(void);                                 /* узлы текущей сети, строки через \n */

/* WireGuard. Конфиг — n байт UTF-8 (не C-строка: в файле может оказаться что угодно). */
extern char *zvWGParse(char *buf, int n); /* JSON: замечания и сводка без ключей */
/* Активный конфиг (n == 0 — сервера нет) и имя сервера (nameLen байт UTF-8).
 * NULL — успех, иначе текст ошибки. */
extern char *zvWGSet(char *buf, int n, char *name, int nameLen);
extern char *zvWGStatus(void); /* JSON или "" — не поднят */

#endif
