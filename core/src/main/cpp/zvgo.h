#ifndef ZVPN_ZVGO_H
#define ZVPN_ZVGO_H

/*
 * Функции Go-ядра (libzvgo.so, core/go/bridge/main.go).
 * Прототипы совпадают со сгенерированным build/go/<ABI>/libzvgo.h.
 * Строки, которые возвращает ядро, освобождает вызывающий через free().
 */

typedef int (*zv_protect_fn)(int fd);
typedef void (*zv_log_fn)(int level, const char *src, const char *msg);

/* Один раз при загрузке: protect(fd) → VpnService.protect, log → logcat,
 * dir — каталог файлов журнала, tzOffset — смещение часового пояса в секундах.
 * NULL — успех, иначе текст ошибки. */
extern char *zvInit(zv_protect_fn protect, zv_log_fn log, char *dir, int tzOffset);
extern void zvSetLogLevel(int level); /* 0 debug, 1 info, 2 warn, 3 error */
extern void zvLog(int level, char *msg); /* запись Kotlin-части в общий журнал */

/* NULL — успех, иначе текст ошибки. fd переходит во владение ядра. */
extern char *zvStart(int fd, int mtu, char *dnsCsv);
extern void zvNetworkChanged(char *dnsCsv, int reset);
extern void zvStop(void);

extern char *zvStats(void);                                  /* JSON */
extern char *zvJournal(unsigned long long since, int max);   /* seq\tms\tlevel\tsrc\tmsg\n */
extern char *zvJournalFiles(void);                           /* пути через \n */

#endif
