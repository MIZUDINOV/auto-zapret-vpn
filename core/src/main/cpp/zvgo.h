#ifndef ZVPN_ZVGO_H
#define ZVPN_ZVGO_H

/*
 * Функции Go-ядра (libzvgo.so, core/go/bridge/main.go).
 * Прототипы совпадают со сгенерированным build/go/<ABI>/libzvgo.h.
 */

typedef int (*zv_protect_fn)(int fd);
typedef void (*zv_log_fn)(int level, const char *msg);

/* Колбэки: protect(fd) → VpnService.protect, log → logcat. */
extern void zvInit(zv_protect_fn protect, zv_log_fn log);
extern void zvSetLogLevel(int level); /* 0 debug, 1 info, 2 warn, 3 error */

/* NULL — успех, иначе текст ошибки (free()). fd переходит во владение ядра. */
extern char *zvStart(int fd, int mtu);
extern void zvStop(void);

/* JSON со счётчиками (free()). */
extern char *zvStats(void);

#endif
