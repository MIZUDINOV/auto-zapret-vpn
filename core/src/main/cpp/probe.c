#include "probe.h"

#include <errno.h>
#include <linux/filter.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *yesno(int ok) { return ok ? "yes" : "no"; }

void zv_probe_kernel(char *out, size_t out_len) {
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        snprintf(out, out_len, "socket() failed: %s", strerror(errno));
        return;
    }

    /* TCP_INFO: ядро возвращает столько байт, сколько знает. Если длина покрывает
     * tcpi_notsent_bytes, поле поддерживается (ядро >= 4.6). */
    struct tcp_info ti;
    socklen_t ti_len = sizeof(ti);
    memset(&ti, 0, sizeof(ti));
    int ti_ok = getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &ti_len) == 0;
    size_t notsent_end = offsetof(struct tcp_info, tcpi_notsent_bytes) + sizeof(ti.tcpi_notsent_bytes);
    int notsent_ok = ti_ok && ti_len >= notsent_end;

    int ttl = 1;
    int ttl_ok = setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) == 0;

    /* TCP_MD5SIG без адреса пира вернёт EINVAL, если опция есть,
     * и ENOPROTOOPT/EOPNOTSUPP, если ядро собрано без неё. */
    struct tcp_md5sig md5;
    memset(&md5, 0, sizeof(md5));
    int md5_rc = setsockopt(fd, IPPROTO_TCP, TCP_MD5SIG, &md5, sizeof(md5));
    int md5_err = md5_rc == 0 ? 0 : errno;
    int md5_ok = md5_rc == 0 || (md5_err != ENOPROTOOPT && md5_err != EOPNOTSUPP);

    struct sock_filter insn[] = {BPF_STMT(BPF_RET | BPF_K, 0xFFFFFFFF)};
    struct sock_fprog prog = {.len = 1, .filter = insn};
    int bpf_ok = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) == 0;
    if (bpf_ok) setsockopt(fd, SOL_SOCKET, SO_DETACH_FILTER, NULL, 0);

    close(fd);

    snprintf(out, out_len,
             "tcp_info=%s (len %u), notsent_bytes=%s, ip_ttl=%s, md5sig=%s (%s), bpf_filter=%s",
             yesno(ti_ok), (unsigned) ti_len, yesno(notsent_ok), yesno(ttl_ok),
             yesno(md5_ok), md5_err ? strerror(md5_err) : "ok", yesno(bpf_ok));
}
