#pragma once

#include <stddef.h>

/*
 * Проба возможностей ядра Linux, от которых зависят приёмы обхода:
 *  - TCP_INFO с полем tcpi_notsent_bytes (нужен для split/disorder);
 *  - установка IP_TTL на TCP-сокете (disorder и fake через TTL);
 *  - TCP_MD5SIG (fake с md5sig);
 *  - SO_ATTACH_FILTER (drop-sack через classic BPF).
 * Записывает человекочитаемый отчёт в out. Сеть не трогает: сокеты не подключаются.
 */
void zv_probe_kernel(char *out, size_t out_len);
