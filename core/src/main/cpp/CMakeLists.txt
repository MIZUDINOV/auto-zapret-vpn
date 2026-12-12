cmake_minimum_required(VERSION 3.22.1)
project(zvpncore C)

# Нативное ядро: пока только JNI-заглушка и проба возможностей ядра Linux.
# Сюда же позже лягут userspace-стек, роутер, модуль обхода и WireGuard.
add_library(zvpncore SHARED
        core_jni.c
        probe.c)

target_compile_options(zvpncore PRIVATE -O2 -fvisibility=hidden)
target_link_options(zvpncore PRIVATE "-Wl,-z,max-page-size=16384")
target_link_libraries(zvpncore log)
