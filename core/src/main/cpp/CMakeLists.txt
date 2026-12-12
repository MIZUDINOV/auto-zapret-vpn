cmake_minimum_required(VERSION 3.22.1)
project(zvpncore C)

# libzvpncore.so — JNI-слой и проба возможностей ядра Linux (C).
# libzvgo.so — Go-ядро: стек TCP/IP, пересылка; собирается Gradle-задачей
# :core:buildGoCore в build/go/<ABI>/ до запуска CMake.
set(ZVGO_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../../build/go/${ANDROID_ABI})
add_library(zvgo SHARED IMPORTED)
set_target_properties(zvgo PROPERTIES IMPORTED_LOCATION ${ZVGO_DIR}/libzvgo.so)

add_library(zvpncore SHARED
        core_jni.c
        probe.c)

target_compile_options(zvpncore PRIVATE -O2 -fvisibility=hidden)
target_link_options(zvpncore PRIVATE "-Wl,-z,max-page-size=16384")
target_link_libraries(zvpncore zvgo log)
