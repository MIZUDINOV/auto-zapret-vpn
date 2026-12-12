#include <jni.h>

#include "probe.h"

#define ZV_EXPORT __attribute__((visibility("default")))
#define ZV_CORE_VERSION "0.1.0-skeleton"

ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeVersion(JNIEnv *env, jclass clazz) {
    (void) clazz;
    return (*env)->NewStringUTF(env, ZV_CORE_VERSION " (clang " __clang_version__ ")");
}

ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeProbeKernel(JNIEnv *env, jclass clazz) {
    (void) clazz;
    char buf[512];
    zv_probe_kernel(buf, sizeof(buf));
    return (*env)->NewStringUTF(env, buf);
}
