#include <jni.h>
#include <android/log.h>
#include <pthread.h>
#include <stdlib.h>

#include "probe.h"
#include "zvgo.h"

#define ZV_EXPORT __attribute__((visibility("default")))
#define ZV_CORE_VERSION "0.2.0-direct"
#define ZV_TAG "zvcore"

static JavaVM *g_vm;

/* Объект SocketProtector (VpnService) текущего запуска и его метод protect(int). */
/* rwlock: protect() из разных потоков Go идут параллельно, замена объекта — эксклюзивно. */
static pthread_rwlock_t g_protector_mu = PTHREAD_RWLOCK_INITIALIZER;
static jobject g_protector;
static jmethodID g_protect_mid;

ZV_EXPORT JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void) reserved;
    g_vm = vm;
    return JNI_VERSION_1_6;
}

/*
 * Вызывается из потоков Go для каждого нового исходящего сокета.
 * Поток прикрепляется к JVM на время вызова и сразу открепляется:
 * Go может завершить поток, а завершение прикреплённого потока роняет процесс.
 */
static int zv_protect(int fd) {
    JNIEnv *env = NULL;
    int attached = 0;
    if ((*g_vm)->GetEnv(g_vm, (void **) &env, JNI_VERSION_1_6) == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, NULL) != JNI_OK) return 0;
        attached = 1;
    }
    jboolean ok = JNI_FALSE;
    pthread_rwlock_rdlock(&g_protector_mu);
    if (g_protector != NULL) {
        ok = (*env)->CallBooleanMethod(env, g_protector, g_protect_mid, (jint) fd);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            ok = JNI_FALSE;
        }
    }
    pthread_rwlock_unlock(&g_protector_mu);
    if (attached) (*g_vm)->DetachCurrentThread(g_vm);
    return ok == JNI_TRUE;
}

static void zv_log(int level, const char *msg) {
    static const int prio[] = {ANDROID_LOG_DEBUG, ANDROID_LOG_INFO, ANDROID_LOG_WARN, ANDROID_LOG_ERROR};
    int p = (level >= 0 && level <= 3) ? prio[level] : ANDROID_LOG_INFO;
    __android_log_write(p, ZV_TAG, msg);
}

static void set_protector(JNIEnv *env, jobject protector) {
    pthread_rwlock_wrlock(&g_protector_mu);
    if (g_protector != NULL) {
        (*env)->DeleteGlobalRef(env, g_protector);
        g_protector = NULL;
    }
    if (protector != NULL) {
        g_protector = (*env)->NewGlobalRef(env, protector);
        jclass cls = (*env)->GetObjectClass(env, protector);
        g_protect_mid = (*env)->GetMethodID(env, cls, "protect", "(I)Z");
        (*env)->DeleteLocalRef(env, cls);
    }
    pthread_rwlock_unlock(&g_protector_mu);
}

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

/* Возвращает null при успехе или текст ошибки. */
ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeStart(JNIEnv *env, jclass clazz, jint fd, jint mtu,
                                          jint log_level, jobject protector) {
    (void) clazz;
    set_protector(env, protector);
    if (g_protect_mid == NULL) {
        (*env)->ExceptionClear(env);
        set_protector(env, NULL);
        return (*env)->NewStringUTF(env, "protector has no protect(int) method");
    }
    zvInit(zv_protect, zv_log);
    zvSetLogLevel(log_level);
    char *err = zvStart(fd, mtu);
    if (err == NULL) return NULL;
    jstring msg = (*env)->NewStringUTF(env, err);
    free(err);
    set_protector(env, NULL);
    return msg;
}

ZV_EXPORT JNIEXPORT void JNICALL
Java_dev_zvpn_core_NativeCore_nativeStop(JNIEnv *env, jclass clazz) {
    (void) clazz;
    zvStop();
    set_protector(env, NULL);
}

ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeStats(JNIEnv *env, jclass clazz) {
    (void) clazz;
    char *json = zvStats();
    jstring s = (*env)->NewStringUTF(env, json);
    free(json);
    return s;
}
