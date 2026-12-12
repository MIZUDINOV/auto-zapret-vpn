#include <jni.h>
#include <android/log.h>
#include <pthread.h>
#include <stdlib.h>

#include "probe.h"
#include "zvgo.h"

#define ZV_EXPORT __attribute__((visibility("default")))
#define ZV_CORE_VERSION "0.3.0-direct"

static JavaVM *g_vm;

/* Объект SocketProtector (VpnService) текущего запуска и его метод protect(int).
 * rwlock: protect() из разных потоков Go идут параллельно, замена — эксклюзивно. */
static pthread_rwlock_t g_protector_mu = PTHREAD_RWLOCK_INITIALIZER;
static jobject g_protector;
static jmethodID g_protect_mid;

/* Потоки Go, прикреплённые к JVM: открепляем, когда поток завершается.
 * Прикреплять на каждый вызов дорого, а завершение прикреплённого потока
 * без открепления роняет процесс. */
static pthread_key_t g_attach_key;
static pthread_once_t g_attach_once = PTHREAD_ONCE_INIT;

static void detach_thread(void *unused) {
    (void) unused;
    (*g_vm)->DetachCurrentThread(g_vm);
}

static void make_attach_key(void) { pthread_key_create(&g_attach_key, detach_thread); }

static JNIEnv *thread_env(void) {
    JNIEnv *env = NULL;
    if ((*g_vm)->GetEnv(g_vm, (void **) &env, JNI_VERSION_1_6) == JNI_OK) return env;
    if ((*g_vm)->AttachCurrentThreadAsDaemon(g_vm, &env, NULL) != JNI_OK) return NULL;
    pthread_once(&g_attach_once, make_attach_key);
    pthread_setspecific(g_attach_key, (void *) 1);
    return env;
}

ZV_EXPORT JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void) reserved;
    g_vm = vm;
    return JNI_VERSION_1_6;
}

/* Вызывается из потоков Go для каждого нового исходящего сокета. */
static int zv_protect(int fd) {
    JNIEnv *env = thread_env();
    if (env == NULL) return 0;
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
    return ok == JNI_TRUE;
}

/* Журнал ядра и приложения → logcat: теги «zv-core» и «zv-app». */
static void zv_log(int level, const char *src, const char *msg) {
    static const int prio[] = {ANDROID_LOG_DEBUG, ANDROID_LOG_INFO, ANDROID_LOG_WARN, ANDROID_LOG_ERROR};
    int p = (level >= 0 && level <= 3) ? prio[level] : ANDROID_LOG_INFO;
    char tag[16] = "zv-";
    for (int i = 0; src[i] != 0 && i < 12; i++) tag[3 + i] = src[i];
    __android_log_write(p, tag, msg);
}

static void set_protector(JNIEnv *env, jobject protector) {
    pthread_rwlock_wrlock(&g_protector_mu);
    if (g_protector != NULL) {
        (*env)->DeleteGlobalRef(env, g_protector);
        g_protector = NULL;
    }
    if (protector != NULL) {
        jclass cls = (*env)->GetObjectClass(env, protector);
        g_protect_mid = (*env)->GetMethodID(env, cls, "protect", "(I)Z");
        (*env)->DeleteLocalRef(env, cls);
        if (g_protect_mid != NULL) g_protector = (*env)->NewGlobalRef(env, protector);
    }
    pthread_rwlock_unlock(&g_protector_mu);
}

static jstring take_string(JNIEnv *env, char *s) {
    if (s == NULL) return NULL;
    jstring out = (*env)->NewStringUTF(env, s);
    free(s);
    return out;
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
Java_dev_zvpn_core_NativeCore_nativeInit(JNIEnv *env, jclass clazz, jstring dir, jint tz_offset) {
    (void) clazz;
    const char *d = (*env)->GetStringUTFChars(env, dir, NULL);
    char *err = zvInit(zv_protect, zv_log, (char *) d, tz_offset);
    (*env)->ReleaseStringUTFChars(env, dir, d);
    return take_string(env, err);
}

ZV_EXPORT JNIEXPORT void JNICALL
Java_dev_zvpn_core_NativeCore_nativeSetLogLevel(JNIEnv *env, jclass clazz, jint level) {
    (void) env;
    (void) clazz;
    zvSetLogLevel(level);
}

ZV_EXPORT JNIEXPORT void JNICALL
Java_dev_zvpn_core_NativeCore_nativeLog(JNIEnv *env, jclass clazz, jint level, jstring msg) {
    (void) clazz;
    const char *m = (*env)->GetStringUTFChars(env, msg, NULL);
    zvLog(level, (char *) m);
    (*env)->ReleaseStringUTFChars(env, msg, m);
}

/* Возвращает null при успехе или текст ошибки. */
ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeStart(JNIEnv *env, jclass clazz, jint fd, jint mtu,
                                          jstring dns, jobject protector) {
    (void) clazz;
    set_protector(env, protector);
    if (g_protector == NULL) {
        (*env)->ExceptionClear(env);
        return (*env)->NewStringUTF(env, "protector has no protect(int) method");
    }
    const char *d = (*env)->GetStringUTFChars(env, dns, NULL);
    char *err = zvStart(fd, mtu, (char *) d);
    (*env)->ReleaseStringUTFChars(env, dns, d);
    if (err != NULL) set_protector(env, NULL);
    return take_string(env, err);
}

ZV_EXPORT JNIEXPORT void JNICALL
Java_dev_zvpn_core_NativeCore_nativeNetworkChanged(JNIEnv *env, jclass clazz, jstring dns,
                                                   jboolean reset) {
    (void) clazz;
    const char *d = (*env)->GetStringUTFChars(env, dns, NULL);
    zvNetworkChanged((char *) d, reset == JNI_TRUE);
    (*env)->ReleaseStringUTFChars(env, dns, d);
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
    return take_string(env, zvStats());
}

ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeJournal(JNIEnv *env, jclass clazz, jlong since, jint max) {
    (void) clazz;
    return take_string(env, zvJournal((unsigned long long) since, max));
}

ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeJournalFiles(JNIEnv *env, jclass clazz) {
    (void) clazz;
    return take_string(env, zvJournalFiles());
}
