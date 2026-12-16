#include <jni.h>
#include <android/log.h>
#include <pthread.h>
#include <stdlib.h>

#include "probe.h"
#include "zvgo.h"

#define ZV_EXPORT __attribute__((visibility("default")))
#define ZV_CORE_VERSION "0.3.0-direct"

static JavaVM *g_vm;

/* Объект CoreCallbacks (VpnService) текущего запуска и его метод protect(int).
 * rwlock: protect() из разных потоков Go идут параллельно, замена — эксклюзивно. */
static pthread_rwlock_t g_protector_mu = PTHREAD_RWLOCK_INITIALIZER;
static jobject g_protector;
static jmethodID g_protect_mid;
static jmethodID g_owner_mid; /* ownerApp(int, String, int, String, int): String */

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

/* Локальная ссылка на объект колбэков и методы. Блокировка держится только на
 * время копирования ссылки, а не на время вызова: медленный межпроцессный вызов
 * (getConnectionOwnerUid) не должен задерживать остановку ядра (set_protector). */
static jobject acquire_callbacks(JNIEnv *env, jmethodID *protect_mid, jmethodID *owner_mid) {
    jobject cb = NULL;
    pthread_rwlock_rdlock(&g_protector_mu);
    if (g_protector != NULL) {
        cb = (*env)->NewLocalRef(env, g_protector);
        if (protect_mid) *protect_mid = g_protect_mid;
        if (owner_mid) *owner_mid = g_owner_mid;
    }
    pthread_rwlock_unlock(&g_protector_mu);
    return cb;
}

/* Вызывается из потоков Go для каждого нового исходящего сокета. */
static int zv_protect(int fd) {
    JNIEnv *env = thread_env();
    if (env == NULL) return 0;
    jboolean ok = JNI_FALSE;
    jmethodID mid = NULL;
    jobject cb = acquire_callbacks(env, &mid, NULL);
    if (cb != NULL) {
        ok = (*env)->CallBooleanMethod(env, cb, mid, (jint) fd);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            ok = JNI_FALSE;
        }
        (*env)->DeleteLocalRef(env, cb);
    }
    return ok == JNI_TRUE;
}

/* Приложение-владелец соединения: CoreCallbacks.ownerApp → имя пакета в out. */
static int zv_owner(int proto, const char *src, int sport, const char *dst, int dport, char *out, int outlen) {
    JNIEnv *env = thread_env();
    if (env == NULL || outlen <= 1) return 0;
    int n = 0;
    jmethodID mid = NULL;
    jobject cb = acquire_callbacks(env, NULL, &mid);
    if (cb != NULL && mid != NULL) {
        jstring jsrc = (*env)->NewStringUTF(env, src);
        jstring jdst = (*env)->NewStringUTF(env, dst);
        jstring pkg = (jstring) (*env)->CallObjectMethod(env, cb, mid,
                                                         (jint) proto, jsrc, (jint) sport, jdst, (jint) dport);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            pkg = NULL;
        }
        if (pkg != NULL) {
            const char *c = (*env)->GetStringUTFChars(env, pkg, NULL);
            if (c != NULL) {
                while (c[n] != 0 && n < outlen - 1) {
                    out[n] = c[n];
                    n++;
                }
                out[n] = 0;
                (*env)->ReleaseStringUTFChars(env, pkg, c);
            }
            (*env)->DeleteLocalRef(env, pkg);
        }
        (*env)->DeleteLocalRef(env, jsrc);
        (*env)->DeleteLocalRef(env, jdst);
    }
    if (cb != NULL) (*env)->DeleteLocalRef(env, cb);
    return n;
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
        g_owner_mid = (*env)->GetMethodID(env, cls, "ownerApp",
                                          "(ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;");
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            g_owner_mid = NULL;
        }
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
    char *err = zvInit(zv_protect, zv_log, zv_owner, (char *) d, tz_offset);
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
                                          jstring dns, jstring key, jobject protector) {
    (void) clazz;
    set_protector(env, protector);
    if (g_protector == NULL) {
        (*env)->ExceptionClear(env);
        return (*env)->NewStringUTF(env, "protector has no protect(int) method");
    }
    const char *d = (*env)->GetStringUTFChars(env, dns, NULL);
    const char *k = (*env)->GetStringUTFChars(env, key, NULL);
    char *err = zvStart(fd, mtu, (char *) d, (char *) k);
    (*env)->ReleaseStringUTFChars(env, dns, d);
    (*env)->ReleaseStringUTFChars(env, key, k);
    if (err != NULL) set_protector(env, NULL);
    return take_string(env, err);
}

ZV_EXPORT JNIEXPORT void JNICALL
Java_dev_zvpn_core_NativeCore_nativeNetworkChanged(JNIEnv *env, jclass clazz, jstring dns,
                                                   jboolean reset, jstring key) {
    (void) clazz;
    const char *d = (*env)->GetStringUTFChars(env, dns, NULL);
    const char *k = (*env)->GetStringUTFChars(env, key, NULL);
    zvNetworkChanged((char *) d, reset == JNI_TRUE, (char *) k);
    (*env)->ReleaseStringUTFChars(env, dns, d);
    (*env)->ReleaseStringUTFChars(env, key, k);
}

ZV_EXPORT JNIEXPORT void JNICALL
Java_dev_zvpn_core_NativeCore_nativeForgetStrategies(JNIEnv *env, jclass clazz) {
    (void) env;
    (void) clazz;
    zvForgetStrategies();
}

ZV_EXPORT JNIEXPORT void JNICALL
Java_dev_zvpn_core_NativeCore_nativeForgetNodes(JNIEnv *env, jclass clazz) {
    (void) env;
    (void) clazz;
    zvForgetNodes();
}

/* Возвращает null при успехе или текст ошибки. */
ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeConfigure(JNIEnv *env, jclass clazz, jstring overrides, jboolean wg) {
    (void) clazz;
    const char *o = (*env)->GetStringUTFChars(env, overrides, NULL);
    char *err = zvConfigure((char *) o, wg == JNI_TRUE);
    (*env)->ReleaseStringUTFChars(env, overrides, o);
    return take_string(env, err);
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

ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeHealth(JNIEnv *env, jclass clazz) {
    (void) clazz;
    return take_string(env, zvHealth());
}

/* Конфиг WireGuard — байтами, а не jstring: GetStringUTFChars отдаёт
 * «modified UTF-8», который портит эмодзи и скрывает, что файл не текстовый. */
ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeWgParse(JNIEnv *env, jclass clazz, jbyteArray conf) {
    (void) clazz;
    jsize n = (*env)->GetArrayLength(env, conf);
    if (n == 0) return take_string(env, zvWGParse(NULL, 0));
    jbyte *b = (*env)->GetByteArrayElements(env, conf, NULL);
    if (b == NULL) return NULL; /* OutOfMemoryError уже брошен */
    char *res = zvWGParse((char *) b, n);
    (*env)->ReleaseByteArrayElements(env, conf, b, JNI_ABORT);
    return take_string(env, res);
}

/* Возвращает null при успехе или текст ошибки. Пустой массив — сервера нет. */
ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeWgSet(JNIEnv *env, jclass clazz, jbyteArray conf, jbyteArray name) {
    (void) clazz;
    jsize n = (*env)->GetArrayLength(env, conf);
    /* Пустой массив — «сервера нет»; элементы пустого массива JVM может не отдать. */
    jbyte *b = NULL;
    if (n > 0) {
        b = (*env)->GetByteArrayElements(env, conf, NULL);
        if (b == NULL) return (*env)->NewStringUTF(env, "нет памяти для конфига");
    }
    /* Имя — тоже байтами UTF-8: GetStringUTFChars испортил бы эмодзи. */
    jsize nl = (*env)->GetArrayLength(env, name);
    jbyte *nm = NULL;
    if (nl > 0) {
        nm = (*env)->GetByteArrayElements(env, name, NULL);
        if (nm == NULL) {
            if (b != NULL) (*env)->ReleaseByteArrayElements(env, conf, b, JNI_ABORT);
            return (*env)->NewStringUTF(env, "нет памяти для имени сервера");
        }
    }
    char *err = zvWGSet((char *) b, n, (char *) nm, nl);
    if (nm != NULL) (*env)->ReleaseByteArrayElements(env, name, nm, JNI_ABORT);
    /* JNI_ABORT: копию с ключом не возвращаем в Java-массив. */
    if (b != NULL) (*env)->ReleaseByteArrayElements(env, conf, b, JNI_ABORT);
    return take_string(env, err);
}

ZV_EXPORT JNIEXPORT jstring JNICALL
Java_dev_zvpn_core_NativeCore_nativeWgStatus(JNIEnv *env, jclass clazz) {
    (void) clazz;
    return take_string(env, zvWGStatus());
}
