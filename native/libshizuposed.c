#define _GNU_SOURCE

#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define LOG_TAG "ShizuPosedNative"
#define ALOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define ALOGW(...) __android_log_print(ANDROID_LOG_WARN,  LOG_TAG, __VA_ARGS__)
#define ALOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#define SHIZUPOSED_VERSION "1.2.4"

#define MAX_ART_HOOKS    256
#define MAX_INLINE_HOOKS 256
#define MAX_CALLBACKS    256

extern void __clear_cache(void *start, void *end);

/* ─────────────────────────────────────────────────────────────
 * Global JavaVM — saved in JNI_OnLoad for use by xposed_init thread
 * ───────────────────────────────────────────────────────────── */

static JavaVM *g_jvm = NULL;

/* ─────────────────────────────────────────────────────────────
 * Debug logging flag
 * ───────────────────────────────────────────────────────────── */

static volatile int g_debug_logging = 0;

/* ─────────────────────────────────────────────────────────────
 * Hook records
 * ───────────────────────────────────────────────────────────── */

typedef struct {
    int64_t  art_method;
    int64_t  orig_entry;
    void    *trampoline;
    size_t   tramp_len;
    int32_t  shape;
    int32_t  reserved;
} art_hook_t;

typedef struct {
    void    *addr;
    uint32_t saved_insn;
    void    *trampoline;
    size_t   tramp_len;
} inline_hook_t;

typedef struct {
    int64_t  art_method;
    jobject  callback;
    jobject  method_ref;
    void    *stub;
    size_t   stub_len;
    int32_t  slot;
    int32_t  reserved;
} callback_t;

static art_hook_t  g_art_hooks[MAX_ART_HOOKS];
static uint32_t    g_art_hook_count = 0;
static pthread_mutex_t g_art_mu = PTHREAD_MUTEX_INITIALIZER;

static inline_hook_t g_inline_hooks[MAX_INLINE_HOOKS];
static uint32_t      g_inline_hook_count = 0;
static pthread_mutex_t g_inline_mu = PTHREAD_MUTEX_INITIALIZER;

static callback_t  g_callbacks[MAX_CALLBACKS];
static uint32_t    g_callback_count = 0;
static pthread_mutex_t g_callback_mu = PTHREAD_MUTEX_INITIALIZER;

/* ─────────────────────────────────────────────────────────────
 * Layout state
 * ───────────────────────────────────────────────────────────── */

static uint32_t g_layout_valid = 0;
static uint32_t g_layout_entry_offset = 0;
static uint32_t g_layout_access_offset = 0;

extern int64_t szp_dispatch_c(int64_t slot_index)
    __attribute__((weak));

/* ─────────────────────────────────────────────────────────────
 * Thread-local dispatch result
 * ───────────────────────────────────────────────────────────── */

typedef struct {
    int32_t has_result;
    int32_t reserved;
    int64_t value;
} dispatch_result_t;

static __thread dispatch_result_t t_dispatchResult;

int64_t szp_take_dispatch_result(void) {
    int64_t v = t_dispatchResult.value;
    t_dispatchResult.has_result = 0;
    t_dispatchResult.value = 0;
    return v;
}

int32_t szp_stashed_result_set(void) {
    return t_dispatchResult.has_result;
}

/* ─────────────────────────────────────────────────────────────
 * xposed_init bootstrap — called by root_inject after dlopen
 *
 * Runs on a new pthread so it doesn’t block the dlopen caller.
 * Reads /proc/self/cmdline for the package name, then calls
 * XposedHook.main(String[]) via JNI on the target’s own JVM.
 *
 * The shell base path is taken from the system property
 * "shizuposed.shell.base" if already set (it won’t be in the
 * ptrace path, so we fall back to the well-known primary path).
 * ───────────────────────────────────────────────────────────── */

#define SZP_SHELL_BASE_PRIMARY "/data/user/0/com.android.shell/files/.syscall_cache"
#define SZP_SHELL_BASE_ALT     "/data/local/tmp/shizuposed"

static void *xposed_init_thread(void *unused) {
    (void) unused;

    if (g_jvm == NULL) {
        ALOGE("xposed_init: g_jvm is NULL");
        return NULL;
    }

    /* Attach this thread to the JVM */
    JNIEnv *env = NULL;
    JavaVMAttachArgs args;
    args.version = JNI_VERSION_1_6;
    args.name    = "ShizuPosed-init";
    args.group   = NULL;
    jint rc = (*g_jvm)->AttachCurrentThread(g_jvm, &env, &args);
    if (rc != JNI_OK || env == NULL) {
        ALOGE("xposed_init: AttachCurrentThread failed: %d", rc);
        return NULL;
    }

    /* Read package name from /proc/self/cmdline.
     * cmdline is NUL-delimited: argv[0] is the process name which on
     * Android equals the package name for app processes. */
    char cmdline[256] = {0};
    {
        int fd = open("/proc/self/cmdline", O_RDONLY);
        if (fd >= 0) {
            ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
            close(fd);
            if (n > 0) {
                /* Replace any embedded NULs with spaces so we can log it,
                 * but only keep up to the first NUL as the package name. */
                for (ssize_t i = 0; i < n; i++) {
                    if (cmdline[i] == '\0') { cmdline[i] = '\0'; break; }
                }
            }
        }
    }

    if (cmdline[0] == '\0') {
        ALOGE("xposed_init: could not read /proc/self/cmdline");
        (*g_jvm)->DetachCurrentThread(g_jvm);
        return NULL;
    }

    ALOGI("xposed_init: target package = %s", cmdline);

    /* Determine shell base.  In the ptrace path there are no system
     * properties set, so we probe both candidates. */
    const char *shell_base = NULL;
    {
        struct stat st;
        if (stat(SZP_SHELL_BASE_PRIMARY "/libs/libshizuposed.so", &st) == 0)
            shell_base = SZP_SHELL_BASE_PRIMARY;
        else if (stat(SZP_SHELL_BASE_ALT "/libs/libshizuposed.so", &st) == 0)
            shell_base = SZP_SHELL_BASE_ALT;
        else
            shell_base = SZP_SHELL_BASE_PRIMARY;  /* best guess */
    }
    ALOGI("xposed_init: shell base = %s", shell_base);

    /* Set system properties so XposedHook.resolveShellBaseFromProperty()
     * and loadNativeLibs() find the right paths without reprobing. */
    {
        jclass sysPropClass = (*env)->FindClass(env, "java/lang/System");
        if (sysPropClass != NULL) {
            jmethodID setProperty = (*env)->GetStaticMethodID(
                env, sysPropClass, "setProperty",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
            if (setProperty != NULL) {
                jstring key, val;

                key = (*env)->NewStringUTF(env, "shizuposed.shell.base");
                val = (*env)->NewStringUTF(env, shell_base);
                if (key && val)
                    (*env)->CallStaticObjectMethod(env, sysPropClass, setProperty, key, val);
                if (key) (*env)->DeleteLocalRef(env, key);
                if (val) (*env)->DeleteLocalRef(env, val);

                /* libs sub-dir */
                char libs_path[512];
                snprintf(libs_path, sizeof(libs_path), "%s/libs", shell_base);
                key = (*env)->NewStringUTF(env, "shizuposed.shell.libs");
                val = (*env)->NewStringUTF(env, libs_path);
                if (key && val)
                    (*env)->CallStaticObjectMethod(env, sysPropClass, setProperty, key, val);
                if (key) (*env)->DeleteLocalRef(env, key);
                if (val) (*env)->DeleteLocalRef(env, val);

                /* hook delay: 0 (we’re already inside the target process) */
                key = (*env)->NewStringUTF(env, "shizuposed.hook.delay");
                val = (*env)->NewStringUTF(env, "0");
                if (key && val)
                    (*env)->CallStaticObjectMethod(env, sysPropClass, setProperty, key, val);
                if (key) (*env)->DeleteLocalRef(env, key);
                if (val) (*env)->DeleteLocalRef(env, val);
            }
            (*env)->ExceptionClear(env);
        }
    }

    /* Load XposedHook.dex into the target process via DexClassLoader.
     * In the ptrace injection path the dex is NOT on the classpath, so
     * FindClass alone will return NULL. We must load it explicitly first. */
    jclass hookClass = NULL;
    {
        char dex_path[512];
        char opt_dir[512];
        snprintf(dex_path, sizeof(dex_path), "%s/XposedHook.dex", shell_base);
        /* opt_dir must be writable by the target process.  shell_base/libs is
         * owned by uid=2000 (shell) — platform_app SELinux domain (uid=1000)
         * cannot write odex files there.  /data/local/tmp is world-writable and
         * allows the ART optimizer to succeed.  Pass NULL on API 26+ (ART picks
         * its own private dir); we use /data/local/tmp as a safe fallback for
         * older runtimes.  Failure to optimize is non-fatal — ART falls back to
         * interpreted mode — but a denied write causes a hard ClassLoader throw. */
        snprintf(opt_dir,  sizeof(opt_dir),  "/data/local/tmp");

        ALOGI("xposed_init: loading dex from %s", dex_path);

        jclass dexLoaderClass = (*env)->FindClass(
            env, "dalvik/system/DexClassLoader");
        if (dexLoaderClass == NULL) {
            (*env)->ExceptionClear(env);
            ALOGE("xposed_init: DexClassLoader class not found");
            (*g_jvm)->DetachCurrentThread(g_jvm);
            return NULL;
        }

        jmethodID dexCtor = (*env)->GetMethodID(
            env, dexLoaderClass, "<init>",
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V");
        if (dexCtor == NULL) {
            (*env)->ExceptionClear(env);
            ALOGE("xposed_init: DexClassLoader.<init> not found");
            (*g_jvm)->DetachCurrentThread(g_jvm);
            return NULL;
        }

        /* Use the system classloader as parent so Android framework classes resolve */
        jclass classLoaderClass = (*env)->FindClass(env, "java/lang/ClassLoader");
        jmethodID getSysLoader = (*env)->GetStaticMethodID(
            env, classLoaderClass, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
        jobject sysLoader = (*env)->CallStaticObjectMethod(
            env, classLoaderClass, getSysLoader);

        jstring jDexPath = (*env)->NewStringUTF(env, dex_path);
        jstring jOptDir  = (*env)->NewStringUTF(env, opt_dir);
        jobject dexLoader = (*env)->NewObject(
            env, dexLoaderClass, dexCtor,
            jDexPath, jOptDir, NULL, sysLoader);
        (*env)->DeleteLocalRef(env, jDexPath);
        (*env)->DeleteLocalRef(env, jOptDir);

        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionDescribe(env);
            (*env)->ExceptionClear(env);
            ALOGE("xposed_init: DexClassLoader constructor threw");
            (*g_jvm)->DetachCurrentThread(g_jvm);
            return NULL;
        }
        if (dexLoader == NULL) {
            ALOGE("xposed_init: DexClassLoader is null");
            (*g_jvm)->DetachCurrentThread(g_jvm);
            return NULL;
        }

        /* Use classLoader.loadClass("com.shizuposed.manager.core.XposedHook") */
        jmethodID loadClass = (*env)->GetMethodID(
            env, dexLoaderClass, "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;");
        jstring jClassName = (*env)->NewStringUTF(
            env, "com.shizuposed.manager.core.XposedHook");
        hookClass = (jclass)(*env)->CallObjectMethod(
            env, dexLoader, loadClass, jClassName);
        (*env)->DeleteLocalRef(env, jClassName);
        (*env)->DeleteLocalRef(env, dexLoader);

        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionDescribe(env);
            (*env)->ExceptionClear(env);
            ALOGE("xposed_init: loadClass(XposedHook) threw");
            (*g_jvm)->DetachCurrentThread(g_jvm);
            return NULL;
        }
        if (hookClass == NULL) {
            ALOGE("xposed_init: XposedHook class not found in dex");
            (*g_jvm)->DetachCurrentThread(g_jvm);
            return NULL;
        }
        ALOGI("xposed_init: XposedHook class loaded from dex");
    }

    jmethodID mainMethod = (*env)->GetStaticMethodID(
        env, hookClass, "main", "([Ljava/lang/String;)V");
    if (mainMethod == NULL) {
        (*env)->ExceptionClear(env);
        ALOGE("xposed_init: XposedHook.main not found");
        (*g_jvm)->DetachCurrentThread(g_jvm);
        return NULL;
    }

    /* Build String[] args: { packageName }.
     * XposedHook.main() uses args[0] as targetPackage, args[1] as
     * expectedPid (we pass our own pid so the pid check passes), and
     * args[2] as targetUid (we pass 0 to skip bootstrap-mode uid
     * switch — we’re already inside the process). */
    jclass strClass = (*env)->FindClass(env, "java/lang/String");
    jobjectArray jargs = (*env)->NewObjectArray(env, 3, strClass, NULL);

    jstring jpkg = (*env)->NewStringUTF(env, cmdline);
    (*env)->SetObjectArrayElement(env, jargs, 0, jpkg);
    (*env)->DeleteLocalRef(env, jpkg);

    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d", (int) getpid());
    jstring jpid = (*env)->NewStringUTF(env, pid_str);
    (*env)->SetObjectArrayElement(env, jargs, 1, jpid);
    (*env)->DeleteLocalRef(env, jpid);

    /* Pass uid=0 so XposedHook enters post-application mode (useBootstrap=false).
     * We are injecting into an already-running process — the Application already
     * exists. Bootstrap mode tries to re-bind Application which does nothing on a
     * live process. Post-app mode calls currentApplication() and hooks live classes. */
    char uid_str[32];
    snprintf(uid_str, sizeof(uid_str), "%s", "0");
    jstring juid = (*env)->NewStringUTF(env, uid_str);
    (*env)->SetObjectArrayElement(env, jargs, 2, juid);
    (*env)->DeleteLocalRef(env, juid);

    ALOGI("xposed_init: calling XposedHook.main(\"%s\", %s, 0)",
          cmdline, pid_str);

    (*env)->CallStaticVoidMethod(env, hookClass, mainMethod, jargs);

    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        ALOGE("xposed_init: XposedHook.main threw an exception");
    } else {
        ALOGI("xposed_init: XposedHook.main returned normally");
    }

    (*env)->DeleteLocalRef(env, jargs);
    (*g_jvm)->DetachCurrentThread(g_jvm);
    return NULL;
}

/*
 * xposed_init — exported symbol called by root_inject after dlopen.
 *
 * Spawns a detached thread so the dlopen call in root_inject’s
 * remote_call returns immediately (the target process resumes
 * normal execution on its own threads while this runs in parallel).
 */
void xposed_init(void) {
    ALOGI("xposed_init: entry (libshizuposed v" SHIZUPOSED_VERSION ")");

    if (g_jvm == NULL) {
        ALOGE("xposed_init: g_jvm not set — JNI_OnLoad must run first");
        return;
    }

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&tid, &attr, xposed_init_thread, NULL);
    pthread_attr_destroy(&attr);

    if (rc != 0) {
        ALOGE("xposed_init: pthread_create failed: %s", strerror(rc));
    } else {
        ALOGI("xposed_init: bootstrap thread spawned");
    }
}

/* ─────────────────────────────────────────────────────────────
 * Helpers
 * ───────────────────────────────────────────────────────────── */

static int is_executable_ptr(int64_t addr) {
    if (addr <= 1) return 0;
    if ((uint64_t) addr > 0x0000FFFFFFFFFFFFULL) return 0;
    FILE *fp = fopen("/proc/self/maps", "re");
    if (fp == NULL) return 1;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        unsigned long lo = 0, hi = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
        if ((unsigned long) addr < lo || (unsigned long) addr >= hi) continue;
        found = (perms[2] == 'x');
        break;
    }
    fclose(fp);
    return found;
}

static void *alloc_code_near(int64_t near_addr, size_t size) {
    int64_t page = near_addr & ~0xfffULL;
    int64_t low  = (page < 0x8000001) ? 0x1000 : page - 0x8000000;

    for (int64_t addr = page; addr < page + 0x8000000; addr += 0x1000) {
        void *p = mmap((void *) addr, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                       -1, 0);
        if (p != MAP_FAILED) return p;
        if (errno != EEXIST && errno != EINVAL) break;
    }

    for (int64_t addr = page - 0x1000; addr > low; addr -= 0x1000) {
        void *p = mmap((void *) addr, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                       -1, 0);
        if (p != MAP_FAILED) return p;
        if (errno != EEXIST && errno != EINVAL) break;
    }

    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

static void seal_code_page(void *code) {
    if (code == NULL) return;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) page = 4096;
    void *page_start = (void *)((uintptr_t)code & ~(uintptr_t)(page - 1));
    if (mprotect(page_start, (size_t)page,
                 PROT_READ | PROT_EXEC) != 0) {
        ALOGW("seal_code_page: mprotect failed for %p: %s",
              code, strerror(errno));
    }
}

/* ─────────────────────────────────────────────────────────────
 * Instruction encoders
 * ───────────────────────────────────────────────────────────── */

#define INSN_RET     0xd65f03c0u
#define INSN_BR_X9   0xd61f0120u
#define INSN_BLR_X9  0xd63f0120u
#define INSN_BR_X16  0xd61f0200u
#define INSN_BLR_X16 0xd63f0200u

static inline uint32_t insn_stp_pre_sp(uint32_t rt, uint32_t rt2) {
    return 0xa9bf07e0u | (rt2 << 10) | rt;
}

static inline uint32_t insn_ldp_post_sp(uint32_t rt, uint32_t rt2) {
    return 0xa8c107e0u | (rt2 << 10) | rt;
}

static int emit_load64_x9(uint32_t *p, uint64_t value) {
    p[0] = 0xd2800009u | (((uint32_t) (value & 0xffffu)) << 5);
    p[1] = 0xf2a00009u | (((uint32_t) ((value >> 16) & 0xffffu)) << 5);
    p[2] = 0xf2c00009u | (((uint32_t) ((value >> 32) & 0xffffu)) << 5);
    p[3] = 0xf2e00009u | (((uint32_t) ((value >> 48) & 0xffffu)) << 5);
    return 4;
}

static int emit_load64_x16(uint32_t *p, uint64_t value) {
    p[0] = 0xd2800010u | (((uint32_t) (value & 0xffffu)) << 5);
    p[1] = 0xf2a00010u | (((uint32_t) ((value >> 16) & 0xffffu)) << 5);
    p[2] = 0xf2c00010u | (((uint32_t) ((value >> 32) & 0xffffu)) << 5);
    p[3] = 0xf2e00010u | (((uint32_t) ((value >> 48) & 0xffffu)) << 5);
    return 4;
}

static int is_relocatable_insn(uint32_t insn) {
    if (insn == 0xd503245fu) return 1;
    if (insn == 0xd503249fu) return 1;
    if (insn == 0xd50324dfu) return 1;
    if (insn == 0xd50324ffu) return 1;
    if (insn == 0xd503201fu) return 1;
    if (insn == 0xd503233fu) return 1;
    if (insn == 0xd503235fu) return 1;
    if ((insn & 0xffc003e0u) == 0xa98003e0u) return 1;
    if ((insn & 0xff8003ffu) == 0xd10003ffu) return 1;
    if ((insn & 0xff8003ffu) == 0x910003ffu) return 1;
    if ((insn & 0xffc003e0u) == 0xf90003e0u) return 1;
    if ((insn & 0xffc003e0u) == 0xa90003e0u) return 1;
    if ((insn & 0xffc003e0u) == 0xf94003e0u) return 1;
    if ((insn & 0xffc003e0u) == 0xa94003e0u) return 1;
    if (insn == 0xd65f03c0u) return 1;
    return 0;
}

static size_t emit_callback_stub(uint32_t *p, int32_t slot,
                                 int64_t dispatch_addr,
                                 int64_t stashed_set_addr,
                                 int64_t take_result_addr,
                                 int64_t orig_entry,
                                 int use_bti) {
    size_t i = 0;
    if (use_bti) p[i++] = 0xd503245fu;
    p[i++] = insn_stp_pre_sp(0, 1);
    p[i++] = insn_stp_pre_sp(2, 3);
    p[i++] = insn_stp_pre_sp(4, 5);
    p[i++] = insn_stp_pre_sp(6, 7);
    p[i++] = 0xd2800000u | (((uint32_t) slot & 0xffffu) << 5);
    i += emit_load64_x9(&p[i], (uint64_t) dispatch_addr);
    p[i++] = INSN_BLR_X9;
    i += emit_load64_x9(&p[i], (uint64_t) stashed_set_addr);
    p[i++] = INSN_BLR_X9;
    size_t cbz_idx = i;
    p[i++] = 0xb4000000u;
    size_t after_cbz = i;
    i += emit_load64_x9(&p[i], (uint64_t) take_result_addr);
    p[i++] = INSN_BLR_X9;
    p[i++] = 0xaa0003f0u;
    p[i++] = insn_ldp_post_sp(6, 7);
    p[i++] = insn_ldp_post_sp(4, 5);
    p[i++] = insn_ldp_post_sp(2, 3);
    p[i++] = insn_ldp_post_sp(0, 1);
    p[i++] = 0xaa1003e0u;
    p[i++] = INSN_RET;
    size_t skip = i - after_cbz;
    p[cbz_idx] = 0xb4000000u | ((uint32_t) skip << 5);
    p[i++] = insn_ldp_post_sp(6, 7);
    p[i++] = insn_ldp_post_sp(4, 5);
    p[i++] = insn_ldp_post_sp(2, 3);
    p[i++] = insn_ldp_post_sp(0, 1);
    i += emit_load64_x16(&p[i], (uint64_t) orig_entry);
    p[i++] = INSN_BR_X16;
    return i * 4;
}

/* ─────────────────────────────────────────────────────────────
 * JNI: nIsAvailable / nLayoutInfo
 * ───────────────────────────────────────────────────────────── */

JNIEXPORT jboolean JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nIsAvailable(
        JNIEnv *env, jclass clazz) {
    (void) env; (void) clazz;
    return g_layout_valid ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nLayoutInfo(
        JNIEnv *env, jclass clazz) {
    (void) clazz;
    char buf[200];
    snprintf(buf, sizeof(buf),
             "valid=%d entry@0x%zx access@0x%zx ptr=%d (dynamic)",
             g_layout_valid,
             (size_t) g_layout_entry_offset,
             (size_t) g_layout_access_offset,
             1);
    return (*env)->NewStringUTF(env, buf);
}

JNIEXPORT void JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nSetDebugLogging(
        JNIEnv *env, jclass clazz, jboolean enabled) {
    (void) env; (void) clazz;
    g_debug_logging = enabled ? 1 : 0;
    ALOGI("shizuposed: debug logging %s", g_debug_logging ? "on" : "off");
}

JNIEXPORT jstring JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nDescribeStubTemplate(
        JNIEnv *env, jclass clazz) {
    (void) clazz;
    char buf[256];
    snprintf(buf, sizeof(buf),
        "stub: self-contained (no template override, v" SHIZUPOSED_VERSION ")");
    return (*env)->NewStringUTF(env, buf);
}

JNIEXPORT jboolean JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nHookArtMethod(
        JNIEnv *env, jclass clazz, jobject method,
        jlong replacement, jlongArray out_trampoline) {
    (void) clazz;
    if (env == NULL || method == NULL || replacement == 0) return JNI_FALSE;
    int64_t art_method = (int64_t) (*env)->FromReflectedMethod(env, method);
    if (art_method == 0) return JNI_FALSE;
    if (!g_layout_valid) return JNI_FALSE;
    pthread_mutex_lock(&g_art_mu);
    for (uint32_t i = 0; i < g_art_hook_count; i++) {
        if (g_art_hooks[i].art_method == art_method) { pthread_mutex_unlock(&g_art_mu); return JNI_FALSE; }
    }
    if (g_art_hook_count >= MAX_ART_HOOKS) { pthread_mutex_unlock(&g_art_mu); return JNI_FALSE; }
    int64_t orig_entry = *(int64_t *) ((char *) art_method + g_layout_entry_offset);
    if (orig_entry == 0) { pthread_mutex_unlock(&g_art_mu); return JNI_FALSE; }
    void *tramp = alloc_code_near(orig_entry, 0x20);
    if (tramp == NULL) { pthread_mutex_unlock(&g_art_mu); return JNI_FALSE; }
    uint32_t *tp = (uint32_t *) tramp;
    emit_load64_x9(tp, (uint64_t) orig_entry);
    tp[4] = INSN_BR_X9;
    __clear_cache(tramp, (char *) tramp + 0x20);
    seal_code_page(tramp);
    void *page = (void *) (((int64_t) art_method + g_layout_entry_offset) & ~0xfffULL);
    if (mprotect(page, 0x1000, PROT_READ | PROT_WRITE) != 0) { munmap(tramp, 0x20); pthread_mutex_unlock(&g_art_mu); return JNI_FALSE; }
    *(int64_t *) ((char *) art_method + g_layout_entry_offset) = replacement;
    __clear_cache((char *) art_method + g_layout_entry_offset, (char *) art_method + g_layout_entry_offset + 8);
    mprotect(page, 0x1000, PROT_READ);
    uint32_t slot = g_art_hook_count++;
    g_art_hooks[slot].art_method = art_method;
    g_art_hooks[slot].orig_entry = orig_entry;
    g_art_hooks[slot].trampoline = tramp;
    g_art_hooks[slot].tramp_len = 0x20;
    ALOGI("art hook: %p entry %p -> %p (tramp %p)", (void *) art_method, (void *) orig_entry, (void *) replacement, tramp);
    pthread_mutex_unlock(&g_art_mu);
    if (out_trampoline != NULL) {
        jsize n = (*env)->GetArrayLength(env, out_trampoline);
        if (n > 0) { jlong v = (jlong) (intptr_t) tramp; (*env)->SetLongArrayRegion(env, out_trampoline, 0, 1, &v); }
    }
    return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nUnhookArtMethod(
        JNIEnv *env, jclass clazz, jobject method) {
    (void) clazz;
    if (env == NULL || method == NULL) return JNI_FALSE;
    int64_t art_method = (int64_t) (*env)->FromReflectedMethod(env, method);
    if (art_method == 0) return JNI_FALSE;
    pthread_mutex_lock(&g_art_mu);
    for (uint32_t i = 0; i < g_art_hook_count; i++) {
        if (g_art_hooks[i].art_method != art_method) continue;
        int64_t orig_entry = g_art_hooks[i].orig_entry;
        void *tramp = g_art_hooks[i].trampoline;
        size_t tramp_len = g_art_hooks[i].tramp_len;
        uint32_t last = --g_art_hook_count;
        if (i != last) g_art_hooks[i] = g_art_hooks[last];
        pthread_mutex_unlock(&g_art_mu);
        void *page = (void *) (((int64_t) art_method + g_layout_entry_offset) & ~0xfffULL);
        if (mprotect(page, 0x1000, PROT_READ | PROT_WRITE) != 0) return JNI_FALSE;
        *(int64_t *) ((char *) art_method + g_layout_entry_offset) = orig_entry;
        __clear_cache((char *) art_method + g_layout_entry_offset, (char *) art_method + g_layout_entry_offset + 8);
        mprotect(page, 0x1000, PROT_READ);
        if (tramp != NULL) munmap(tramp, tramp_len);
        return JNI_TRUE;
    }
    pthread_mutex_unlock(&g_art_mu);
    return JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nHookNative(
        JNIEnv *env, jclass clazz, jlong target, jlong replacement,
        jlongArray out_trampoline) {
    (void) clazz;
    if (target == 0 || replacement == 0) return JNI_FALSE;
    pthread_mutex_lock(&g_inline_mu);
    for (uint32_t i = 0; i < g_inline_hook_count; i++) {
        if (g_inline_hooks[i].addr == (void *) (intptr_t) target) { pthread_mutex_unlock(&g_inline_mu); return JNI_FALSE; }
    }
    if (g_inline_hook_count >= MAX_INLINE_HOOKS) { pthread_mutex_unlock(&g_inline_mu); return JNI_FALSE; }
    uint32_t *src = (uint32_t *) (intptr_t) target;
    uint32_t first = src[0];
    if (!is_relocatable_insn(first)) {
        ALOGW("nHookNative: first instruction 0x%08x at %p is not relocatable", first, (void *) (intptr_t) target);
        pthread_mutex_unlock(&g_inline_mu);
        return JNI_FALSE;
    }
    void *tramp = alloc_code_near(target, 0x40);
    if (tramp == NULL) { pthread_mutex_unlock(&g_inline_mu); return JNI_FALSE; }
    uint32_t *tp = (uint32_t *) tramp;
    tp[0] = first;
    int n = emit_load64_x16(&tp[1], (uint64_t) ((char *) target + 4));
    tp[1 + n] = INSN_BR_X16;
    __clear_cache(tramp, (char *) tramp + 0x40);
    seal_code_page(tramp);
    void *page = (void *) (target & ~0xfffULL);
    if (mprotect(page, 0x1000, PROT_READ | PROT_WRITE) != 0) { munmap(tramp, 0x40); pthread_mutex_unlock(&g_inline_mu); return JNI_FALSE; }
    int64_t delta = ((int64_t) replacement - (int64_t) target) >> 2;
    if (delta < -(1LL << 25) || delta >= (1LL << 25)) {
        munmap(tramp, 0x40); mprotect(page, 0x1000, PROT_READ | PROT_EXEC);
        pthread_mutex_unlock(&g_inline_mu); return JNI_FALSE;
    }
    src[0] = ((uint32_t) delta & 0x3ffffffu) | 0x14000000u;
    __clear_cache((void *) (intptr_t) target, (char *) (intptr_t) target + 4);
    mprotect(page, 0x1000, PROT_READ | PROT_EXEC);
    uint32_t slot = g_inline_hook_count++;
    g_inline_hooks[slot].addr = (void *) (intptr_t) target;
    g_inline_hooks[slot].saved_insn = first;
    g_inline_hooks[slot].trampoline = tramp;
    g_inline_hooks[slot].tramp_len = 0x40;
    pthread_mutex_unlock(&g_inline_mu);
    if (out_trampoline != NULL) {
        jsize sz = (*env)->GetArrayLength(env, out_trampoline);
        if (sz > 0) { jlong v = (jlong) (intptr_t) tramp; (*env)->SetLongArrayRegion(env, out_trampoline, 0, 1, &v); }
    }
    return JNI_TRUE;
}

JNIEXPORT jlong JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nDlsym(
        JNIEnv *env, jclass clazz, jstring lib, jstring sym) {
    (void) clazz;
    const char *libStr = (*env)->GetStringUTFChars(env, lib, NULL);
    const char *symStr = (*env)->GetStringUTFChars(env, sym, NULL);
    jlong result = 0;
    if (libStr != NULL && symStr != NULL) {
        void *h = dlopen(libStr, RTLD_NOW);
        if (h == NULL) h = dlopen(libStr, RTLD_LAZY);
        if (h != NULL) result = (jlong) (intptr_t) dlsym(h, symStr);
        (*env)->ReleaseStringUTFChars(env, lib, libStr);
        (*env)->ReleaseStringUTFChars(env, sym, symStr);
    }
    return result;
}

JNIEXPORT jlong JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nRegisterCallback(
        JNIEnv *env, jclass clazz, jobject method, jobject callback) {
    (void) clazz;
    if (method == NULL || callback == NULL) return 0;
    int64_t art_method = (int64_t) (*env)->FromReflectedMethod(env, method);
    if (art_method == 0) return 0;
    pthread_mutex_lock(&g_callback_mu);
    for (uint32_t i = 0; i < g_callback_count; i++) {
        if (g_callbacks[i].art_method == art_method) { pthread_mutex_unlock(&g_callback_mu); return 0; }
    }
    if (g_callback_count >= MAX_CALLBACKS) { pthread_mutex_unlock(&g_callback_mu); return 0; }
    if (szp_dispatch_c == NULL) {
        ALOGW("registerCallback: szp_dispatch_c unresolved — refusing stub");
        pthread_mutex_unlock(&g_callback_mu);
        return 0;
    }
    jobject cb_ref = (*env)->NewGlobalRef(env, callback);
    jobject mt_ref = (*env)->NewGlobalRef(env, method);
    if (cb_ref == NULL || mt_ref == NULL) {
        if (cb_ref) (*env)->DeleteGlobalRef(env, cb_ref);
        if (mt_ref) (*env)->DeleteGlobalRef(env, mt_ref);
        pthread_mutex_unlock(&g_callback_mu);
        return 0;
    }
    void *stub = alloc_code_near(art_method, 0x100);
    if (stub == NULL) {
        (*env)->DeleteGlobalRef(env, cb_ref);
        (*env)->DeleteGlobalRef(env, mt_ref);
        pthread_mutex_unlock(&g_callback_mu);
        return 0;
    }
    uint32_t slot = g_callback_count;
    int64_t orig_entry_for_stub = 0;
    if (g_layout_valid)
        orig_entry_for_stub = *(int64_t *) ((char *) art_method + g_layout_entry_offset);
    if (orig_entry_for_stub == 0) {
        ALOGW("registerCallback: could not read original entry for method %p", (void *) art_method);
        munmap(stub, 0x100);
        (*env)->DeleteGlobalRef(env, cb_ref);
        (*env)->DeleteGlobalRef(env, mt_ref);
        pthread_mutex_unlock(&g_callback_mu);
        return 0;
    }
    size_t stub_len = emit_callback_stub(
        (uint32_t *) stub, (int32_t) slot,
        (int64_t) (intptr_t) &szp_dispatch_c,
        (int64_t) (intptr_t) &szp_stashed_result_set,
        (int64_t) (intptr_t) &szp_take_dispatch_result,
        orig_entry_for_stub, 1);
    __clear_cache(stub, (char *) stub + stub_len);
    seal_code_page(stub);
    g_callback_count++;
    g_callbacks[slot].art_method = art_method;
    g_callbacks[slot].callback = cb_ref;
    g_callbacks[slot].method_ref = mt_ref;
    g_callbacks[slot].stub = stub;
    g_callbacks[slot].stub_len = stub_len;
    g_callbacks[slot].slot = (int32_t) slot;
    ALOGI("registerCallback: method %p -> stub %p (slot %d, %zu bytes)", (void *) art_method, stub, slot, stub_len);
    pthread_mutex_unlock(&g_callback_mu);
    return (jlong) (intptr_t) stub;
}

JNIEXPORT jboolean JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nUnregisterCallback(
        JNIEnv *env, jclass clazz, jobject method) {
    (void) clazz;
    if (method == NULL) return JNI_FALSE;
    int64_t art_method = (int64_t) (*env)->FromReflectedMethod(env, method);
    if (art_method == 0) return JNI_FALSE;
    pthread_mutex_lock(&g_callback_mu);
    for (uint32_t i = 0; i < g_callback_count; i++) {
        if (g_callbacks[i].art_method != art_method) continue;
        jobject cb = g_callbacks[i].callback;
        jobject mt = g_callbacks[i].method_ref;
        void *stub = g_callbacks[i].stub;
        size_t stub_len = g_callbacks[i].stub_len;
        uint32_t last = --g_callback_count;
        if (i != last) g_callbacks[i] = g_callbacks[last];
        pthread_mutex_unlock(&g_callback_mu);
        if (cb) (*env)->DeleteGlobalRef(env, cb);
        if (mt) (*env)->DeleteGlobalRef(env, mt);
        if (stub) munmap(stub, stub_len);
        return JNI_TRUE;
    }
    pthread_mutex_unlock(&g_callback_mu);
    return JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_shizuposed_manager_core_NativeBridge_nSetDispatchResult(
        JNIEnv *env, jclass clazz, jboolean skip,
        jboolean override_ret, jlong value) {
    (void) env; (void) clazz;
    t_dispatchResult.has_result = (skip || override_ret) ? 1 : 0;
    t_dispatchResult.value = (int64_t) value;
}

/* ─────────────────────────────────────────────────────────────
 * Direct-C handoff exports for CallSite
 * ───────────────────────────────────────────────────────────── */

int64_t shizuposed_lazy_install_artmethod(int64_t art_method) {
    if (art_method == 0 || !g_layout_valid) return 0;
    pthread_mutex_lock(&g_art_mu);
    for (uint32_t i = 0; i < g_art_hook_count; i++) {
        if (g_art_hooks[i].art_method == art_method) {
            int64_t t = (int64_t) (intptr_t) g_art_hooks[i].trampoline;
            pthread_mutex_unlock(&g_art_mu);
            return t;
        }
    }
    if (g_art_hook_count >= MAX_ART_HOOKS) { pthread_mutex_unlock(&g_art_mu); return 0; }
    int64_t orig_entry = *(int64_t *) ((char *) art_method + g_layout_entry_offset);
    if (orig_entry == 0) { pthread_mutex_unlock(&g_art_mu); return 0; }
    int64_t replacement = 0;
    pthread_mutex_lock(&g_callback_mu);
    for (uint32_t i = 0; i < g_callback_count; i++) {
        if (g_callbacks[i].art_method == art_method) { replacement = (int64_t) (intptr_t) g_callbacks[i].stub; break; }
    }
    pthread_mutex_unlock(&g_callback_mu);
    if (replacement == 0) { pthread_mutex_unlock(&g_art_mu); return 0; }
    void *tramp = alloc_code_near(orig_entry, 0x20);
    if (tramp == NULL) { pthread_mutex_unlock(&g_art_mu); return 0; }
    uint32_t *tp = (uint32_t *) tramp;
    emit_load64_x9(tp, (uint64_t) orig_entry);
    tp[4] = INSN_BR_X9;
    __clear_cache(tramp, (char *) tramp + 0x20);
    seal_code_page(tramp);
    void *page = (void *) (((int64_t) art_method + g_layout_entry_offset) & ~0xfffULL);
    if (mprotect(page, 0x1000, PROT_READ | PROT_WRITE) != 0) { munmap(tramp, 0x20); pthread_mutex_unlock(&g_art_mu); return 0; }
    *(int64_t *) ((char *) art_method + g_layout_entry_offset) = replacement;
    __clear_cache((char *) art_method + g_layout_entry_offset, (char *) art_method + g_layout_entry_offset + 8);
    mprotect(page, 0x1000, PROT_READ);
    uint32_t slot = g_art_hook_count++;
    g_art_hooks[slot].art_method = art_method;
    g_art_hooks[slot].orig_entry = orig_entry;
    g_art_hooks[slot].trampoline = tramp;
    g_art_hooks[slot].tramp_len = 0x20;
    ALOGI("lazy_install: art_method %p entry %p -> stub %p (tramp %p)", (void *) art_method, (void *) orig_entry, (void *) replacement, tramp);
    pthread_mutex_unlock(&g_art_mu);
    return (int64_t) (intptr_t) tramp;
}

int32_t shizuposed_unhook_artmethod(int64_t art_method) {
    if (art_method == 0 || !g_layout_valid) return 0;
    pthread_mutex_lock(&g_art_mu);
    for (uint32_t i = 0; i < g_art_hook_count; i++) {
        if (g_art_hooks[i].art_method != art_method) continue;
        int64_t orig_entry = g_art_hooks[i].orig_entry;
        void *tramp = g_art_hooks[i].trampoline;
        size_t tramp_len = g_art_hooks[i].tramp_len;
        uint32_t last = --g_art_hook_count;
        if (i != last) g_art_hooks[i] = g_art_hooks[last];
        pthread_mutex_unlock(&g_art_mu);
        void *page = (void *) (((int64_t) art_method + g_layout_entry_offset) & ~0xfffULL);
        if (mprotect(page, 0x1000, PROT_READ | PROT_WRITE) != 0) return 0;
        *(int64_t *) ((char *) art_method + g_layout_entry_offset) = orig_entry;
        __clear_cache((char *) art_method + g_layout_entry_offset, (char *) art_method + g_layout_entry_offset + 8);
        mprotect(page, 0x1000, PROT_READ);
        if (tramp != NULL) munmap(tramp, tramp_len);
        return 1;
    }
    pthread_mutex_unlock(&g_art_mu);
    return 0;
}

/* ─────────────────────────────────────────────────────────────
 * JNI_OnLoad — saves g_jvm for xposed_init thread
 * ───────────────────────────────────────────────────────────── */

JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void) reserved;

    g_jvm = vm;   /* save for xposed_init thread */

    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }

    ALOGI("JNI_OnLoad: libshizuposed %s", SHIZUPOSED_VERSION);

    jclass obj = (*env)->FindClass(env, "java/lang/Object");
    if (obj != NULL) {
        jmethodID hash = (*env)->GetMethodID(env, obj, "hashCode", "()I");
        jmethodID str  = (*env)->GetMethodID(env, obj, "toString", "()Ljava/lang/String;");
        if (hash != NULL && str != NULL) {
            int64_t mh = (int64_t) hash;
            int64_t ms = (int64_t) str;
            int off_h = -1, off_s = -1;
            for (int off = 0; off < 0x40; off += 8) {
                int64_t v = *(int64_t *) ((char *) mh + off);
                if (v != 0 && is_executable_ptr(v)) { off_h = off; break; }
            }
            for (int off = 0; off < 0x40; off += 8) {
                int64_t v = *(int64_t *) ((char *) ms + off);
                if (v != 0 && is_executable_ptr(v)) { off_s = off; break; }
            }
            if (off_h >= 0 && off_h == off_s) {
                g_layout_entry_offset = (uint32_t) off_h;
                g_layout_access_offset = 4;
                g_layout_valid = 1;
                ALOGI("layout probed (dynamic): entry@0x%zx access@0x%zx",
                      (size_t) off_h, (size_t) 4);
            } else {
                ALOGE("layout probe: dynamic detection failed");
            }
        } else {
            ALOGE("probe: methods not found");
        }
    } else {
        ALOGE("probe: Object not found");
    }

    jclass nb = (*env)->FindClass(env, "com/shizuposed/manager/core/NativeBridge");
    if (nb == NULL) {
        ALOGE("NativeBridge class not found");
    } else {
        JNINativeMethod methods[] = {
            { "nIsAvailable", "()Z",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nIsAvailable },
            { "nLayoutInfo", "()Ljava/lang/String;",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nLayoutInfo },
            { "nHookArtMethod", "(Ljava/lang/reflect/Method;J[J)Z",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nHookArtMethod },
            { "nUnhookArtMethod", "(Ljava/lang/reflect/Method;)Z",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nUnhookArtMethod },
            { "nHookNative", "(JJ[J)Z",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nHookNative },
            { "nDlsym", "(Ljava/lang/String;Ljava/lang/String;)J",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nDlsym },
            { "nRegisterCallback",
              "(Ljava/lang/reflect/Method;Lde/robv/android/xposed/XC_MethodHook;)J",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nRegisterCallback },
            { "nUnregisterCallback", "(Ljava/lang/reflect/Method;)Z",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nUnregisterCallback },
            { "nSetDispatchResult", "(ZZJ)V",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nSetDispatchResult },
            { "nSetDebugLogging", "(Z)V",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nSetDebugLogging },
            { "nDescribeStubTemplate", "()Ljava/lang/String;",
              (void *) Java_com_shizuposed_manager_core_NativeBridge_nDescribeStubTemplate },
        };
        int rc = (*env)->RegisterNatives(env, nb, methods,
            sizeof(methods) / sizeof(methods[0]));
        if (rc != 0) ALOGE("RegisterNatives failed: %d", rc);
    }

    return JNI_VERSION_1_6;
}
