// demo payload：被注入器加载后，构造器立即在目标应用的私有目录里写一个标记文件。
// 文件存在 = 动态库已被成功加载并执行。
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <unistd.h>
#include <android/log.h>

#define LOG_TAG "TinjDemo"
#define LOGI(...) ((void)__android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__))

#ifndef ABI_NAME
#define ABI_NAME "unknown"
#endif

static void get_pkg(char *out, size_t n) {
    out[0] = 0;
    FILE *f = fopen("/proc/self/cmdline", "r");
    if (!f) return;
    size_t got = fread(out, 1, n - 1, f);
    fclose(f);
    if (got == 0) { out[0] = 0; return; }
    out[n - 1] = 0;
    char *colon = strchr(out, ':');
    if (colon) *colon = 0;
    char *nl = strchr(out, '\n');
    if (nl) *nl = 0;
}

static void write_markers() {
    char pkg[256];
    get_pkg(pkg, sizeof(pkg));
    char path[512];
    int wrote = 0;

    if (pkg[0]) {
        snprintf(path, sizeof(path), "/data/data/%s/files/tinj_demo.txt", pkg);
        FILE *g = fopen(path, "a");
        if (g) {
            fprintf(g, "loaded abi=%s pid=%d pkg=%s\n", ABI_NAME, getpid(), pkg);
            fclose(g);
            wrote = 1;
        }
    }
    // 备用路径（root/shell 可读）
    snprintf(path, sizeof(path), "/data/local/tmp/tinj_demo_%s.txt", ABI_NAME);
    FILE *h = fopen(path, "a");
    if (h) {
        fprintf(h, "loaded pid=%d pkg=%s\n", getpid(), pkg[0] ? pkg : "-");
        fclose(h);
        wrote = 1;
    }
    LOGI("demo loaded abi=%s pid=%d pkg=%s wrote=%d", ABI_NAME, getpid(), pkg, wrote);
}

extern "C" __attribute__((visibility("default"))) void jni_local() {
    write_markers();
}

__attribute__((constructor)) static void demo_init() {
    write_markers();
}

__attribute__((destructor)) static void demo_fini() {
    LOGI("demo unloaded");
}
