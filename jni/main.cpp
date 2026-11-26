//
// tinjector - 多架构（arm64-v8a / armeabi-v7a / x86 / x86_64）动态库注入器
//
// 用法：
//   tinjector -P <pid> <so绝对路径>
//       直接往指定进程 dlopen 一个 so（通用测试/调试）
//   tinjector <包名> <so绝对路径> [--core <libtcore.so路径>]
//       zygote 模式：把 libtcore.so 注入 zygote，调用 ainject(包名, so)，
//       之后目标包被拉起时由 libtcore 在 setArgV0/selinux_setcontext 处 dlopen
//   tinjector -h
//
// 原理：ptrace 挂起目标主线程 -> 远程调用 mmap 申请一页 RWX ->
//      写入 so 路径与 trap 指令 -> 远程调用 dlopen -> 读返回值 ->
//      恢复寄存器 detach。zygote 模式再多 dlsym(ainject) + 远程调用。
//

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <string>
#include <vector>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <unistd.h>
#include <elf.h>
#include <android/log.h>

#if defined(__x86_64__) || defined(__i386__)
#include <sys/user.h>
#endif

#define LOG_TAG "TInject"
#define LOGI(...) ((void)__android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__))
#define LOGE(...) ((void)__android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__))

#if defined(__LP64__)
#define IS64 1
#else
#define IS64 0
#endif

#if defined(__aarch64__)
#define ABI_TAG "arm64-v8a"
#elif defined(__arm__)
#define ABI_TAG "armeabi-v7a"
#elif defined(__x86_64__)
#define ABI_TAG "x86_64"
#elif defined(__i386__)
#define ABI_TAG "x86"
#else
#define ABI_TAG "unknown"
#endif

#define DLOPEN_FLAGS (2 | 0x100)   // RTLD_NOW | RTLD_GLOBAL

#if IS64
using EhdrT = Elf64_Ehdr;
using PhdrT = Elf64_Phdr;
using DynT  = Elf64_Dyn;
using SymT  = Elf64_Sym;
#else
using EhdrT = Elf32_Ehdr;
using PhdrT = Elf32_Phdr;
using DynT  = Elf32_Dyn;
using SymT  = Elf32_Sym;
#endif

#if IS64
typedef unsigned long long word_t;
#else
typedef unsigned int word_t;
#endif

#if defined(__x86_64__) || defined(__i386__)
typedef struct user_regs_struct regs_t;
#elif defined(__aarch64__)
struct regs_t {
    unsigned long long regs[31];
    unsigned long long sp;
    unsigned long long pc;
    unsigned long long pstate;
};
#else
struct regs_t {
    unsigned int uregs[18];   // ARM_r0..r15, cpsr, orig_r0
};
#endif

static pid_t g_pid = -1;
static word_t g_page = 0;

// ------------------------- ptrace 寄存器/内存 -------------------------

static bool ptrace_get(pid_t pid, regs_t *r) {
#if defined(__x86_64__) || defined(__i386__)
    return ptrace(PTRACE_GETREGS, pid, nullptr, r) == 0;
#else
    struct iovec io = {r, sizeof(*r)};
    return ptrace(PTRACE_GETREGSET, pid, (void *) NT_PRSTATUS, &io) == 0;
#endif
}

static bool ptrace_set(pid_t pid, regs_t *r) {
#if defined(__x86_64__) || defined(__i386__)
    return ptrace(PTRACE_SETREGS, pid, nullptr, r) == 0;
#else
    struct iovec io = {r, sizeof(*r)};
    return ptrace(PTRACE_SETREGSET, pid, (void *) NT_PRSTATUS, &io) == 0;
#endif
}

// 目标进程内存读写（允许同 uid 或 root；回退 PEEKDATA/POKEDATA）
static bool read_mem(pid_t pid, word_t addr, void *buf, size_t len) {
    size_t i = 0;
    long v = 0;
    for (; i + sizeof(long) <= len; i += sizeof(long)) {
        errno = 0;
        v = ptrace(PTRACE_PEEKDATA, pid, (void *) (addr + i), nullptr);
        if (v == -1 && errno) return false;
        memcpy((char *) buf + i, &v, sizeof(long));
    }
    if (i < len) {
        errno = 0;
        v = ptrace(PTRACE_PEEKDATA, pid, (void *) (addr + i), nullptr);
        if (v == -1 && errno) return false;
        memcpy((char *) buf + i, &v, len - i);
    }
    return true;
}

static bool write_mem(pid_t pid, word_t addr, const void *buf, size_t len) {
    size_t i = 0;
    for (; i + sizeof(long) <= len; i += sizeof(long)) {
        long v;
        memcpy(&v, (const char *) buf + i, sizeof(long));
        if (ptrace(PTRACE_POKEDATA, pid, (void *) (addr + i), (void *) v) == -1) return false;
    }
    if (i < len) {
        long v = ptrace(PTRACE_PEEKDATA, pid, (void *) (addr + i), nullptr);
        memcpy(&v, (const char *) buf + i, len - i);
        if (ptrace(PTRACE_POKEDATA, pid, (void *) (addr + i), (void *) v) == -1) return false;
    }
    return true;
}

// ------------------------- maps / ELF 符号 -------------------------

struct MapEntry { word_t start, end, offset; std::string path; std::string perms; };

static std::vector<MapEntry> read_maps(pid_t pid) {
    std::vector<MapEntry> out;
    char file[64];
    snprintf(file, sizeof(file), "/proc/%d/maps", pid);
    FILE *f = fopen(file, "r");
    if (!f) return out;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        MapEntry e{};
        char perms[8] = {0};
        char path[512] = {0};
        unsigned long long s = 0, en = 0, off = 0;
        int n = sscanf(line, "%llx-%llx %7s %llx %*s %*s %511s", &s, &en, perms, &off, path);
        if (n < 4) continue;
        e.start = (word_t) s; e.end = (word_t) en; e.offset = (word_t) off;
        e.perms = perms;
        if (n >= 5) e.path = path;
        out.push_back(e);
    }
    fclose(f);
    return out;
}

// 在本地 ELF 文件里查动态符号的 st_value
static bool elf_symbol_value(const char *path, const char *sym, word_t *value) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    bool found = false;
    EhdrT eh{};
    if (fread(&eh, sizeof(eh), 1, f) != 1 || memcmp(eh.e_ident, ELFMAG, 4) != 0) {
        fclose(f);
        return false;
    }
    for (int i = 0; i < eh.e_phnum && !found; i++) {
        PhdrT ph{};
        fseek(f, (long) (eh.e_phoff + i * eh.e_phentsize), SEEK_SET);
        if (fread(&ph, sizeof(ph), 1, f) != 1) continue;
        if (ph.p_type != PT_DYNAMIC) continue;

        long dyn_off = (long) ph.p_offset;
        std::vector<DynT> dyn;
        for (size_t k = 0; k + sizeof(DynT) <= ph.p_filesz; k += sizeof(DynT)) {
            DynT d{};
            fseek(f, dyn_off + (long) k, SEEK_SET);
            if (fread(&d, sizeof(d), 1, f) != 1) break;
            if (d.d_tag == DT_NULL) break;
            dyn.push_back(d);
        }
        word_t symtab = 0, strtab = 0;
        size_t strsz = 0;
        for (auto &d : dyn) {
            if (d.d_tag == DT_SYMTAB) symtab = (word_t) d.d_un.d_ptr;
            else if (d.d_tag == DT_STRTAB) strtab = (word_t) d.d_un.d_ptr;
            else if (d.d_tag == DT_STRSZ) strsz = (size_t) d.d_un.d_val;
        }
        if (!symtab || !strtab) continue;

        auto vaddr_to_off = [&](word_t va, long *off_out) -> bool {
            for (int j = 0; j < eh.e_phnum; j++) {
                PhdrT p2{};
                fseek(f, (long) (eh.e_phoff + j * eh.e_phentsize), SEEK_SET);
                if (fread(&p2, sizeof(p2), 1, f) != 1) continue;
                if (p2.p_type != PT_LOAD) continue;
                if (va >= p2.p_vaddr && va < p2.p_vaddr + p2.p_memsz) {
                    *off_out = (long) (p2.p_offset + (va - p2.p_vaddr));
                    return true;
                }
            }
            return false;
        };
        long sym_off = 0, str_off = 0;
        if (!vaddr_to_off(symtab, &sym_off) || !vaddr_to_off(strtab, &str_off)) continue;

        size_t count = 200000;
        for (size_t k = 0; k < count; k++) {
            SymT s{};
            fseek(f, sym_off + (long) (k * sizeof(SymT)), SEEK_SET);
            if (fread(&s, sizeof(s), 1, f) != 1) break;
            if (s.st_name == 0 || (strsz && s.st_name >= strsz)) continue;
            char name[256] = {0};
            fseek(f, str_off + (long) s.st_name, SEEK_SET);
            size_t got = fread(name, 1, sizeof(name) - 1, f);
            (void) got;
            if (strcmp(name, sym) == 0) {
                *value = (word_t) s.st_value;
                found = true;
                break;
            }
        }
    }
    fclose(f);
    return found;
}

static word_t remote_symbol(pid_t pid, const char **names, int n, const char *sym) {
    auto maps = read_maps(pid);
    for (int k = 0; k < n && !maps.empty(); k++) {
        for (auto &e : maps) {
            if (e.path.empty() || e.offset != 0) continue;
            const char *slash = strrchr(e.path.c_str(), '/');
            const char *name = slash ? slash + 1 : e.path.c_str();
            if (strcmp(name, names[k]) != 0) continue;
            word_t off = 0;
            if (!elf_symbol_value(e.path.c_str(), sym, &off)) continue;
            return e.start + off;
        }
    }
    return 0;
}

// ------------------------- 远程调用 -------------------------

static void write_trap(pid_t pid) {
    unsigned char code[8];
    size_t n = 1;
#if defined(__x86_64__) || defined(__i386__)
    code[0] = 0xCC;
    n = 1;
#elif defined(__aarch64__)
    code[0] = 0x00; code[1] = 0x00; code[2] = 0x20; code[3] = 0xD4;   // brk #0
    n = 4;
#else
    code[0] = 0xF0; code[1] = 0x00; code[2] = 0xF0; code[3] = 0xE7;   // udf #0
    n = 4;
#endif
    write_mem(pid, g_page, code, n);
    unsigned char rb = 0;
    read_mem(pid, g_page, &rb, 1);
    LOGI("trap 页 %llx 写入 %d 回读 %02x", (unsigned long long) g_page, (int) n, rb);
}

static void set_args(regs_t *r, const word_t *args, int n) {
#if defined(__x86_64__)
    if (n > 0) r->rdi = args[0];
    if (n > 1) r->rsi = args[1];
    if (n > 2) r->rdx = args[2];
    if (n > 3) r->rcx = args[3];
    if (n > 4) r->r8 = args[4];
    if (n > 5) r->r9 = args[5];
#elif defined(__i386__)
    (void) r; (void) args; (void) n;
#elif defined(__aarch64__)
    for (int i = 0; i < n && i < 8; i++) r->regs[i] = args[i];
#else
    for (int i = 0; i < n && i < 4; i++) r->uregs[i] = (unsigned int) args[i];
#endif
}

static word_t get_ret(const regs_t *r) {
#if defined(__x86_64__)
    return (word_t) r->rax;
#elif defined(__i386__)
    return (word_t) r->eax;
#elif defined(__aarch64__)
    return (word_t) r->regs[0];
#else
    return (word_t) r->uregs[0];
#endif
}

static word_t remote_call(pid_t pid, word_t fn, word_t *args, int nargs) {
    regs_t r{};
    if (!ptrace_get(pid, &r)) { LOGE("GETREGS 失败"); return 0; }
    regs_t saved = r;

    word_t sp;
#if defined(__x86_64__)
    sp = (word_t) r.rsp;
#elif defined(__i386__)
    sp = (word_t) r.esp;
#elif defined(__aarch64__)
    sp = (word_t) r.sp;
#else
    sp = (word_t) r.uregs[13];
#endif

#if defined(__i386__)
    // 32 位 x86 走栈传参：返回地址 + 参数
    sp -= sizeof(word_t) * (size_t) (nargs + 1);
    sp &= ~(word_t) 0xF;
    write_mem(pid, sp, &g_page, sizeof(word_t));
    for (int i = 0; i < nargs; i++) write_mem(pid, sp + sizeof(word_t) * (size_t) (i + 1), &args[i], sizeof(word_t));
    r.esp = sp;
    r.eip = fn;
#else
    sp -= 0x100;
    sp &= ~(word_t) 0xF;
#if defined(__x86_64__)
    sp -= sizeof(word_t);   // x86_64 SysV：函数入口处 rsp % 16 == 8
#endif
    if (!write_mem(pid, sp, &g_page, sizeof(word_t))) {
        LOGE("写返回地址失败 sp=%llx", (unsigned long long) sp);
        return 0;
    }
    word_t rb = 0;
    read_mem(pid, sp, &rb, sizeof(rb));
    if (rb != g_page) LOGI("返回地址回读不符 %llx != %llx", (unsigned long long) rb, (unsigned long long) g_page);
    set_args(&r, args, nargs);
#if defined(__x86_64__)
    r.rsp = sp;
    r.rip = fn;
#elif defined(__aarch64__)
    r.sp = sp;
    r.pc = fn;
    r.regs[30] = g_page;
#else
    r.uregs[13] = (unsigned int) sp;
    r.uregs[15] = (unsigned int) fn;
    r.uregs[14] = (unsigned int) g_page;
#endif
#endif

    if (!ptrace_set(pid, &r)) { LOGE("SETREGS 失败"); return 0; }
    if (ptrace(PTRACE_CONT, pid, nullptr, nullptr) == -1) { LOGE("CONT 失败 %s", strerror(errno)); return 0; }
    LOGI("remote_call fn=%llx sp=%llx 等 trap", (unsigned long long) fn, (unsigned long long) sp);
    int status = 0;
    for (int i = 0; i < 800; i++) {          // 最多等 4 秒
        int w = waitpid(pid, &status, __WALL | WNOHANG);
        if (w == pid) break;
        if (w < 0) { LOGE("waitpid 错误 %s", strerror(errno)); break; }
        usleep(5000);
    }
    if (!WIFSTOPPED(status)) {
        LOGE("远程调用异常 status=%d", status);
        regs_t cur0{};
        if (ptrace_get(pid, &cur0)) {
#if defined(__x86_64__)
            LOGE("超时现场 rip=%llx rsp=%llx rax=%llx", (unsigned long long) cur0.rip, (unsigned long long) cur0.rsp, (unsigned long long) cur0.rax);
#elif defined(__aarch64__)
            LOGE("超时现场 pc=%llx sp=%llx x0=%llx", (unsigned long long) cur0.pc, (unsigned long long) cur0.sp, (unsigned long long) cur0.regs[0]);
#endif
        }
    }
    else {
        if (WSTOPSIG(status) != SIGTRAP) LOGE("trap 前收到信号 %d", WSTOPSIG(status));
        regs_t cur{};
        if (ptrace_get(pid, &cur)) {
#if defined(__x86_64__)
            LOGI("trap 命中 rip=%llx rax=%llx (g_page=%llx)", (unsigned long long) cur.rip, (unsigned long long) cur.rax, (unsigned long long) g_page);
#elif defined(__aarch64__)
            LOGI("trap 命中 pc=%llx x0=%llx (g_page=%llx)", (unsigned long long) cur.pc, (unsigned long long) cur.regs[0], (unsigned long long) g_page);
#endif
        }
    }
    regs_t after{};
    ptrace_get(pid, &after);
    word_t ret = get_ret(&after);
    ptrace_set(pid, &saved);
    return ret;
}

static word_t libc_mmap(pid_t pid) {
    const char *names[] = {"libc.so"};
    return remote_symbol(pid, names, 1, "mmap");
}

static bool find_syscall_insn(pid_t pid, word_t fn, word_t *found) {
    unsigned char buf[96];
    if (!read_mem(pid, fn, buf, sizeof(buf))) return false;
    for (int i = 0; i < 88; i++) {
#if defined(__x86_64__)
        if (buf[i] == 0x0f && buf[i + 1] == 0x05) { *found = fn + (word_t) i; return true; }
#elif defined(__i386__)
        if (buf[i] == 0xcd && buf[i + 1] == 0x80) { *found = fn + (word_t) i; return true; }
#elif defined(__aarch64__)
        if (buf[i] == 0x01 && buf[i+1] == 0x00 && buf[i+2] == 0x00 && buf[i+3] == 0xD4) { *found = fn + (word_t) i; return true; }
#else
        if (buf[i] == 0x00 && buf[i+1] == 0x00 && buf[i+2] == 0x00 && buf[i+3] == 0xEF) { *found = fn + (word_t) i; return true; }
#endif
    }
    return false;
}

// 用 PTRACE_SYSCALL 在目标进程里执行一次裸系统调用（第一次 mmap 用，此时还没有 trap 页）
static word_t remote_syscall6(pid_t pid, word_t insn, long nr, word_t *a, int n) {
    regs_t r{};
    if (!ptrace_get(pid, &r)) { LOGE("GETREGS 失败"); return 0; }
    regs_t saved = r;
#if defined(__x86_64__)
    r.rip = insn; r.rax = (word_t) nr;
    if (n > 0) r.rdi = a[0];
    if (n > 1) r.rsi = a[1];
    if (n > 2) r.rdx = a[2];
    if (n > 3) r.r10 = a[3];
    if (n > 4) r.r8 = a[4];
    if (n > 5) r.r9 = a[5];
#elif defined(__i386__)
    r.eip = insn; r.eax = (unsigned int) nr;
    if (n > 0) r.ebx = (unsigned int) a[0];
    if (n > 1) r.ecx = (unsigned int) a[1];
    if (n > 2) r.edx = (unsigned int) a[2];
    if (n > 3) r.esi = (unsigned int) a[3];
    if (n > 4) r.edi = (unsigned int) a[4];
    if (n > 5) r.ebp = (unsigned int) a[5];
#elif defined(__aarch64__)
    r.pc = insn; r.regs[8] = (word_t) nr;
    for (int i = 0; i < n && i < 6; i++) r.regs[i] = a[i];
#else
    r.uregs[15] = (unsigned int) insn; r.uregs[7] = (unsigned int) nr;
    for (int i = 0; i < n && i < 6; i++) r.uregs[i] = (unsigned int) a[i];
#endif
    if (!ptrace_set(pid, &r)) { LOGE("SETREGS 失败"); return 0; }
    int status = 0;
    if (ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr) == -1) { LOGE("SYSCALL 失败 %s", strerror(errno)); return 0; }
    waitpid(pid, &status, __WALL);
    if (ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr) == -1) { LOGE("SYSCALL2 失败 %s", strerror(errno)); return 0; }
    waitpid(pid, &status, __WALL);
    regs_t after{};
    ptrace_get(pid, &after);
    word_t ret = get_ret(&after);
    ptrace_set(pid, &saved);
    return ret;
}

static bool ensure_page(pid_t pid) {
    if (g_page) return true;
    word_t mmap_addr = libc_mmap(pid);
    if (!mmap_addr) { LOGE("libc mmap 符号没找到"); return false; }
    unsigned char probe[16];
    if (read_mem(pid, mmap_addr, probe, sizeof(probe))) {
        char hex[64] = {0};
        for (int i = 0; i < 16; i++) sprintf(hex + i * 3, "%02x ", probe[i]);
        LOGI("mmap@%llx 字节: %s", (unsigned long long) mmap_addr, hex);
    }
    word_t insn = 0;
    if (!find_syscall_insn(pid, mmap_addr, &insn)) { LOGE("没找到 syscall 指令"); return false; }
    LOGI("syscall 指令@%llx", (unsigned long long) insn);
#if defined(__x86_64__)
    long nr = 9;
#elif defined(__aarch64__)
    long nr = 222;
#else
    long nr = 192;   // i386 / arm32 用 mmap2
#endif
    word_t args[6] = {0, 0x4000, 7 /*RWX*/, 0x22 /*PRIVATE|ANON*/, (word_t) -1, 0};
    g_page = remote_syscall6(pid, insn, nr, args, 6);
    if (!g_page || (long) g_page < 0) { LOGE("远程 mmap 失败 %llx", (unsigned long long) g_page); g_page = 0; return false; }
    LOGI("远程页 %llx", (unsigned long long) g_page);
    auto maps2 = read_maps(pid);
    for (auto &e : maps2)
        if (e.start >= g_page && e.start < g_page + 0x4000)
            LOGI("页映射 %llx-%llx %s %s", (unsigned long long) e.start, (unsigned long long) e.end, e.perms.c_str(), e.path.c_str());
    write_trap(pid);
    return true;
}

// ------------------------- 注入流程 -------------------------

static const char *TMP_CORE = "/data/local/tmp/libtcore.so";

// libdl 的符号通常是 "mov rdx,[rsp]; jmp rel32" 桩，真实实现是第三个参数要传调用者地址
static word_t resolve_real(pid_t pid, word_t stub) {
#if defined(__x86_64__) || defined(__i386__)
    unsigned char b[16];
    if (!read_mem(pid, stub, b, sizeof(b))) return 0;
    if (b[0] == 0x48 && b[1] == 0x8b && b[2] == 0x14 && b[3] == 0x24 && b[4] == 0xe9) {
        int32_t rel = 0;
        memcpy(&rel, b + 5, 4);
        word_t t = stub + 9 + (word_t) (long) rel;
        unsigned char tb[16] = {0};
        if (read_mem(pid, t, tb, sizeof(tb))) {
            char hex[64] = {0};
            for (int i = 0; i < 16; i++) sprintf(hex + i * 3, "%02x ", tb[i]);
            LOGI("jmp 目标 %llx 字节: %s", (unsigned long long) t, hex);
        }
        return t;
    }
#else
    (void) pid; (void) stub;
#endif
    return 0;
}

static word_t find_module_base(pid_t pid, const char *path) {
    auto maps = read_maps(pid);
    for (auto &e : maps) {
        if (e.offset == 0 && !e.path.empty() && strstr(e.path.c_str(), path)) return e.start;
    }
    return 0;
}

static bool inject(const char *pkg, const char *so, const char *core, bool zygote_mode) {
    pid_t pid = g_pid;
    if (ptrace(PTRACE_ATTACH, pid, nullptr, nullptr) == -1) {
        LOGE("attach %d 失败: %s", pid, strerror(errno));
        return false;
    }
    int status = 0;
    waitpid(pid, &status, __WALL);

    bool ok = false;
    auto work = [&]() -> bool {
    if (!ensure_page(pid)) return false;

    {   // 自检：远程调用 getpid，验证寄存器传参/返回值正确
        const char *n[] = {"libc.so"};
        word_t gp = remote_symbol(pid, n, 1, "getpid");
        word_t r = gp ? remote_call(pid, gp, nullptr, 0) : 0;
        LOGI("自检 getpid 远程=%d 本地=%d", (int) r, (int) getpid());
        word_t ma = remote_symbol(pid, n, 1, "malloc");
        word_t aa[1] = {64};
        word_t mp = ma ? remote_call(pid, ma, aa, 1) : 0;
        LOGI("自检 malloc(64) -> %llx", (unsigned long long) mp);
    }

    const char *lib = core ? core : so;
    word_t lib_str = g_page + 0x200;
    if (!write_mem(pid, lib_str, lib, strlen(lib) + 1)) { LOGE("写路径失败"); return false; }

    const char *dl_names64[] = {"libdl.so", "linker64"};
        const char *dl_names32[] = {"libdl.so", "linker"};
        word_t dlopen_addr = remote_symbol(pid, IS64 ? dl_names64 : dl_names32, 2, "dlopen");
        if (!dlopen_addr) { LOGE("dlopen 符号没找到"); return false; }
        {
            unsigned char db[16];
            if (read_mem(pid, dlopen_addr, db, sizeof(db))) {
                char hex[64] = {0};
                for (int i = 0; i < 16; i++) sprintf(hex + i * 3, "%02x ", db[i]);
                LOGI("dlopen@%llx 字节: %s", (unsigned long long) dlopen_addr, hex);
            }
        }
        word_t real = resolve_real(pid, dlopen_addr);
        word_t call_fn = real ? real : dlopen_addr;
        word_t args[3] = {lib_str, DLOPEN_FLAGS, dlopen_addr};
        word_t h = remote_call(pid, call_fn, args, real ? 3 : 2);
        LOGI("dlopen(%s) -> %llx", lib, (unsigned long long) h);
        if (!h || (unsigned long long) h >= 0x800000000000ULL) {
            // libdl 的 dlopen 可能只是跳转桩，退回 linker 的 __dlopen 再试一次
            const char *lk[] = {"linker64"};
            word_t dl2 = remote_symbol(pid, lk, 1, "__dlopen");
            LOGI("__dlopen 地址 %llx", (unsigned long long) dl2);
            if (dl2) {
                h = remote_call(pid, dl2, args, 2);
                LOGI("__dlopen(%s) -> %llx", lib, (unsigned long long) h);
            }
        }
        if (!h) { LOGE("dlopen 返回空"); return false; }

        if (!zygote_mode) {
            // 兜底：dlopen 的返回值不可靠时，直接从 maps 定位已加载的 so，调用它的 jni_local 入口
            word_t base = find_module_base(pid, so);
            LOGI("so 基址 %llx", (unsigned long long) base);
            if (base) {
                word_t off = 0;
                if (elf_symbol_value(so, "jni_local", &off)) {
                    LOGI("调用远程 jni_local %llx", (unsigned long long) (base + off));
                    remote_call(pid, base + off, nullptr, 0);
                } else {
                    LOGE("没找到 jni_local 符号");
                }
            }
            return true;
        }

        word_t dlsym_addr = remote_symbol(pid, IS64 ? dl_names64 : dl_names32, 2, "dlsym");
        if (!dlsym_addr) { LOGE("dlsym 符号没找到"); return false; }
        word_t naddr = g_page + 0xA00;
        const char *sym = "ainject";
        write_mem(pid, naddr, sym, strlen(sym) + 1);
        word_t dargs[2] = {h, naddr};
        word_t fn = remote_call(pid, dlsym_addr, dargs, 2);
        LOGI("dlsym(ainject) -> %llx", (unsigned long long) fn);
        if (!fn) { LOGE("ainject 符号解析失败"); return false; }

        word_t paddr = g_page + 0xB00;
        word_t saddr = g_page + 0xC00;
        write_mem(pid, paddr, pkg, strlen(pkg) + 1);
        write_mem(pid, saddr, so, strlen(so) + 1);
        word_t aargs[2] = {paddr, saddr};
        remote_call(pid, fn, aargs, 2);
        LOGI("ainject(%s, %s) 已调用", pkg, so);
        return true;
    };
    ok = work();
    ptrace(PTRACE_DETACH, pid, nullptr, nullptr);
    return ok;
}

static pid_t find_zygote(bool is64) {
    FILE *f = popen("ps -A -o PID,NAME 2>/dev/null", "r");
    if (!f) return -1;
    char line[256];
    pid_t pid = -1;
    while (fgets(line, sizeof(line), f)) {
        char name[128] = {0};
        pid_t p = 0;
        if (sscanf(line, "%d %127s", &p, name) == 2) {
            if (strcmp(name, is64 ? "zygote64" : "zygote") == 0) { pid = p; break; }
        }
    }
    pclose(f);
    return pid;
}

static void usage() {
    printf("tinjector (%s)\n", ABI_TAG);
    printf("  tinjector -P <pid> <so路径>        往指定进程 dlopen 一个 so\n");
    printf("  tinjector <包名> <so路径> [--core <libtcore路径>]\n");
    printf("                                      zygote 模式：注入 libtcore.so 并调用 ainject(包名, so)\n");
    printf("  tinjector -h\n");
}

int main(int argc, char **argv) {
    LOGI("tinjector %s start", ABI_TAG);
    if (argc < 2) { usage(); return 1; }
    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) { usage(); return 0; }

    const char *core = TMP_CORE;
    for (int i = 1; i + 1 < argc; i++)
        if (strcmp(argv[i], "--core") == 0) core = argv[i + 1];

    if (strcmp(argv[1], "-P") == 0) {
        if (argc < 4) { usage(); return 1; }
        g_pid = atoi(argv[2]);
        printf("inject pid=%d so=%s\n", g_pid, argv[3]);
        bool ok = inject(nullptr, argv[3], argv[3], false);
        printf(ok ? "OK\n" : "FAIL\n");
        return ok ? 0 : 2;
    }

    if (argc < 3) { usage(); return 1; }
    g_pid = find_zygote(IS64);
    if (g_pid <= 0) { LOGE("找不到 zygote"); return 3; }
    printf("zygote=%d pkg=%s so=%s core=%s\n", g_pid, argv[1], argv[2], core);
    bool ok = inject(argv[1], argv[2], core, true);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok ? 0 : 2;
}
