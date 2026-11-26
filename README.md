# TInjector（四架构移植版）

Android 动态库注入器（ptrace + 远程调用）。本仓库是 [Mrack](https://github.com/Mrack) 原始 TInjector 的多架构移植版，**新增支持 x86 / x86_64**，并重写了缺失的命令行注入器 `tinjector`。

> 本仓库只做「加载动态库 / 让目标进程执行代码」这件事，用于**自己拥有或已获授权的进程**做调试、测试、安全研究。请勿用于任何未授权用途。

## 支持架构

| ABI | 状态 | 说明 |
| --- | --- | --- |
| arm64-v8a | ✅ | 上游原有，完整功能 |
| armeabi-v7a | ✅ | 上游原有（部分 ARM64 专用逻辑退化为通用实现） |
| x86_64 | ✅ | 本次新增（Dobby 预编译库取自 MCPE-ImGuiMod 项目） |
| x86 | ✅ | 本次新增（同上） |

## 产物

`libs/<abi>/` 下每个架构四件套：

- `tinjector` —— 命令行注入器（可执行）
- `libtcore.so` —— 核心注入库（提供 `ainject(pkg, so)` 入口）
- `libtestso.so` —— 上游自带的被测库
- `libdemo.so` —— 验证用 payload：被加载后向目标应用私有目录写 `files/tinj_demo.txt`

## 用法

```sh
# 直接注入到指定 pid（最简路径）
./tinjector -P <pid> /data/local/tmp/payload.so

# zygote 模式：注入 libtcore.so 到 zygote，再由 ainject 拉起目标包
./tinjector <package.name> /data/local/tmp/payload.so --core /data/local/tmp/libtcore.so
```

需要 root（ptrace 需要 `CAP_SYS_PTRACE`，通常由 Magisk `su` 提供）。

## 实现要点（本次移植改动）

1. **`main.cpp` 重写**：原始 zip 中 `jni/main.cpp` 缺失，`Android.mk` 却引用了它。本仓库按如下流程重写：
   - `PTRACE_ATTACH` 目标主线程；
   - 本地解析目标 maps 里的 `libc.so` 文件，`base + st_value` 得到 `mmap` 远程地址；
   - 用 `PTRACE_SYSCALL` 在目标里执行一次裸 `mmap` 系统调用（x86_64=9、i386=192 `mmap2`、arm64=222、arm=192），拿到一页 RWX；
   - 在该页写入 trap 指令（x86 `0xCC`、arm64 `brk #0`、arm32 `udf #0`）；
   - 以后每次远程调用 = 设寄存器（含参数）+ `PTRACE_CONT` + 等 trap + 读返回值；
   - x86_64 特别注意 SysV 栈对齐（函数入口 `rsp % 16 == 8`），否则 libc 的 SSE 指令会直接 SIGSEGV。
2. **`core/utils.cpp` / `test/utils.cpp`**：`get_linker_path()` 的 `#if defined(__aarch64__)` 改为 `#if defined(__LP64__)`，否则 x86_64 会去选 32 位的 `linker`。
3. **`core/core.cpp`**：`ainject` 里判断 fork 是否已 hook 的 ARM64 指令字节比较加了 `#if defined(__aarch64__)`，其它架构用 `static bool hooked` 标志。
4. **`Android.mk` 重写**为四模块并带 `-DABI_NAME=<abi>`；`Application.mk` 的 `APP_ABI := arm64-v8a armeabi-v7a x86 x86_64`。
5. **新增 `jni/demo/demo.cpp`**：验证 payload，构造器与导出的 `jni_local()` 都会写标记文件。

## 已知状态（实测）

- 四架构 `ndk-build` 全部零错误。
- 雷电模拟器 14（Android 14 / x86_64，带 ARM 翻译）上实测：
  - attach、远程 syscall `mmap`、远程调用 `getpid`/`malloc` 均正确（返回值与本地/合法指针一致）；
  - `dlopen` 对**不存在的路径**正确返回 0；对真实库能把 `libdemo.so` 映射进目标进程（`/proc/<pid>/maps` 可见 `r-xp`），但返回值不稳定，构造函数未能执行，`jni_local` 远程调用崩溃 —— **x86/x86_64 的 dlopen 路径仍未跑通**，还需要继续排查（怀疑点：libdl 跳转桩的 caller 地址约定、以及在被 ptrace 冻结的线程里调用 linker 的状态要求）。
- arm64 / arm32 逻辑未在本轮重新回归，但代码路径与上游一致。

## 第三方组件与许可

见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。简表：

| 组件 | 来源 | 许可 | 可商用 |
| --- | --- | --- | --- |
| TInjector 本体 | Mrack（原项目未声明许可） | ⚠️ 未声明 | 需向作者取得授权后再商用 |
| Dobby | jmpews/Dobby | Apache-2.0 | ✅ 可商用（保留声明） |
| elfio | serge1/ELFIO | MIT | ✅ |
| nlohmann/json | nlohmann | MIT | ✅ |
| 本次移植/新增代码 | ATEXWONB | Apache-2.0 | ✅ |

## 构建

```sh
export NDK=/opt/android-sdk/ndk/android-ndk-r26d
cd TInjector
$NDK/ndk-build -j8 NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk NDK_APPLICATION_MK=jni/Application.mk
```

产物落在 `libs/<abi>/`。
