# 第三方组件与许可声明 / THIRD_PARTY_NOTICES

本仓库包含或链接以下第三方代码，逐一列出来源、许可与商用可行性。**发布/商用前请按本表执行**。

## 1. TInjector 本体（上游）

- 来源：Mrack 的 TInjector（`core/core.cpp`、`core/utils.cpp`、`core/hide.cpp`、`test/*` 等头注释标注 "Created by Mrack"）
- 上游许可：**未声明**（原始项目未附 LICENSE 文件）
- 商用：⚠️ **不可直接商用**，需先向原作者取得书面授权
- 本仓库对上游代码的改动已在 README 「实现要点」中逐条列出，并保留原有头注释

## 2. Dobby

- 用途：`core/dobby/dobby.h` + 预编译 `core/{arm64-v8a,armeabi-v7a,x86,x86_64}/libdobby.a`
   （x86 / x86_64 的预编译库取自同作者的 MCPE-ImGuiMod 工程 `jni/Dobby/`）
- 上游：https://github.com/jmpews/Dobby
- 许可：**Apache License 2.0**
- 商用：✅ 允许商用，需保留版权与许可声明、附 NOTICE
- 注意：预编译 `.a` 是二进制分发，同样受 Apache-2.0 约束

## 3. ELFIO

- 用途：`core/elfio/*.hpp`，用于 ELF 解析
- 上游：https://github.com/serge1/ELFIO
- 许可：**MIT**
- 商用：✅ 允许商用，需保留版权与许可声明

## 4. nlohmann/json

- 用途：`core/json.hpp`
- 上游：https://github.com/nlohmann/json
- 许可：**MIT**
- 商用：✅ 允许商用，需保留版权与许可声明

## 5. 本次移植与新增代码

- 范围：`jni/main.cpp`（重写的命令行注入器）、`jni/demo/demo.cpp`、`jni/Android.mk`、`jni/Application.mk`、对上游 `utils.cpp` / `core.cpp` 的可移植性改动
- 作者：ATEXWONB
- 许可：**Apache License 2.0**
- 商用：✅ 允许商用，需保留声明

## 6. Android NDK 运行时

- 产物链接 NDK r26d 的 libc/libdl/liblog（系统库，运行时由设备提供）
- 许可：NDK 自带 notices（`$NDK/NOTICE`），随 APK/二进制分发时需随附该 NOTICE

---

## 一句话总结

- **可以商用**：Dobby（Apache-2.0）、ELFIO（MIT）、nlohmann/json（MIT）、本次移植代码（Apache-2.0）
- **不能直接商用**：TInjector 上游本体（许可未声明，需作者授权）
