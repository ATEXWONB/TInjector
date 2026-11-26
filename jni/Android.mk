LOCAL_PATH := $(call my-dir)
MAIN_LOCAL_PATH := $(call my-dir)

# ---- 预编译 Dobby（四架构）----
include $(CLEAR_VARS)
LOCAL_MODULE := local_dobby
LOCAL_SRC_FILES := core/$(TARGET_ARCH_ABI)/libdobby.a
include $(PREBUILT_STATIC_LIBRARY)

# ---- tinjector：CLI 注入器 ----
include $(CLEAR_VARS)
LOCAL_MODULE := tinjector
LOCAL_SRC_FILES := main.cpp
LOCAL_CPPFLAGS := -Os -std=c++17 -fdata-sections -ffunction-sections -DABI_NAME=\"$(TARGET_ARCH_ABI)\"
LOCAL_LDLIBS := -llog -ldl
include $(BUILD_EXECUTABLE)

# ---- tcore：zygote 侧加载器 ----
include $(CLEAR_VARS)
LOCAL_MODULE := tcore
LOCAL_SRC_FILES := core/core.cpp core/utils.cpp core/hide.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)/core $(LOCAL_PATH)
LOCAL_CPPFLAGS := -Os -std=c++17 -fdata-sections -ffunction-sections -DABI_NAME=\"$(TARGET_ARCH_ABI)\"
LOCAL_LDLIBS := -llog -ldl
LOCAL_STATIC_LIBRARIES := local_dobby
include $(BUILD_SHARED_LIBRARY)

# ---- demo：验证用 payload（加载即写标记文件）----
include $(CLEAR_VARS)
LOCAL_MODULE := demo
LOCAL_SRC_FILES := demo/demo.cpp
LOCAL_CPPFLAGS := -Os -std=c++17 -DABI_NAME=\"$(TARGET_ARCH_ABI)\"
LOCAL_LDLIBS := -llog
include $(BUILD_SHARED_LIBRARY)

# ---- testso：上游示例 payload ----
include $(CLEAR_VARS)
LOCAL_MODULE := testso
LOCAL_SRC_FILES := test/testso.cpp test/utils.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)/core
LOCAL_LDLIBS := -llog
LOCAL_STATIC_LIBRARIES := local_dobby
LOCAL_CPPFLAGS := -Os -std=c++17 -fdata-sections -ffunction-sections -DABI_NAME=\"$(TARGET_ARCH_ABI)\"
include $(BUILD_SHARED_LIBRARY)
