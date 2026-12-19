#pragma once
// Host objects that stand behind guest dispatcher objects, keyed by guest address.
#include <cstdint>
#include <functional>
#include "win32/win32.h"

namespace HandleManager {
    // Registers a host object. Keeps an existing one and returns false if there is one.
    bool AddMap(uintptr_t kernelObject, uintptr_t hostHandle);
    void Replace(uintptr_t kernelObject, uintptr_t hostHandle);
    uintptr_t GetHandle(uintptr_t kernelObject); // 0 if there is none
    HANDLE GetOrCreate(uintptr_t kernelObject, const std::function<HANDLE()>& create);
}
