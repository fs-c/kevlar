#pragma once
// Host objects that stand behind guest dispatcher objects, keyed by guest address.
#include <cstdint>
#include <functional>
#include "win32/win32.h"

namespace HandleManager {
// Registers a host object. Keeps an existing one and returns false if there is one.
bool AddMap(uintptr_t KernelObject, uintptr_t HostHandle);
void Replace(uintptr_t KernelObject, uintptr_t HostHandle);
uintptr_t GetHandle(uintptr_t KernelObject); // 0 if there is none
HANDLE GetOrCreate(uintptr_t KernelObject, const std::function<HANDLE()>& Create);
}
