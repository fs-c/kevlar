#include "kernel/ob/handle_manager.h"

#include <mutex>
#include <unordered_map>

static std::mutex HandleLock;
static std::unordered_map<uintptr_t, uintptr_t> HandleMap;

bool HandleManager::AddMap(uintptr_t KernelObject, uintptr_t HostHandle) {
    std::lock_guard Guard(HandleLock);
    return HandleMap.emplace(KernelObject, HostHandle).second;
}

void HandleManager::Replace(uintptr_t KernelObject, uintptr_t HostHandle) {
    std::lock_guard Guard(HandleLock);
    auto& Current = HandleMap[KernelObject];
    if (Current) CloseHandle((HANDLE)Current);
    Current = HostHandle;
}

uintptr_t HandleManager::GetHandle(uintptr_t KernelObject) {
    std::lock_guard Guard(HandleLock);
    auto It = HandleMap.find(KernelObject);
    return It == HandleMap.end() ? 0 : It->second;
}

HANDLE HandleManager::GetOrCreate(uintptr_t KernelObject, const std::function<HANDLE()>& Create) {
    std::lock_guard Guard(HandleLock);
    auto& Handle = HandleMap[KernelObject];
    if (!Handle) Handle = (uintptr_t)Create();
    return (HANDLE)Handle;
}
