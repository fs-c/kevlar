#include "kernel/ob/handle_manager.h"

#include <mutex>
#include <unordered_map>

static std::mutex HandleLock;
static std::unordered_map<uintptr_t, uintptr_t> HandleMap;

bool HandleManager::AddMap(uintptr_t kernelObject, uintptr_t hostHandle) {
    std::lock_guard Guard(HandleLock);
    return HandleMap.emplace(kernelObject, hostHandle).second;
}

void HandleManager::Replace(uintptr_t kernelObject, uintptr_t hostHandle) {
    std::lock_guard Guard(HandleLock);
    auto& Current = HandleMap[kernelObject];
    if (Current) CloseHandle((HANDLE)Current);
    Current = hostHandle;
}

uintptr_t HandleManager::GetHandle(uintptr_t kernelObject) {
    std::lock_guard Guard(HandleLock);
    auto It = HandleMap.find(kernelObject);
    return It == HandleMap.end() ? 0 : It->second;
}

HANDLE HandleManager::GetOrCreate(uintptr_t kernelObject, const std::function<HANDLE()>& create) {
    std::lock_guard Guard(HandleLock);
    auto& Handle = HandleMap[kernelObject];
    if (!Handle) Handle = (uintptr_t)create();
    return (HANDLE)Handle;
}
