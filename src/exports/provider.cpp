#include "exports/provider.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"

#include <shared_mutex>
#include <unordered_map>

static std::shared_mutex Lock;
static std::unordered_map<std::string, Provider::Function> Functions; // elements never move
struct DataExport { uint64_t Address; size_t Size; };
static std::unordered_map<std::string, DataExport> Data;

void Provider::AddFunction(const char* name, PVOID handler, Signature info) {
    std::unique_lock Guard(Lock);
    Functions[name] = { handler, info };
}

bool Provider::AddDataImpl(const char* name, const void* data, size_t size) {
    uint64_t Address = UnicornMem::AllocateVariable(UnicornThread::GetCurrentEngine(), size < 0x10 ? 0x10 : size, name);
    auto Host = UnicornMem::UcToHost(Address);
    if (!Host) {
        Logger::Log("{RED}Cannot allocate data export %s{RESET}\n", name);
        return false;
    }
    memcpy(Host, data, size);
    std::unique_lock Guard(Lock);
    Data[name] = { Address, size };
    return true;
}

PVOID Provider::FindFunction(const std::string& name) {
    std::shared_lock Guard(Lock);
    auto It = Functions.find(name);
    return It == Functions.end() ? nullptr : It->second.Handler;
}

const Provider::Function* Provider::FindFunctionInfo(const std::string& name) {
    std::shared_lock Guard(Lock);
    auto It = Functions.find(name);
    return It == Functions.end() ? nullptr : &It->second;
}

uint64_t Provider::FindData(const std::string& name, size_t* size) {
    std::shared_lock Guard(Lock);
    auto It = Data.find(name);
    if (It == Data.end()) return 0;
    if (size) *size = It->second.Size;
    return It->second.Address;
}

void Provider::SetDataAddress(const std::string& name, uint64_t address) {
    std::unique_lock Guard(Lock);
    auto It = Data.find(name);
    if (It != Data.end()) It->second.Address = address;
}

uint64_t Provider::unimplemented_stub() {
    Logger::Log("{RED}\tImport without a handler called, returning 0{RESET}\n");
    return 0;
}
