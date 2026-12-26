#include "exports/provider.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/threading.h"

#include <shared_mutex>
#include <unordered_map>

static std::shared_mutex Lock;
static std::unordered_map<std::string, Provider::Function> Functions; // elements never move
struct DataExport {
    uint64_t Address;
    size_t Size;
};
static std::unordered_map<std::string, DataExport> Data;

void Provider::AddFunction(const char* Name, PVOID Handler, Signature Info) {
    std::unique_lock Guard(Lock);
    Functions[Name] = { Handler, Info };
}

bool Provider::AddDataImpl(const char* Name, const void* Value, size_t Size) {
    uint64_t Address = UnicornMem::AllocateVariable(UnicornThread::GetCurrentEngine(), Size < 0x10 ? 0x10 : Size, Name);
    auto Host = UnicornMem::UcToHost(Address);
    if (!Host) {
        Logger::Log("{RED}Cannot allocate data export %s{RESET}\n", Name);
        return false;
    }
    memcpy(Host, Value, Size);
    std::unique_lock Guard(Lock);
    Data[Name] = { Address, Size };
    return true;
}

PVOID Provider::FindFunction(const std::string& Name) {
    std::shared_lock Guard(Lock);
    auto It = Functions.find(Name);
    return It == Functions.end() ? nullptr : It->second.Handler;
}

const Provider::Function* Provider::FindFunctionInfo(const std::string& Name) {
    std::shared_lock Guard(Lock);
    auto It = Functions.find(Name);
    return It == Functions.end() ? nullptr : &It->second;
}

uint64_t Provider::FindData(const std::string& Name, size_t* Size) {
    std::shared_lock Guard(Lock);
    auto It = Data.find(Name);
    if (It == Data.end()) return 0;
    if (Size) *Size = It->second.Size;
    return It->second.Address;
}

void Provider::SetDataAddress(const std::string& Name, uint64_t Address) {
    std::unique_lock Guard(Lock);
    auto It = Data.find(Name);
    if (It != Data.end()) It->second.Address = Address;
}

uint64_t Provider::UnimplementedStub() {
    Logger::Log("{RED}\tImport without a handler called, returning 0{RESET}\n");
    return 0;
}
