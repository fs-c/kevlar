// What programs register for exceptions, and how they raise and continue. engine/exceptions.h finds the handlers.
#include "engine/exceptions.h"
#include "engine/engine.h"
#include "engine/threading.h"
#include "user/handlers.h"

std::vector<uint64_t> User::ExceptionHandlers() {
    auto P = Current();
    if (!P) return {};
    std::lock_guard Guard(P->HandlerLock);
    std::vector<uint64_t> Result;
    for (auto& [Handle, Address] : P->VectoredHandlers) Result.push_back(Address);
    return Result;
}

uint64_t User::UnhandledFilter() {
    auto P = Current();
    return P ? P->UnhandledFilter.load() : 0;
}

// Returns a handle for the removal.
static uint64_t AddVectored(uint32_t First, uint64_t Handler) {
    auto& P = *User::Current();
    uint64_t Handle = User::HeapAllocate(0x28);
    std::lock_guard Guard(P.HandlerLock);
    P.VectoredHandlers.insert(First ? P.VectoredHandlers.begin() : P.VectoredHandlers.end(), { Handle, Handler });
    return Handle;
}

static uint32_t RemoveVectored(uint64_t Handle) {
    auto& P = *User::Current();
    std::lock_guard Guard(P.HandlerLock);
    return std::erase_if(P.VectoredHandlers, [&](auto& Entry) { return Entry.first == Handle; }) ? User::HeapRelease(Handle) : 0;
}

static NTSTATUS Continue(CONTEXT* Context, uint64_t) {
    CONTEXT Host;
    if (!UnicornMem::Read(UnicornThread::GetCurrentEngine(), (uint64_t)Context, &Host, sizeof(Host))) throw GuestFault((uint64_t)Context);
    // Registers that it leaves out stay as they are after this call.
    CONTEXT Now;
    Exceptions::CaptureContext(UnicornThread::GetCurrentEngine(), Now);
    if (!(Host.ContextFlags & 1)) {
        UnicornMem::Read(UnicornThread::GetCurrentEngine(), Now.Rsp, &Host.Rip, sizeof(Host.Rip));
        Host.Rsp = Now.Rsp + 8;
        Host.EFlags = Now.EFlags;
        Host.ContextFlags |= 1;
    }
    UnicornEmu::ContinueWith(Host);
    return STATUS_SUCCESS;
}

void User::RegisterExceptions() {
    for (auto Name : { "AddVectoredExceptionHandler", "RtlAddVectoredExceptionHandler" }) AddHandler(Name, AddVectored);
    for (auto Name : { "RemoveVectoredExceptionHandler", "RtlRemoveVectoredExceptionHandler" }) AddHandler(Name, RemoveVectored);
    AddHandler("SetUnhandledExceptionFilter", [](uint64_t Filter) { return Current()->UnhandledFilter.exchange(Filter); });
    // What runtimes call in the filter around a program: the program's own filter, then the end.
    AddHandler("UnhandledExceptionFilter", [](void* Pointers) {
        uint64_t Filter = UnhandledFilter();
        int32_t Result = Filter ? (int32_t)UnicornEmu::CallGuest(Filter, { (uint64_t)Pointers, 0, 0, 0 }) : 0;
        return Result ? Result : EXCEPTION_EXECUTE_HANDLER;
    });
    AddHandler("ntdll.dll!NtContinue", Continue);
    AddHandler("ntdll.dll!NtContinueEx", Continue);
}
