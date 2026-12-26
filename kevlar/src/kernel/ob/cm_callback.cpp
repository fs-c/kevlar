// Registry callbacks (CmRegisterCallback*).
#include "kernel/handlers.h"
#include "kernel/callbacks.h"

#include <atomic>

static std::atomic<int64_t> NextCookie = 0x1CAFEBABE;

static NTSTATUS h_CmRegisterCallbackEx(
    PVOID Function, PUNICODE_STRING /*Altitude*/, PVOID /*Driver*/, PVOID Context, PLARGE_INTEGER Cookie, PVOID /*Reserved*/) {
    int64_t Value = NextCookie++;
    if (auto HostCookie = UcPtr(Cookie)) HostCookie->QuadPart = Value;
    Callbacks::Register(
        { .Type = Callbacks::Kind::Registry, .Routine = (uint64_t)Function, .Context = (uint64_t)Context, .Handle = (uint64_t)Value });
    return STATUS_SUCCESS;
}

static NTSTATUS h_CmUnRegisterCallback(LARGE_INTEGER Cookie) {
    return Callbacks::Unregister(Callbacks::Kind::Registry, (uint64_t)Cookie.QuadPart) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

static NTSTATUS h_CmRegisterCallback(PVOID Function, PVOID Context, PLARGE_INTEGER Cookie) {
    return h_CmRegisterCallbackEx(Function, nullptr, nullptr, Context, Cookie, nullptr);
}

void Kernel::RegisterCmCallback() {
    AddHandler("CmRegisterCallbackEx", h_CmRegisterCallbackEx);
    AddHandler("CmUnRegisterCallback", h_CmUnRegisterCallback);
    AddHandler("CmRegisterCallback", h_CmRegisterCallback);
}
