#include "kernel/dbg/dbg_print.h"
#include "win32/format.h"

static void LogGuestText(const char* Source, PCSTR Format, va_list Ap, size_t NamedArgs) {
    uint64_t Args[kMaxGuestArgs] = {};
    size_t Count = kMaxGuestArgs - NamedArgs;
    for (size_t I = 0; I < Count; I++) Args[I] = va_arg(Ap, uint64_t);

    auto HostFormat = UcPtr((char*)Format);
    if (!HostFormat) return;
    auto Text = FormatGuest(HostFormat, { Args, Count, [](uint64_t Address) -> const void* { return UnicornMem::UcToHost(Address); } });
    while (!Text.empty() && (Text.back() == '\n' || Text.back() == '\r')) Text.pop_back();
    Logger::Log("{GRY}%s %s{RESET}\n", Source, Text.c_str());
}

NTSTATUS h_DbgPrintEx(ULONG ComponentId, ULONG Level, PCSTR Format, ...) {
    char Source[64];
    snprintf(Source, sizeof(Source), "[DbgPrintEx %u:%u]", (unsigned)ComponentId, (unsigned)Level);
    va_list Ap;
    va_start(Ap, Format);
    LogGuestText(Source, Format, Ap, 3);
    va_end(Ap);
    return STATUS_SUCCESS;
}

NTSTATUS h_DbgPrint(PCSTR Format, ...) {
    va_list Ap;
    va_start(Ap, Format);
    LogGuestText("[DbgPrint]", Format, Ap, 1);
    va_end(Ap);
    return STATUS_SUCCESS;
}
