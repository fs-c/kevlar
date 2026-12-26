// Kernel debugger functions (DbgPrompt, KdChangeOption, KdSystemDebugControl): no debugger is attached.
#include "kernel/handlers.h"
#include "engine/gaps.h"

static ULONG h_DbgPrompt(PCCH Prompt, PCH /*Response*/, ULONG /*Length*/) {
    Logger::Log("{MAG}\tDbgPrompt: \"%s\"{RESET}\n", Prompt ? UcString(Prompt).data() : "(null)");
    return 0;
}

static NTSTATUS h_KdChangeOption(
    ULONG /*Option*/, ULONG /*InBufferBytes*/, PVOID /*InBuffer*/, ULONG /*OutBufferBytes*/, PVOID /*OutBuffer*/, PULONG /*OutBufferNeeded*/) {
    return 0xC0000354; // STATUS_DEBUGGER_INACTIVE
}

static NTSTATUS h_KdSystemDebugControl(int Command, PVOID /*InputBuffer*/, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength,
    PULONG ReturnLength, KPROCESSOR_MODE /*PreviousMode*/) {
    Gaps::Report(Gaps::Kind::Invented, Gaps::Text("KdSystemDebugControl command %d", Command),
        Gaps::Text("%u bytes in, %u bytes of zeroes out, returning success", InputBufferLength, OutputBufferLength));
    auto HostRetLen = UcPtr(ReturnLength);
    if (HostRetLen) *HostRetLen = 0;
    if (OutputBuffer) memset(UcBuffer(OutputBuffer, OutputBufferLength), 0, OutputBufferLength);
    return 0;
}

void Kernel::RegisterDbgMisc() {
    AddHandler("DbgPrompt", h_DbgPrompt);
    AddHandler("KdChangeOption", h_KdChangeOption);
    AddHandler("KdSystemDebugControl", h_KdSystemDebugControl);
}
