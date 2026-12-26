#include "kernel/handlers.h"
#include "engine/gaps.h"
#include "kernel/rtl/rtl_misc.h"
#include "engine/exceptions.h"
#include "engine/stack_walk.h"
#include "engine/unwind.h"
#include "env/kuser_shared_data.h"
#include "user/process.h"
#include "env/drivers.h"

static uint64_t h_RtlRandomEx(PULONG Seed) {
    auto HostSeed = UcPtr(Seed);
    if (!HostSeed) return 0;
    *HostSeed = *HostSeed * 1103515245u + 12345u;
    Logger::Log("{GRY}\tRtlRandomEx: 0x%x{RESET}\n", *HostSeed);
    return *HostSeed;
}

static NTSTATUS h_RtlGetVersion(RTL_OSVERSIONINFOW* LpVersionInformation) {
    auto HostInfo = UcPtr(LpVersionInformation);
    if (!HostInfo) return STATUS_INVALID_PARAMETER;
    HostInfo->dwMajorVersion = Kusd::kMajorVersion;
    HostInfo->dwMinorVersion = Kusd::kMinorVersion;
    HostInfo->dwBuildNumber = Kusd::kBuildNumber;
    HostInfo->dwPlatformId = 2; // VER_PLATFORM_WIN32_NT
    HostInfo->szCSDVersion[0] = 0;
    Logger::Log("{GRY}\tRtlGetVersion: %u.%u.%u{RESET}\n", HostInfo->dwMajorVersion, HostInfo->dwMinorVersion, HostInfo->dwBuildNumber);
    return STATUS_SUCCESS;
}

// Proleptic Gregorian calendar; days are counted from 1601-01-01, the NT epoch.
static int64_t DaysFromDate(int Year, int Month, int Day) {
    int64_t Y = Month <= 2 ? Year - 1 : Year;
    int64_t DayOfYear = (153 * (Month + (Month > 2 ? -3 : 9)) + 2) / 5 + Day - 1; // the year starts in March
    return Y * 365 + Y / 4 - Y / 100 + Y / 400 + DayOfYear - 584694;
}

static void h_RtlTimeToTimeFields(PLARGE_INTEGER Time, PTIME_FIELDS TimeFields) {
    auto HostTime = UcPtr(Time);
    auto HostFields = UcPtr(TimeFields);
    if (!HostTime || !HostFields) return;
    int64_t Milliseconds = HostTime->QuadPart / 10000;
    int64_t Days = Milliseconds / 86400000;
    int Rest = (int)(Milliseconds % 86400000);

    int Year = 1601 + (int)(Days * 400 / 146097);
    while (DaysFromDate(Year, 1, 1) > Days) Year--;
    while (DaysFromDate(Year + 1, 1, 1) <= Days) Year++;
    int Month = 12;
    while (DaysFromDate(Year, Month, 1) > Days) Month--;

    HostFields->Year = (SHORT)Year;
    HostFields->Month = (SHORT)Month;
    HostFields->Day = (SHORT)(Days - DaysFromDate(Year, Month, 1) + 1);
    HostFields->Hour = (SHORT)(Rest / 3600000);
    HostFields->Minute = (SHORT)(Rest / 60000 % 60);
    HostFields->Second = (SHORT)(Rest / 1000 % 60);
    HostFields->Milliseconds = (SHORT)(Rest % 1000);
    HostFields->Weekday = (SHORT)((Days + 1) % 7); // 1601-01-01 was a Monday
}

static BOOLEAN h_RtlTimeFieldsToTime(PTIME_FIELDS TimeFields, PLARGE_INTEGER Time) {
    auto Fields = UcPtr(TimeFields);
    auto HostTime = UcPtr(Time);
    if (!Fields || !HostTime) return FALSE;
    static const int kMonthLength[] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    bool LeapYear = Fields->Year % 4 == 0 && (Fields->Year % 100 != 0 || Fields->Year % 400 == 0);
    if (Fields->Year < 1601 || Fields->Month < 1 || Fields->Month > 12 || Fields->Day < 1 || Fields->Day > kMonthLength[Fields->Month - 1] ||
        (Fields->Month == 2 && Fields->Day == 29 && !LeapYear) || Fields->Hour < 0 || Fields->Hour > 23 || Fields->Minute < 0 ||
        Fields->Minute > 59 || Fields->Second < 0 || Fields->Second > 59 || Fields->Milliseconds < 0 || Fields->Milliseconds > 999)
        return FALSE;
    int64_t Seconds = ((DaysFromDate(Fields->Year, Fields->Month, Fields->Day) * 24 + Fields->Hour) * 60 + Fields->Minute) * 60 + Fields->Second;
    HostTime->QuadPart = (Seconds * 1000 + Fields->Milliseconds) * 10000;
    return TRUE;
}

static PIMAGE_NT_HEADERS h_RtlImageNtHeader(PVOID ImageBase) {
    auto HostBase = (uint8_t*)UnicornMem::UcToHost((uint64_t)ImageBase);
    if (!HostBase) return nullptr;
    auto Dos = (PIMAGE_DOS_HEADER)HostBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    return (PIMAGE_NT_HEADERS)((uint64_t)ImageBase + Dos->e_lfanew);
}

static bool ReadGuest(uint64_t Address, void* Out, size_t Size) { return UnicornMem::Read(CurrentEngine(), Address, Out, Size); }

static PRUNTIME_FUNCTION h_RtlLookupFunctionEntry(uint64_t ControlPc, uint64_t* ImageBase, PVOID /*HistoryTable*/) {
    auto Function = Unwind::FindFunction(ReadGuest, ControlPc);
    if (auto HostImageBase = UcPtr(ImageBase)) *HostImageBase = Function ? Function->ImageBase : 0;
    return Function ? (PRUNTIME_FUNCTION)Function->EntryAddress : nullptr;
}

static PVOID h_RtlVirtualUnwind(DWORD HandlerType, uint64_t ImageBase, uint64_t ControlPc, PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord,
    PVOID* HandlerData, uint64_t* EstablisherFrame, PVOID /*ContextPointers*/) {
    Unwind::Function Function = { ImageBase, (uint64_t)FunctionEntry };
    Unwind::Frame Frame;
    CONTEXT Context;
    if (!ReadGuest((uint64_t)ContextRecord, &Context, sizeof(Context)) ||
        !ReadGuest(Function.EntryAddress, &Function.Entry, sizeof(Function.Entry)) ||
        !Unwind::VirtualUnwind(ReadGuest, &Function, ControlPc, HandlerType, Context, Frame)) {
        Logger::Log("{RED}\tRtlVirtualUnwind: cannot unwind %s{RESET}\n", UnicornEmu::DescribeAddress(ControlPc).c_str());
        return nullptr;
    }
    UnicornMem::Write(CurrentEngine(), (uint64_t)ContextRecord, &Context, sizeof(Context));
    if (auto HostData = UcPtr(HandlerData)) *HostData = (PVOID)Frame.HandlerData;
    if (auto HostFrame = UcPtr(EstablisherFrame)) *HostFrame = Frame.Establisher;
    return (PVOID)Frame.Handler;
}

static void h_RtlCaptureContext(PCONTEXT ContextRecord) {
    CONTEXT Context;
    Exceptions::CaptureContext(CurrentEngine(), Context);
    ReadGuest(Context.Rsp, &Context.Rip, sizeof(Context.Rip)); // as it is after the call
    Context.Rsp += 8;
    UnicornMem::Write(CurrentEngine(), (uint64_t)ContextRecord, &Context, sizeof(Context));
}

static void h_ExRaiseStatus(NTSTATUS Status) { UnicornEmu::RaiseFromHandler(Status); }
static void h_ExRaiseAccessViolation() { UnicornEmu::RaiseFromHandler(STATUS_ACCESS_VIOLATION); }
static void h_ExRaiseDatatypeMisalignment() { UnicornEmu::RaiseFromHandler(STATUS_DATATYPE_MISALIGNMENT); }

static NTSTATUS h_RtlGUIDFromString(PUNICODE_STRING GuidString, GUID* Guid) {
    auto Text = Narrow(ReadUnicodeString(GuidString));
    unsigned D1, D2, D3, D4[8];
    int End = 0;
    int Fields = sscanf(Text.c_str(), "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}%n", &D1, &D2, &D3, &D4[0], &D4[1], &D4[2], &D4[3], &D4[4], &D4[5],
        &D4[6], &D4[7], &End);
    if (Fields != 11 || End != 38 || Text.size() != 38) return STATUS_INVALID_PARAMETER;
    GUID Value = { D1, (USHORT)D2, (USHORT)D3, {} };
    for (int I = 0; I < 8; I++) Value.Data4[I] = (UCHAR)D4[I];
    return UnicornMem::Write(CurrentEngine(), (uint64_t)Guid, &Value, sizeof(Value)) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

std::string FormatGuid(const GUID& Guid) {
    char Text[40];
    snprintf(Text, sizeof(Text), "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}", (unsigned)Guid.Data1, Guid.Data2, Guid.Data3, Guid.Data4[0],
        Guid.Data4[1], Guid.Data4[2], Guid.Data4[3], Guid.Data4[4], Guid.Data4[5], Guid.Data4[6], Guid.Data4[7]);
    return Text;
}

static NTSTATUS h_RtlStringFromGUID(GUID* Guid, PUNICODE_STRING GuidString) {
    GUID LocalGuid = {};
    auto HostGuid = UcPtrSafe(Guid, LocalGuid);
    auto HostString = UcPtr(GuidString);
    if (!HostGuid || !HostString) return STATUS_INVALID_PARAMETER;
    auto Text = Widen(FormatGuid(*HostGuid));
    size_t Bytes = Text.size() * sizeof(wchar_t);
    uint64_t Buffer = UnicornMem::AllocatePool(CurrentEngine(), Bytes + sizeof(wchar_t));
    auto HostBuffer = UnicornMem::UcToHost(Buffer);
    if (!HostBuffer) return STATUS_NO_MEMORY;
    memcpy(HostBuffer, Text.c_str(), Bytes + sizeof(wchar_t));
    HostString->Buffer = (PWSTR)Buffer;
    HostString->Length = (USHORT)Bytes;
    HostString->MaximumLength = (USHORT)(Bytes + sizeof(wchar_t));
    return STATUS_SUCCESS;
}

static ULONG h_RtlWalkFrameChain(PVOID* Callers, ULONG Count, ULONG Flags) {
    constexpr ULONG kUserStack = 1, kSkipShift = 8; // the other bits: how many frames to leave out
    if (Flags & kUserStack) {
        Gaps::Report(Gaps::Kind::Unimplemented, "RtlWalkFrameChain", "no frames of user-mode stacks");
        return 0;
    }
    size_t Skip = Flags >> kSkipShift;
    auto Frames = StackWalk::KernelFrames(Skip + Count);
    if (Frames.size() <= Skip) return 0;
    Frames.erase(Frames.begin(), Frames.begin() + (ptrdiff_t)Skip);
    memcpy(UcOutput(Callers, Frames.size() * sizeof(uint64_t)), Frames.data(), Frames.size() * sizeof(uint64_t));
    std::string Text;
    for (uint64_t Frame : Frames) Text += " " + UnicornEmu::DescribeAddress(Frame);
    Logger::Log("{GRY}\tRtlWalkFrameChain:%s{RESET}\n", Text.c_str());
    return (ULONG)Frames.size();
}

static PVOID h_RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage) {
    auto Address = (uint64_t)PcValue;
    auto Driver = Drivers::At(Address);
    uint64_t Base = Driver ? Driver->Base : 0;
    for (auto& Module : UnicornEmu::MappedSysMods)
        if (Address >= Module.UcBase && Address < Module.UcBase + Module.Size) Base = Module.UcBase;
    if (auto Module = UnicornMem::IsUserAddress(Address) ? User::ModuleAt(Address) : nullptr) Base = Module->Base;
    if (auto HostBase = UcPtr(BaseOfImage)) *HostBase = (PVOID)Base;
    return (PVOID)Base;
}

// The second number of the BASE_MCB, which drivers can fill in themselves. KeReadStateEvent and others are the same code.
static uint32_t h_FsRtlNumberOfRunsInBaseMcb(uint32_t* Mcb) { return UcPtr(Mcb)[1]; }

static void h_RtlGetDefaultCodePage(PUSHORT AnsiCodePage, PUSHORT OemCodePage) {
    auto HostAnsi = UcPtr(AnsiCodePage);
    auto HostOem = UcPtr(OemCodePage);
    if (HostAnsi) *HostAnsi = 1252;
    if (HostOem) *HostOem = 437;
}

void Kernel::RegisterRtlMisc() {
    AddHandler("RtlRandomEx", h_RtlRandomEx);
    AddHandler("RtlGetVersion", h_RtlGetVersion);
    AddHandler("__C_specific_handler", Exceptions::CSpecificHandler);
    AddHandler("RtlUnwindEx", Exceptions::UnwindEx);
    AddHandler("RtlUnwind", Exceptions::Unwind);
    AddHandler("RtlRestoreContext", Exceptions::RestoreContext);
    AddHandler("RtlRaiseException", Exceptions::Raise);
    AddHandler("ExRaiseStatus", h_ExRaiseStatus);
    AddHandler("RtlRaiseStatus", h_ExRaiseStatus);
    AddHandler("ExRaiseAccessViolation", h_ExRaiseAccessViolation);
    AddHandler("ExRaiseDatatypeMisalignment", h_ExRaiseDatatypeMisalignment);
    AddHandler("RtlTimeToTimeFields", h_RtlTimeToTimeFields);
    AddHandler("RtlTimeFieldsToTime", h_RtlTimeFieldsToTime);
    AddHandler("FsRtlNumberOfRunsInBaseMcb", h_FsRtlNumberOfRunsInBaseMcb);
    AddHandler("RtlGetDefaultCodePage", h_RtlGetDefaultCodePage);
    AddHandler("RtlLookupFunctionEntry", h_RtlLookupFunctionEntry);
    AddHandler("RtlVirtualUnwind", h_RtlVirtualUnwind);
    AddHandler("RtlCaptureContext", h_RtlCaptureContext);
    AddHandler("RtlImageNtHeader", h_RtlImageNtHeader);
    AddHandler("RtlGUIDFromString", h_RtlGUIDFromString);
    AddHandler("RtlStringFromGUID", h_RtlStringFromGUID);
    AddHandler("RtlWalkFrameChain", h_RtlWalkFrameChain);
    AddHandler("RtlPcToFileHeader", h_RtlPcToFileHeader);
}
