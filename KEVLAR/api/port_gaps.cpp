#include "include/common.h"
#include "port_gaps.h"
#include "api/nt/nt_memory.h"
#include "core/registry/virtual_fs.h"
#include "core/object/handle_manager.h"
#include <unordered_map>
#include <mutex>
#include <vector>

namespace PortGaps {
static std::mutex g_sec_mu;
static std::unordered_map<uint64_t, std::vector<uint8_t>> g_sec_images;

static void MapPeToImage(const std::vector<uint8_t>& file, std::vector<uint8_t>& out) {
    out = file;
    if (file.size() < sizeof(IMAGE_DOS_HEADER)) return;
    auto dos = (const IMAGE_DOS_HEADER*)file.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > file.size()) return;
    auto nt = (const IMAGE_NT_HEADERS*)(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    size_t img_size = nt->OptionalHeader.SizeOfImage;
    if (img_size < nt->OptionalHeader.SizeOfHeaders || img_size > 0x20000000) return;
    out.assign(img_size, 0);
    size_t hdr = nt->OptionalHeader.SizeOfHeaders;
    if (hdr > file.size()) hdr = file.size();
    memcpy(out.data(), file.data(), hdr);
    auto sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        size_t va = sec[i].VirtualAddress;
        size_t raw = sec[i].PointerToRawData;
        size_t rawsz = sec[i].SizeOfRawData;
        if (raw >= file.size()) continue;
        size_t n = rawsz;
        if (raw + n > file.size()) n = file.size() - raw;
        if (va + n > out.size()) n = out.size() - va;
        if (n) memcpy(out.data() + va, file.data() + raw, n);
    }
}

static uint64_t MmMapCallerRva() {
    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) return 0;
    uint64_t Rsp = 0, Ret = 0;
    if (uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp) != UC_ERR_OK || !Rsp) return 0;
    if (uc_mem_read(Uc, Rsp, &Ret, 8) != UC_ERR_OK) return 0;
    if (Ret >= DRIVER_BASE_UC && Ret < DRIVER_BASE_UC + 0x10000000ULL) return Ret - DRIVER_BASE_UC;
    return Ret;
}
struct IoMapping { void* Src; uint64_t Off; uint64_t Len; };
static std::mutex g_IoMapMu;
static std::unordered_map<uint64_t, IoMapping> g_IoMappings;

static uint64_t h_MmMapIoSpace(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, ULONG Protect) {
    Logger::Log("{BLU}\tMmMapIoSpace: pa=0x%llx size=0x%llx protect=0x%x caller=drv+0x%llx{RESET}\n", PhysicalAddress, (uint64_t)NumberOfBytes, Protect, MmMapCallerRva());
    if (!PhysicalAddress) return 0;
    uint64_t sz = NumberOfBytes ? (uint64_t)NumberOfBytes : 0x1000;
    auto uc = UnicornThread::GetCurrentEngine();
    if (!uc) uc = UnicornEmu::PrimaryEngine;
    uint64_t out = UnicornMem::AllocatePool(uc, sz);
    // Our MmGetPhysicalAddress is VA/0x1000; map a fresh block with a copy of the backing
    // bytes and copy writes back on MmUnmapIoSpace so read-only-section patching persists.
    uint64_t src_va = PhysicalAddress * 0x1000ULL;
    uint64_t base = 0, region_size = 0; void* host = nullptr;
    if (UnicornMem::FindAllocation(src_va, base, host, region_size) && host) {
        uint64_t off = src_va - base;
        uint64_t n = region_size - off;
        if (n > sz) n = sz;
        auto dst = (uint8_t*)UnicornMem::UcToHost(out);
        if (dst) memcpy(dst, (uint8_t*)host + off, n);
        {
            std::lock_guard<std::mutex> Lk(g_IoMapMu);
            g_IoMappings[out] = { host, off, n };
        }
    }
    return out;
}
static uint64_t h_MmUnmapIoSpace(uint64_t BaseAddress, SIZE_T NumberOfBytes) {
    Logger::Log("{BLU}\tMmUnmapIoSpace: va=0x%llx size=0x%llx caller=drv+0x%llx{RESET}\n", BaseAddress, (uint64_t)NumberOfBytes, MmMapCallerRva());
    IoMapping M = {};
    bool Found = false;
    {
        std::lock_guard<std::mutex> Lk(g_IoMapMu);
        auto It = g_IoMappings.find(BaseAddress);
        if (It != g_IoMappings.end()) { M = It->second; g_IoMappings.erase(It); Found = true; }
    }
    if (Found && M.Src) {
        auto Src = (uint8_t*)UnicornMem::UcToHost(BaseAddress);
        if (Src) memcpy((uint8_t*)M.Src + M.Off, Src, M.Len);
    }
    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (Uc && UnicornMem::IsTracked(BaseAddress)) UnicornMem::FreePool(Uc, BaseAddress);
    return 0;
}

static NTSTATUS h_ZwCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, PVOID ObjectAttributes,
    PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle) {
    auto HostHandle = UcPtr(SectionHandle);
    if (!HostHandle) return 0xC0000005;
    std::vector<uint8_t> raw;
    if (kevlar_read_handle_all(FileHandle, raw)) {
        std::vector<uint8_t> img;
        MapPeToImage(raw, img);
        uint64_t h = (uint64_t)SectionHandleManager::AllocateHandle();
        {
            std::lock_guard<std::mutex> lk(g_sec_mu);
            g_sec_images[h] = std::move(img);
        }
        *HostHandle = (HANDLE)h;
        Logger::Log("{BLU}\tZwCreateSection: file=0x%llx -> section=0x%llx size=0x%llx{RESET}\n",
            (uint64_t)FileHandle, h, (uint64_t)g_sec_images[h].size());
        return 0;
    }
    *HostHandle = SectionHandleManager::AllocateHandle();
    Logger::Log("{YEL}\tZwCreateSection: no file data for handle=0x%llx -> empty section 0x%llx{RESET}\n", (uint64_t)FileHandle, (uint64_t)*HostHandle);
    return 0;
}

static NTSTATUS h_PsGetContextThread(PVOID Thread, PVOID Context, uint8_t PreviousMode) {
    auto HostCtx = (CONTEXT*)UcPtr((CONTEXT*)Context);
    if (HostCtx) {
        uint32_t flags = HostCtx->ContextFlags;
        memset(HostCtx, 0, sizeof(CONTEXT));
        HostCtx->ContextFlags = flags ? flags : 0x10001F;
    }
    Logger::Log("{CYN}\tPsGetContextThread: thread=0x%llx ctx=0x%llx mode=%u{RESET}\n", (uint64_t)Thread, (uint64_t)Context, (unsigned)PreviousMode);
    return 0;
}

static NTSTATUS h_ZwQueryInformationThread(HANDLE ThreadHandle, ULONG InfoClass, PVOID Info, ULONG Length, PULONG RetLen) {
    auto HostInfo = UcPtr((uint8_t*)Info);
    if (HostInfo && Length) memset(HostInfo, 0, Length);
    auto HostRet = UcPtr(RetLen);
    if (HostRet) *HostRet = Length;
    Logger::Log("{CYN}\tZwQueryInformationThread: thread=0x%llx class=%u len=%u{RESET}\n", (uint64_t)ThreadHandle, InfoClass, Length);
    return 0;
}

static NTSTATUS h_ZwOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, PVOID ObjectAttributes, PVOID ClientId) {
    auto HostHandle = UcPtr(ThreadHandle);
    if (HostHandle) *HostHandle = (HANDLE)0x7000;
    Logger::Log("{CYN}\tZwOpenThread -> 0x7000{RESET}\n");
    return 0;
}

static NTSTATUS h_ZwSuspendThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    auto HostPrev = UcPtr(PreviousSuspendCount);
    if (HostPrev) *HostPrev = 0;
    Logger::Log("{CYN}\tZwSuspendThread: thread=0x%llx{RESET}\n", (uint64_t)ThreadHandle);
    return 0;
}

static NTSTATUS h_ZwResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    auto HostPrev = UcPtr(PreviousSuspendCount);
    if (HostPrev) *HostPrev = 0;
    Logger::Log("{CYN}\tZwResumeThread: thread=0x%llx{RESET}\n", (uint64_t)ThreadHandle);
    return 0;
}

static NTSTATUS h_ZwTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
    Logger::Log("{CYN}\tZwTerminateProcess: proc=0x%llx status=0x%x{RESET}\n", (uint64_t)ProcessHandle, (unsigned)ExitStatus);
    return 0;
}

struct LocalObjectDirectoryInformation {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
};
struct LocalDirEntry { const wchar_t* Name; const wchar_t* Type; };

static NTSTATUS h_ZwQueryDirectoryObject(HANDLE DirectoryHandle, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry,
    BOOLEAN RestartScan, PULONG ReturnLength, PVOID Context) {
    auto HostBuf = UcPtr((uint8_t*)Buffer);
    auto HostRet = UcPtr(ReturnLength);
    auto HostCtx = UcPtr((ULONG*)Context);
    if (HostRet) *HostRet = 0;
    if (!HostBuf || !Length) return STATUS_INVALID_PARAMETER;

    static const LocalDirEntry DriverEntries[] = {
        { L"FltMgr", L"Driver" },
        { L"Null", L"Driver" },
        { L"Beep", L"Driver" },
        { L"Wdf01000", L"Driver" },
    };
    static const LocalDirEntry FileSystemEntries[] = {
        { L"FltMgr", L"FileSystemDriver" },
        { L"ntfs", L"FileSystemDriver" },
        { L"fastfat", L"FileSystemDriver" },
        { L"cdfs", L"FileSystemDriver" },
        { L"exfat", L"FileSystemDriver" },
        { L"udfs", L"FileSystemDriver" },
        { L"refs", L"FileSystemDriver" },
    };
    static const LocalDirEntry RootEntries[] = {
        { L"??", L"SymbolicLink" },
    };

    const LocalDirEntry* Entries = nullptr;
    ULONG Count = 0;
    uint64_t HandleVal = (uint64_t)(uintptr_t)DirectoryHandle;
    if (HandleVal == 0x2003) { Entries = DriverEntries; Count = sizeof(DriverEntries) / sizeof(DriverEntries[0]); }
    else if (HandleVal == 0x2004) { Entries = FileSystemEntries; Count = sizeof(FileSystemEntries) / sizeof(FileSystemEntries[0]); }
    else if (HandleVal == 0x2005) { Entries = RootEntries; Count = sizeof(RootEntries) / sizeof(RootEntries[0]); }
    else { return STATUS_OBJECT_NAME_NOT_FOUND; }

    ULONG Index = 0;
    if (!RestartScan && HostCtx) Index = *HostCtx;
    memset(HostBuf, 0, Length);

    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t StringsUc = UnicornMem::AllocateVariable(Uc, 0x400, "DirectoryObjectStrings");
    auto StringsHost = StringsUc ? (wchar_t*)UnicornMem::UcToHost(StringsUc) : nullptr;
    size_t StrOff = 0;
    auto WriteUnicode = [&](UNICODE_STRING* Us, const wchar_t* Str) {
        size_t N = wcslen(Str);
        if (!StringsHost || (StrOff + N + 1) * sizeof(wchar_t) > 0x400) return;
        memcpy(StringsHost + StrOff, Str, (N + 1) * sizeof(wchar_t));
        Us->Length = (USHORT)(N * sizeof(wchar_t));
        Us->MaximumLength = (USHORT)((N + 1) * sizeof(wchar_t));
        Us->Buffer = (PWSTR)(StringsUc + StrOff * sizeof(wchar_t));
        StrOff += N + 1;
    };

    ULONG Used = 0;
    while (Index < Count) {
        if (Used + sizeof(LocalObjectDirectoryInformation) > Length) break;
        auto Info = (LocalObjectDirectoryInformation*)(HostBuf + Used);
        memset(Info, 0, sizeof(*Info));
        WriteUnicode(&Info->Name, Entries[Index].Name);
        WriteUnicode(&Info->TypeName, Entries[Index].Type);
        Used += sizeof(LocalObjectDirectoryInformation);
        Index++;
        if (ReturnSingleEntry) break;
    }

    if (HostRet) *HostRet = Used;
    if (HostCtx) *HostCtx = Index;
    Logger::Log("{CYN}\tZwQueryDirectoryObject: handle=0x%llx len=%u entries=%u next=%u{RESET}\n",
        HandleVal, Length, Used / (ULONG)sizeof(LocalObjectDirectoryInformation), Index);
    if (Used == 0) return STATUS_NO_MORE_ENTRIES;
    return STATUS_SUCCESS;
}

static ULONG h_PsGetProcessSessionId(PVOID Process) { return 1; }

static ULONG h_RtlWalkFrameChain(PVOID* Callers, ULONG Count, ULONG Flags) {
    auto HostCallers = (uint64_t*)UcPtr((uint64_t*)Callers);
    if (HostCallers && Count) memset(HostCallers, 0, (size_t)Count * sizeof(uint64_t));
    return 0;
}

static void h_RtlInitString(PSTRING DestinationString, const char* SourceString) {
    auto HostDst = (STRING*)UcPtr(DestinationString);
    auto HostSrc = (const char*)UcPtr((char*)SourceString);
    if (!HostDst) return;
    size_t n = HostSrc ? strlen(HostSrc) : 0;
    HostDst->Length = (USHORT)n;
    HostDst->MaximumLength = (USHORT)(n + 1);
    HostDst->Buffer = (PCHAR)SourceString;
}

static wchar_t* h__wcslwr(wchar_t* Str) {
    auto Host = (wchar_t*)UcPtr((wchar_t*)Str);
    if (!Host) return Str;
    for (wchar_t* p = Host; *p; p++) if (*p >= L'A' && *p <= L'Z') *p = (wchar_t)(*p + 32);
    return Str;
}

static wchar_t* h_wcsncat(wchar_t* Dest, const wchar_t* Src, size_t Count) {
    auto HostD = (wchar_t*)UcPtr((wchar_t*)Dest);
    auto HostS = (const wchar_t*)UcPtr((wchar_t*)Src);
    if (!HostD || !HostS) return Dest;
    wcsncat(HostD, HostS, Count);
    return Dest;
}

static uint64_t h_KeRemoveQueueApc(PVOID Apc) { return 0; }

static uint64_t h_MmMapVideoDisplay(uint64_t PhysicalAddress, SIZE_T NumberOfBytes, uint32_t CacheType) {
    auto uc = UnicornThread::GetCurrentEngine();
    if (!uc) uc = UnicornEmu::PrimaryEngine;
    return UnicornMem::AllocatePool(uc, NumberOfBytes ? NumberOfBytes : 0x1000);
}
static uint64_t h_MmUnmapVideoDisplay(uint64_t BaseAddress) { return 0; }
static uint64_t h_PsReferenceSiloContext(PVOID Object) { return 0; }

static NTSTATUS h_ZwTraceControl(HANDLE TraceHandle, ULONG RequestCode, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength) {
    auto HostOut = UcPtr((uint8_t*)OutputBuffer);
    if (HostOut && OutputBufferLength) memset(HostOut, 0, OutputBufferLength);
    auto HostRet = UcPtr(ReturnLength);
    if (HostRet) *HostRet = 0;
    return 0;
}

static void* h_RtlPcToFileHeader(void* PcValue, void** BaseOfImage) {
    uint64_t addr = (uint64_t)PcValue;
    void* result = nullptr;
    if (addr >= DRIVER_BASE_UC && addr < DRIVER_BASE_UC + 0x10000000ULL) result = (void*)DRIVER_BASE_UC;
    else {
        for (auto& m : UnicornEmu::MappedSysMods) if (addr >= m.UcBase && addr < m.UcBase + m.Size) { result = (void*)m.UcBase; break; }
    }
    auto HostBase = UcPtr(BaseOfImage);
    if (HostBase) *HostBase = result;
    return result;
}

void Register() {
    Provider::AddFuncImpl("MmMapIoSpace", h_MmMapIoSpace);
    Provider::AddFuncImpl("MmUnmapIoSpace", h_MmUnmapIoSpace);
    Provider::AddFuncImpl("ZwCreateSection", h_ZwCreateSection);
    Provider::AddFuncImpl("NtCreateSection", h_ZwCreateSection);
    Provider::AddFuncImpl("PsGetContextThread", h_PsGetContextThread);
    Provider::AddFuncImpl("ZwQueryInformationThread", h_ZwQueryInformationThread);
    Provider::AddFuncImpl("NtQueryInformationThread", h_ZwQueryInformationThread);
    Provider::AddFuncImpl("ZwOpenThread", h_ZwOpenThread);
    Provider::AddFuncImpl("NtOpenThread", h_ZwOpenThread);
    Provider::AddFuncImpl("ZwSuspendThread", h_ZwSuspendThread);
    Provider::AddFuncImpl("NtSuspendThread", h_ZwSuspendThread);
    Provider::AddFuncImpl("ZwResumeThread", h_ZwResumeThread);
    Provider::AddFuncImpl("NtResumeThread", h_ZwResumeThread);
    Provider::AddFuncImpl("ZwTerminateProcess", h_ZwTerminateProcess);
    Provider::AddFuncImpl("NtTerminateProcess", h_ZwTerminateProcess);
    Provider::AddFuncImpl("ZwQueryDirectoryObject", h_ZwQueryDirectoryObject);
    Provider::AddFuncImpl("NtQueryDirectoryObject", h_ZwQueryDirectoryObject);
    Provider::AddFuncImpl("PsGetProcessSessionId", h_PsGetProcessSessionId);
    Provider::AddFuncImpl("RtlWalkFrameChain", h_RtlWalkFrameChain);
    Provider::AddFuncImpl("RtlInitString", h_RtlInitString);
    Provider::AddFuncImpl("_wcslwr", h__wcslwr);
    Provider::AddFuncImpl("wcsncat", h_wcsncat);
    Provider::AddFuncImpl("KeRemoveQueueApc", h_KeRemoveQueueApc);
    Provider::AddFuncImpl("MmMapVideoDisplay", h_MmMapVideoDisplay);
    Provider::AddFuncImpl("MmUnmapVideoDisplay", h_MmUnmapVideoDisplay);
    Provider::AddFuncImpl("PsReferenceSiloContext", h_PsReferenceSiloContext);
    Provider::AddFuncImpl("ZwTraceControl", h_ZwTraceControl);
    Provider::AddFuncImpl("NtTraceControl", h_ZwTraceControl);
    Provider::AddFuncImpl("RtlPcToFileHeader", h_RtlPcToFileHeader);
}

bool GetSectionImage(HANDLE h, std::vector<uint8_t>& out) {
    std::lock_guard<std::mutex> lk(g_sec_mu);
    auto it = g_sec_images.find((uint64_t)h);
    if (it == g_sec_images.end()) return false;
    out = it->second;
    return true;
}

} // namespace PortGaps
