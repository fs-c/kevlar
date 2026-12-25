#include "env/kernel_structs.h"

#include "base/logger.h"
#include "engine/engine.h"
#include "engine/memory.h"
#include "engine/clock.h"
#include "env/environment.h"
#include "env/kuser_shared_data.h"
#include "env/virtual_registry.h"
#include "exports/ntoskrnl_provider.h"
#include "pe/pe_file.h"
#include "win32/text.h"

static DriverIdentity Identity;

DriverIdentity MakeDriverIdentity(const std::string& FileName) {
    DriverIdentity Result;
    Result.FileName = Widen(FileName);
    Result.ServiceName = Widen(FileName.substr(0, FileName.find_last_of('.')));
    Result.ObjectName = L"\\Driver\\" + Result.ServiceName;
    Result.ImagePath = L"\\SystemRoot\\system32\\drivers\\" + Result.FileName;
    Result.RegistryPath = L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\" + Result.ServiceName;
    return Result;
}

void SetDriverIdentity(const DriverIdentity& NewIdentity) { Identity = NewIdentity; }
const DriverIdentity& GetDriverIdentity() { return Identity; }

bool CreateServiceKey(const DriverIdentity& Driver) {
    const auto& Key = Driver.RegistryPath;
    return VirtualReg::CreateKey(Key) && VirtualReg::WriteString(Key, L"ImagePath", 2 /* REG_EXPAND_SZ */, Driver.ImagePath) &&
           VirtualReg::WriteString(Key, L"DisplayName", 1 /* REG_SZ */, Driver.ServiceName) &&
           VirtualReg::WriteDword(Key, L"Type", 1) &&  // SERVICE_KERNEL_DRIVER
           VirtualReg::WriteDword(Key, L"Start", 0) && // SERVICE_BOOT_START
           VirtualReg::WriteDword(Key, L"ErrorControl", 1);
}

static void InitListHead(LIST_ENTRY& Head, uint64_t Address) { Head.Flink = Head.Blink = (PLIST_ENTRY)Address; }

static UNICODE_STRING MakeString(const std::wstring& Text) {
    UNICODE_STRING Result = {};
    Result.Buffer = (WCHAR*)Text.c_str();
    Result.Length = (USHORT)(Text.size() * sizeof(wchar_t));
    Result.MaximumLength = Result.Length + sizeof(wchar_t);
    return Result;
}

static void PopulateThread() {
    auto& Thread = FakeKernelThread;
    Thread = {};
    Thread.Tcb.Header.Type = 6;                                         // ThreadObject, never signaled: the thread does not end
    Thread.Tcb.Header.Size = (UCHAR)(sizeof(_KTHREAD) / sizeof(ULONG)); // the low byte, as the field has one
    InitListHead(Thread.Tcb.Header.WaitListHead, ETHREAD_BASE_UC + offsetof(_ETHREAD, Tcb.Header.WaitListHead));
    InitListHead(Thread.Tcb.ApcState.ApcListHead[0], ETHREAD_BASE_UC + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]));
    InitListHead(Thread.Tcb.ApcState.ApcListHead[1], ETHREAD_BASE_UC + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]));
    Thread.Tcb.Process = (_KPROCESS*)EPROCESS_BASE_UC;
    Thread.Tcb.ApcState.Process = (_KPROCESS*)EPROCESS_BASE_UC;
    Thread.Cid.UniqueProcess = (void*)4;
    Thread.Cid.UniqueThread = (void*)8;
    Thread.CreateTime.QuadPart = GuestClock::BootTime();
    Thread.Win32StartAddress = (PVOID)0xfffff80300000000ULL;
    Thread.Tcb.State = 1;
    Thread.Tcb.InitialStack = Thread.Tcb.StackBase = (void*)(STACK_BASE_UC + STACK_SIZE_UC);
    Thread.Tcb.StackLimit = (void*)STACK_BASE_UC;
    Thread.Tcb.MiscFlags |= 0x400; // system thread
}

static void PopulateProcess() {
    auto& Process = FakeSystemProcess;
    memset((void*)&Process, 0, sizeof(Process));
    Process.ExitStatus = 0x103;                                           // STATUS_PENDING: it runs
    Process.Pcb.Header.Type = 3;                                          // ProcessObject
    Process.Pcb.Header.Size = (UCHAR)(sizeof(_KPROCESS) / sizeof(ULONG)); // the low byte, as the field has one
    InitListHead(Process.Pcb.Header.WaitListHead, EPROCESS_BASE_UC + offsetof(_EPROCESS, Pcb.Header.WaitListHead));
    Process.UniqueProcessId = (void*)4;
    memcpy(Process.ImageFileName, "System", 7);
    Process.Protection.Level = 7;
    Process.CreateTime.QuadPart = GuestClock::BootTime();
}

static void PopulateProcessor() {
    FakeCPU = {};
    FakeCPU.CurrentThread = FakeCPU.IdleThread = (_KTHREAD*)ETHREAD_BASE_UC;
    FakeCPU.CoresPerPhysicalProcessor = 2;
    FakeCPU.LogicalProcessorsPerCore = 2;
    FakeCPU.MajorVersion = Kusd::kMajorVersion;
    FakeCPU.MinorVersion = Kusd::kMinorVersion;
    FakeCPU.RspBase = STACK_BASE_UC + STACK_SIZE_UC;
    if (UnicornEmu::IntelCpuSpoofEnabled) { // see engine/cpuid.cpp
        FakeCPU.CpuType = 6;
        FakeCPU.CpuStepping = 1;
        FakeCPU.CpuModel = 0xB7;
        FakeCPU.MHz = 3000;
        FakeCPU.CpuVendor = 1;
        FakeCPU.CoresPerPhysicalProcessor = 8;
        FakeCPU.ProcessorSignature = 0x000B0671;
    }

    FakeKPCR = {};
    FakeKPCR.Self = (_KPCR*)KPCR_BASE_UC;
    FakeKPCR.CurrentPrcb = (_KPRCB*)(KPCR_BASE_UC + 0x180);
    FakeKPCR.NtTib.StackBase = (PVOID)(STACK_BASE_UC + STACK_SIZE_UC);
    FakeKPCR.NtTib.StackLimit = (PVOID)STACK_BASE_UC;
    FakeKPCR.MajorVersion = Kusd::kMajorVersion;
    FakeKPCR.MinorVersion = Kusd::kMinorVersion;
}

// Allocates a structure followed by strings.
template <typename T> struct GuestStruct {
    uint64_t Uc;
    T* Host;
    size_t Used = (sizeof(T) + 0xF) & ~0xFULL;

    GuestStruct(const char* Name, size_t StringBytes) {
        Uc = UnicornMem::AllocateVariable(UnicornEmu::PrimaryEngine, Used + StringBytes + 0x40, Name);
        Host = (T*)UnicornMem::UcToHost(Uc);
    }
    void SetString(UNICODE_STRING& Field, const std::wstring& Text) {
        Field = MakeString(Text);
        memcpy((uint8_t*)Host + Used, Text.c_str(), Field.MaximumLength);
        Field.Buffer = (WCHAR*)(Uc + Used);
        Used = (Used + Field.MaximumLength + 0xF) & ~0xFULL;
    }
};

static size_t Bytes(const std::wstring& Text) { return (Text.size() + 1) * sizeof(wchar_t); }

static uint64_t CreateLoaderEntry(PEFile* Driver) {
    GuestStruct<KLDR_DATA_TABLE_ENTRY> Entry("KldrEntry.Driver", Bytes(Identity.ImagePath) + Bytes(Identity.FileName));
    if (!Entry.Host) return 0;
    auto& Data = *Entry.Host;
    Entry.SetString(Data.FullDllName, Identity.ImagePath);
    Entry.SetString(Data.BaseDllName, Identity.FileName);
    Data.DllBase = (PVOID)DRIVER_BASE_UC;
    Data.EntryPoint = (PVOID)(DRIVER_BASE_UC + Driver->GetEP());
    Data.SizeOfImage = Data.SizeOfImageNotRounded = (ULONG)Driver->GetVirtualSize();
    Data.LoadCount = 1;
    Data.u1.EntireField = 0x0026;

    auto Image = Driver->Image();
    auto Nt = (PIMAGE_NT_HEADERS)(Image + ((PIMAGE_DOS_HEADER)Image)->e_lfanew);
    auto& Exceptions = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (Exceptions.VirtualAddress && Exceptions.Size) {
        Data.ExceptionTable = (PVOID)(DRIVER_BASE_UC + Exceptions.VirtualAddress);
        Data.ExceptionTableSize = Exceptions.Size;
    }
    Data.CheckSum = Nt->OptionalHeader.CheckSum;
    Data.TimeDateStamp = Nt->FileHeader.TimeDateStamp;

    // Last in PsLoadedModuleList.
    auto HeadUc = (uint64_t)Environment::PsLoadedModuleList;
    auto Head = (LIST_ENTRY*)UnicornMem::UcToHost(HeadUc);
    if (!Head) {
        InitListHead(Data.InLoadOrderLinks, Entry.Uc);
        return Entry.Uc;
    }
    Data.InLoadOrderLinks.Flink = (LIST_ENTRY*)HeadUc;
    Data.InLoadOrderLinks.Blink = Head->Blink;
    if (auto Last = (LIST_ENTRY*)UnicornMem::UcToHost((uint64_t)Head->Blink)) Last->Flink = (LIST_ENTRY*)Entry.Uc;
    Head->Blink = (LIST_ENTRY*)Entry.Uc;
    return Entry.Uc;
}

bool PopulateKernelStructs(PEFile* Driver) {
    static const std::wstring kHardwareDatabase = L"\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System";
    PopulateThread();
    PopulateProcess();
    PopulateProcessor();
    RegistryPath = MakeString(Identity.RegistryPath);

    GuestStruct<_DRIVER_EXTENSION> Extension("DriverExtension", Bytes(Identity.ServiceName));
    GuestStruct<UNICODE_STRING> Hardware("HardwareDatabase", Bytes(kHardwareDatabase));
    uint64_t LoaderEntry = Driver ? CreateLoaderEntry(Driver) : 0;
    if (!Extension.Host || !Hardware.Host || (Driver && !LoaderEntry)) return false;
    Extension.Host->DriverObject = (_DRIVER_OBJECT*)DRIVER_OBJ_BASE_UC;
    Extension.SetString((UNICODE_STRING&)Extension.Host->ServiceKeyName, Identity.ServiceName);
    Hardware.SetString(*Hardware.Host, kHardwareDatabase);

    DrvObj = {};
    DrvObj.Type = 4; // IO_TYPE_DRIVER
    DrvObj.Size = sizeof(DrvObj);
    DrvObj.Flags = 0x12;
    auto Name = MakeString(Identity.ObjectName);
    memcpy((void*)&DrvObj.DriverName, &Name, sizeof(Name));
    DrvObj.DriverStart = (PVOID)DRIVER_BASE_UC;
    DrvObj.DriverSize = Driver ? (ULONG)Driver->GetVirtualSize() : 0;
    DrvObj.DriverInit = (decltype(DrvObj.DriverInit))(DRIVER_BASE_UC + (Driver ? Driver->GetEP() : 0));
    DrvObj.DriverSection = (PVOID)LoaderEntry;
    DrvObj.DriverExtension = (_DRIVER_EXTENSION*)Extension.Uc;
    DrvObj.HardwareDatabase = (decltype(DrvObj.HardwareDatabase))Hardware.Uc;
    return true;
}
