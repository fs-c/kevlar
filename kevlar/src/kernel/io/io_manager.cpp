#include "kernel/io/io_manager.h"
#include "engine/clock.h"
#include "engine/gaps.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_irp.h"
#include "kernel/mm/mm_mdl.h"
#include "user/process.h"

#include "base/json.h"

#include <algorithm>
#include <deque>
#include <map>
#include <memory>

static constexpr ULONG kBufferedIo = 0x10, kDeallocateBuffer = 0x20, kInputOperation = 0x40; // IRP.Flags
static constexpr ULONG kDeviceBufferedIo = 0x04, kDeviceDirectIo = 0x10;                     // DEVICE_OBJECT.Flags
static constexpr NTSTATUS kInvalidRequest = 0xC0000010, kNoResources = 0xC000009A, kCancelled = 0xC0000120, kPending = 0x103;

namespace {

// Kernel memory for IRPs and buffers is used again, as engines keep it mapped. Not at once: some
// drivers still read an IRP that they completed.
std::mutex FreeLock;
auto& FreeBlocks = *new std::map<uint64_t, std::deque<uint64_t>>; // addresses by size

uint64_t TakeBlock(uint64_t Size) {
    Size = PAGE_ALIGN_UP(Size);
    {
        constexpr size_t kResting = 16;
        std::lock_guard Guard(FreeLock);
        if (auto& Blocks = FreeBlocks[Size]; Blocks.size() > kResting) {
            uint64_t Address = Blocks.front();
            Blocks.pop_front();
            memset(UnicornMem::UcToHost(Address), 0, Size);
            return Address;
        }
    }
    return UnicornMem::AllocateVariable(CurrentEngine(), Size, "request");
}

struct Block {
    uint64_t Address, Size;
};
void ReturnBlocks(const std::vector<Block>& Blocks) {
    std::lock_guard Guard(FreeLock);
    for (auto& B : Blocks) FreeBlocks[PAGE_ALIGN_UP(B.Size)].push_back(B.Address);
}

// A request that a driver has.
struct Sent {
    HANDLE Done;
    IoManager::Result Result;
    IoManager::Buffer Out;                               // where the output goes that is in System now
    uint64_t System = 0;                                 // kernel address
    uint64_t Pid = 0, Tid = 0;                           // of the thread that sent it; the buffer is in its process
    uint64_t File = 0, Tag = 0;                          // for Cancel
    uint64_t Mdl = 0;                                    // to release
    std::vector<Block> Blocks;                           // the IRP and its buffers
    std::function<void(const IoManager::Result&)> Later; // instead of someone who waits for Done

    Sent() : Done(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~Sent() { CloseHandle(Done); }
    Sent(const Sent&) = delete;
    Sent& operator=(const Sent&) = delete;
};

std::mutex Lock;
auto& Requests = *new std::map<uint64_t, std::shared_ptr<Sent>>; // by IRP

// The request, which nobody else gets then; null if it was completed or given up already.
std::shared_ptr<Sent> Take(uint64_t Irp) {
    std::lock_guard Guard(Lock);
    auto It = Requests.find(Irp);
    if (It == Requests.end()) return nullptr;
    auto Result = It->second;
    Requests.erase(It);
    return Result;
}

const char* NameOf(uint8_t Major) {
    static const char* const kNames[28] = { "create", "create_named_pipe", "close", "read", "write", "query_information", "set_information",
        "query_ea", "set_ea", "flush_buffers", "query_volume_information", "set_volume_information", "directory_control", "file_system_control",
        "device_control", "internal_device_control", "shutdown", "lock_control", "cleanup", "create_mailslot", "query_security", "set_security",
        "power", "system_control", "device_change", "query_quota", "set_quota", "pnp" };
    return Major < 28 ? kNames[Major] : "?";
}

uint64_t NewIrp(int Locations, std::vector<Block>& Blocks) {
    uint64_t Size = sizeof(_IRP) + Locations * sizeof(_IO_STACK_LOCATION), Address = TakeBlock(Size);
    Blocks.push_back({ Address, Size });
    auto Irp = (_IRP*)UnicornMem::UcToHost(Address);
    if (!Irp) return 0;
    Irp->Type = 6;
    Irp->Size = (USHORT)Size;
    Irp->StackCount = (CHAR)Locations;
    Irp->CurrentLocation = (CHAR)(Locations + 1);
    Irp->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)(Address + Size);
    return Address;
}

// Copies a buffer of the sender into new kernel memory with room for at least AtLeast bytes; 0 if it cannot be read.
uint64_t CopyIn(const IoManager::Buffer& In, std::vector<Block>& Blocks, uint32_t AtLeast = 0) {
    uint64_t Size = std::max<uint64_t>({ In.Size, AtLeast, 1 }), Address = TakeBlock(Size);
    if (Address) Blocks.push_back({ Address, Size });
    auto Host = UnicornMem::UcToHost(Address);
    if (!Host || !In.Size) return Address;
    if (In.Host) return memcpy(Host, In.Host, In.Size), Address;
    return UnicornMem::Read(CurrentEngine(), In.Guest, Host, In.Size) ? Address : 0;
}

// Puts the buffers into the IRP as the transfer type of the request says. False if there is no
// memory at the sender's addresses. Drivers get host memory as copies in kernel memory.
bool AddBuffers(const IoManager::Request& R, ULONG DeviceFlags, _IRP& Irp, _IO_STACK_LOCATION& Location, Sent& Entry) {
    enum { kBuffered, kDirect, kNeither } Type;
    if (R.Major == IoManager::kDeviceControl) Type = (R.Code & 3) == 0 ? kBuffered : (R.Code & 3) == 3 ? kNeither : kDirect;
    else Type = DeviceFlags & kDeviceBufferedIo ? kBuffered : DeviceFlags & kDeviceDirectIo ? kDirect : kNeither;

    bool Control = R.Major == IoManager::kDeviceControl;
    if (Control) {
        Location.Parameters.DeviceIoControl.IoControlCode = R.Code;
        Location.Parameters.DeviceIoControl.InputBufferLength = R.In.Size;
        Location.Parameters.DeviceIoControl.OutputBufferLength = R.Out.Size;
    } else if (R.Major == IoManager::kRead || R.Major == IoManager::kWrite) {
        auto& Parameters = Location.Parameters.Read; // the same as Write
        Parameters.Length = R.Major == IoManager::kRead ? R.Out.Size : R.In.Size;
        Parameters.ByteOffset.QuadPart = R.Offset;
    } else {
        return true;
    }

    // Without a program there are no user-mode addresses: copies stand for them, and the output is copied back.
    bool Foreign = (R.In.Size && R.In.Host) || (R.Out.Size && R.Out.Host);
    Entry.Out = R.Out;
    if (Type == kBuffered) {
        Entry.System = CopyIn(R.In, Entry.Blocks, R.Out.Size);
        if (!Entry.System) return false;
        Irp.AssociatedIrp.SystemBuffer = (void*)Entry.System;
        Irp.UserBuffer = Foreign ? (void*)Entry.System : (void*)R.Out.Guest;
        Irp.Flags = kBufferedIo | kDeallocateBuffer | (R.Out.Size ? kInputOperation : 0);
        return true;
    }
    if (Control && Type == kDirect && R.In.Size) {
        uint64_t Input = CopyIn(R.In, Entry.Blocks);
        if (!Input) return false;
        Irp.AssociatedIrp.SystemBuffer = (void*)Input;
    }
    // The buffer that is not copied: for reads and control requests the output, for writes the input.
    auto& Raw = R.Major == IoManager::kWrite ? R.In : R.Out;
    uint64_t Address = Raw.Guest;
    if (Raw.Size && Raw.Host) {
        Address = CopyIn(Raw, Entry.Blocks); // drivers can look at what the sender left in there
        if (Control || R.Major == IoManager::kRead) Entry.System = Address;
    }
    if (Type == kDirect && Raw.Size) {
        Entry.Mdl = CreateLockedMdl(Address, Raw.Size);
        if (!Entry.Mdl) return false;
        Irp.MdlAddress = (_MDL*)Entry.Mdl;
    }
    // Drivers that set neither flag for their device but use the system buffer get one with host memory only.
    Irp.UserBuffer = (void*)Address;
    if (!Control && Type == kNeither && Foreign) Irp.AssociatedIrp.SystemBuffer = (void*)Address;
    if (Control && Type == kNeither)
        Location.Parameters.DeviceIoControl.Type3InputBuffer = (void*)(R.In.Host && R.In.Size ? CopyIn(R.In, Entry.Blocks) : R.In.Guest);
    return true;
}

} // namespace

uint64_t IoManager::AllocateFileObject(uint64_t Device, const std::wstring& Name) {
    size_t Bytes = Name.size() * sizeof(wchar_t);
    uint64_t Address = UnicornMem::AllocateVariable(CurrentEngine(), sizeof(_FILE_OBJECT) + Bytes + sizeof(wchar_t), "FileObject");
    auto File = (_FILE_OBJECT*)UnicornMem::UcToHost(Address);
    if (!File) return 0;
    File->Type = 5;
    File->Size = (SHORT)sizeof(_FILE_OBJECT);
    File->DeviceObject = (_DEVICE_OBJECT*)Device;
    if (Bytes) {
        memcpy(File + 1, Name.data(), Bytes);
        File->FileName.Length = (USHORT)Bytes;
        File->FileName.MaximumLength = (USHORT)(Bytes + sizeof(wchar_t));
        File->FileName.Buffer = (PWSTR)(Address + sizeof(_FILE_OBJECT));
    }
    return Address;
}

IoManager::Result IoManager::Send(const Request& R, std::function<void(const Result&)> Later) {
    DeviceTracker::CountRequest(R.Device);
    uint64_t Top = DriverIrps::TopOf(R.Device); // requests go to what is attached to the device, if anything is
    auto Device = (_DEVICE_OBJECT*)UnicornMem::UcToHost(Top);
    auto Driver = Device ? (_DRIVER_OBJECT*)UnicornMem::UcToHost((uint64_t)Device->DriverObject) : nullptr;
    uint64_t Routine = Driver ? (uint64_t)Driver->MajorFunction[R.Major] : 0;
    char What[64];
    snprintf(What, sizeof(What), R.Major == kDeviceControl ? "%s 0x%08x" : "%s", NameOf(R.Major), R.Code);
    if (!Routine || Routine == UnicornEmu::InvalidDeviceRequest()) {
        Logger::Log("{YEL}The driver has no dispatch routine for %s requests{RESET}\n", What);
        return { kInvalidRequest };
    }

    int Locations = std::max<int>(Device->StackSize, 1);
    auto Entry = std::make_shared<Sent>();
    uint64_t Address = NewIrp(Locations, Entry->Blocks);
    auto Irp = (_IRP*)UnicornMem::UcToHost(Address);
    if (!Irp) return { kNoResources };
    uint64_t LocationAddress = Address + sizeof(_IRP) + (Locations - 1) * sizeof(_IO_STACK_LOCATION);
    auto Location = (_IO_STACK_LOCATION*)UnicornMem::UcToHost(LocationAddress);
    Irp->RequestorMode = !R.ByKernel;
    Irp->CurrentLocation = (CHAR)Locations;
    Irp->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)LocationAddress;
    Irp->Tail.Overlay.Thread = (_ETHREAD*)UnicornThread::GetCurrentEthreadAddress();
    Irp->Tail.Overlay.OriginalFileObject = (_FILE_OBJECT*)R.File;
    Location->MajorFunction = R.Major;
    Location->DeviceObject = (_DEVICE_OBJECT*)Top;
    Location->FileObject = (_FILE_OBJECT*)R.File;
    Entry->Pid = UnicornMem::Space();
    if (auto Thread = UnicornThread::GetCurrent()) Entry->Tid = Thread->ThreadId;
    Entry->File = R.File;
    Entry->Tag = R.Tag;
    if (!AddBuffers(R, Device->Flags, *Irp, *Location, *Entry)) return { STATUS_ACCESS_VIOLATION };
    {
        std::lock_guard Guard(Lock);
        Requests[Address] = Entry;
    }

    Logger::Log("{CYN}Request %s: %u bytes in, up to %u out, IRP 0x%llx -> %s{RESET}\n", What, R.In.Size, R.Out.Size, Address,
        UnicornEmu::DescribeAddress(Routine).c_str());
    auto Thread = UnicornThread::CreateForCaller(Routine, { Top, Address, 0, 0 });
    if (!Thread) {
        Take(Address);
        return { kNoResources };
    }
    auto Start = GetTickCount64();
    bool Cancelled = false;
    for (;;) {
        bool Late = false, Ending = false, Done = false;
        GuestClock::WaitUntil(GuestClock::kForever, [&](DWORD Ms) {
            Done = WaitForSingleObject(Entry->Done, Ms) == WAIT_OBJECT_0;
            Late = R.LimitSeconds && GetTickCount64() - Start > R.LimitSeconds * 1000ULL;
            Ending = !R.LimitSeconds && User::IsEnding();
            return Done || Late || Ending || (Later && !Thread->Running);
        });
        if (Done) break;
        if (Ending && !Thread->Running && !std::exchange(Cancelled, true)) {
            uint64_t Below = 0, Cancel = DriverIrps::TakeCancelRoutine(Address, Below);
            if (Cancel) UnicornThread::RunAndWait(Cancel, { Below, Address, 0, 0 });
            continue; // the driver may have completed it now
        }
        if (Later && !Thread->Running) {
            std::lock_guard Guard(Lock);
            auto It = Requests.find(Address);
            if (It == Requests.end()) continue; // it is being completed right now
            It->second->Later = std::move(Later);
            Logger::Log("{CYN}Request %s stays pending{RESET}\n", What);
            return { kPending };
        }
        if (!(Late || Ending) || !Take(Address)) continue;
        Logger::Log(
            "{YEL}Request %s: %s{RESET}\n", What, Late ? "the driver did not complete it in time" : "the program ends before it is completed");
        return Late ? Result{ Irp->IoStatus.Status, Irp->IoStatus.Information, true } : Result{ kCancelled };
    }
    Logger::Log("{CYN}Request %s: status 0x%08x, information 0x%llx{RESET}\n", What, (uint32_t)Entry->Result.Status, Entry->Result.Information);
    return Entry->Result;
}

void IoManager::Complete(uint64_t Address) {
    auto Irp = (_IRP*)UnicornMem::UcToHost(Address);
    auto Entry = Irp ? Take(Address) : nullptr;
    if (!Entry) return;
    Entry->Result = { Irp->IoStatus.Status, Irp->IoStatus.Information };
    UnicornMem::InSpace Space(Entry->Pid);
    bool IsError = (uint32_t)Irp->IoStatus.Status >> 30 == 3;
    uint64_t Size = std::min<uint64_t>(Irp->IoStatus.Information, Entry->Out.Size);
    auto Source = IsError || !Size ? nullptr : UnicornMem::UcToHost(Entry->System);
    if (Source && Entry->Out.Host) memcpy(Entry->Out.Host, Source, Size);
    else if (Source) UnicornMem::Write(CurrentEngine(), Entry->Out.Guest, Source, Size);
    if (Entry->Mdl) ReleaseMdl(Entry->Mdl);
    ReturnBlocks(Entry->Blocks);
    if (Entry->Later) Entry->Later(Entry->Result);
    SetEvent(Entry->Done);
}

bool IoManager::Cancel(const Selection& Which) {
    std::vector<uint64_t> Irps;
    {
        std::lock_guard Guard(Lock);
        for (auto& [Irp, Entry] : Requests)
            if (Entry->Later && (!Which.File || Entry->File == Which.File) && (!Which.Pid || Entry->Pid == Which.Pid) &&
                (!Which.Tid || Entry->Tid == Which.Tid) && (!Which.Tag || Entry->Tag == Which.Tag))
                Irps.push_back(Irp);
    }
    for (auto Irp : Irps) {
        uint64_t Device = 0, Routine = DriverIrps::TakeCancelRoutine(Irp, Device);
        Logger::Log("{CYN}IRP 0x%llx is cancelled%s{RESET}\n", Irp, Routine ? "" : ", but the driver has no cancel routine for it");
        if (Routine) UnicornThread::RunAndWait(Routine, { Device, Irp, 0, 0 });
    }
    return !Irps.empty();
}

void IoManager::Forget(uint64_t Pid) {
    std::lock_guard Guard(Lock);
    std::erase_if(Requests, [&](auto& Item) { return Item.second->Pid == Pid; });
}

std::vector<std::pair<const char*, uint64_t>> IoManager::DispatchRoutines(const Drivers::Driver& Driver) {
    auto Object = (_DRIVER_OBJECT*)UnicornMem::UcToHost(Driver.Object);
    std::vector<std::pair<const char*, uint64_t>> Result;
    for (int Major = 0; Object && Major < 28; Major++)
        if (auto Routine = (uint64_t)Object->MajorFunction[Major]; Routine && Routine != UnicornEmu::InvalidDeviceRequest())
            Result.push_back({ NameOf((uint8_t)Major), Routine });
    return Result;
}

std::string IoManager::DispatchRoutinesJson(const Drivers::Driver& Driver) {
    Json::Object Routines;
    std::string Text;
    for (auto [Name, Routine] : DispatchRoutines(Driver)) {
        auto Where = UnicornEmu::DescribeAddress(Routine);
        Routines.Add(Name, Json::String(Where));
        Text += std::string(Text.empty() ? "" : ", ") + Name + " " + Where;
    }
    if (!Text.empty()) Logger::Log("{CYN}Dispatch routines%s: %s{RESET}\n", Driver.Index ? (" of " + Driver.Label).c_str() : "", Text.c_str());
    return Routines.Str();
}
