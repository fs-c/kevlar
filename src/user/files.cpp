// Files and devices of drivers.
#include "engine/engine.h"
#include "engine/gaps.h"
#include "env/virtual_fs.h"
#include "kernel/io/flt_manager.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_manager.h"
#include "kernel/ps/ps_process.h"
#include "user/handlers.h"

#include <algorithm>

using User::Object;
using User::Store;

static constexpr uint64_t kPending = 0x103;

void User::CompleteRequest(Overlapped* Guest, uint64_t Status, uint64_t Transferred) {
    Overlapped Request;
    auto Uc = CurrentEngine();
    if (!Guest || !UnicornMem::Read(Uc, (uint64_t)Guest, &Request, sizeof(Request))) return;
    UnicornMem::Write(Uc, (uint64_t)&Guest->Transferred, &Transferred, 8);
    UnicornMem::Write(Uc, (uint64_t)&Guest->Status, &Status, 8);
    if (!Request.Event) return;
    if (Status == kPending) ResetEvent((HANDLE)((uint64_t)Request.Event & ~1ULL));
    else SetEvent((HANDLE)((uint64_t)Request.Event & ~1ULL));
}

static HANDLE Open(std::wstring Path, uint32_t Access, uint32_t Disposition, uint32_t Flags, const void* Security = nullptr) {
    bool Inherit = User::Inherits(Security);
    if (Pipes::IsPath(Path)) return (HANDLE)Pipes::Open(Path, Access, Flags, Inherit);
    if (Path.starts_with(L"\\\\.\\") && (Path.size() <= 5 || Path[5] != L':')) {
        auto Name = Path.substr(4), Rest = std::wstring(); // the driver gets what follows the device's name
        uint64_t Device = DeviceTracker::FindByPath(Path, Rest);
        if (!Device) {
            Gaps::Report(Gaps::Kind::Missing, "device " + Narrow(std::wstring_view(Name)), "no driver offers it");
            return User::Fail(2, INVALID_HANDLE_VALUE);
        }
        uint64_t File = IoManager::AllocateFileObject(Device, Rest);
        auto Result = IoManager::Send({ .Device = Device, .File = File });
        Logger::Log("{CYN}\tThe program opens device %ls -> 0x%x{RESET}\n", Name.c_str(), (uint32_t)Result.Status);
        if (Result.Status < 0) return User::Fail(User::ErrorOf(Result.Status), INVALID_HANDLE_VALUE);
        return User::AddObject({ .Type = Object::Kind::Device, .Device = Device, .File = File, .Overlapped = (Flags & 0x40000000) != 0 }, Inherit);
    }
    auto NtPath = User::NtPathOf(Path);
    static constexpr ULONG kDispositions[] = { 0, 2, 5, 1, 3, 4 };
    if (Disposition < 1 || Disposition > 5) return User::Fail(87, INVALID_HANDLE_VALUE);
    HANDLE Handle = nullptr;
    ULONG Information = 0;
    ULONG Options = 0x20 | (Flags & 0x02000000 ? 0 : 0x40) | (Flags & 0x04000000 ? 0x1000 : 0); // synchronous; not a directory; delete on close
    NTSTATUS Status =
        VirtualFs::Open({ .Path = NtPath, .Access = Access, .Disposition = kDispositions[Disposition], .Options = Options }, &Handle, &Information);
    Logger::Log("{CYN}\tCreateFile %ls -> 0x%x{RESET}\n", Path.c_str(), (uint32_t)Status);
    if (Status < 0) return User::Fail(Disposition == 1 && Status == (NTSTATUS)0xC0000035 ? 80 : User::ErrorOf(Status), INVALID_HANDLE_VALUE);
    User::SetLastError((Disposition == 2 || Disposition == 4) && Information != 2 ? 183 : 0);
    return User::Own(Handle, Inherit);
}

static bool IsFile(HANDLE Handle) { return User::IsOwn(Handle) && IsFileHandle(Handle); }

// Sends a request to a device. If it stays pending, an overlapped one is completed later.
static int SendToDevice(const Object& Device, IoManager::Request Send, uint32_t* Transferred, Overlapped* Request) {
    Send.Device = Device.Device;
    Send.File = Device.File;
    if (Request) Send.Offset = (int64_t)UcPtr(Request)->Offset;
    User::CompleteRequest(Request, kPending, 0);
    auto Later = [Request](const IoManager::Result& Result) { User::CompleteRequest(Request, (uint32_t)Result.Status, Result.Information); };
    auto Result = IoManager::Send(Send, Request && Device.Overlapped ? std::function<void(const IoManager::Result&)>(Later) : nullptr);
    if (Result.Status == kPending) return User::Fail(997, 0);
    Store(Transferred, (uint32_t)Result.Information);
    User::CompleteRequest(Request, (uint32_t)Result.Status, Result.Information);
    return Result.Status >= 0 ? 1 : User::Fail(User::ErrorOf(Result.Status), 0);
}

static int Read(HANDLE Handle, void* Buffer, uint32_t Size, uint32_t* Read, Overlapped* Request) {
    auto Object = User::FindObject(Handle);
    if (Object && Object->Type == Object::Kind::Pipe) return Pipes::Read(*Object->Pipe, Buffer, Size, Read, Request);
    if (Object && Object->Type == Object::Kind::Device)
        return SendToDevice(*Object, { .Major = IoManager::kRead, .Out = { .Guest = (uint64_t)Buffer, .Size = Size } }, Read, Request);
    if (Handle && (uint64_t)Handle <= 0x30) { // nobody types anything
        Store(Read, 0u);
        return 1;
    }
    if (!IsFile(Handle)) return User::Fail(6, 0);
    DWORD Count = 0;
    int64_t Offset = Request ? (int64_t)UcPtr(Request)->Offset : 0;
    bool Ok = ReadFile(Handle, UcBuffer(Buffer, Size), Size, &Count, Request ? &Offset : nullptr);
    Store(Read, Count);
    User::CompleteRequest(Request, Ok && (Count || !Size) ? 0 : 0xC0000011, Count);
    if (Request && !Count && Size) return User::Fail(38, 0);
    return Ok ? 1 : User::Fail(5, 0);
}

static int Write(HANDLE Handle, const void* Buffer, uint32_t Size, uint32_t* Written, Overlapped* Request) {
    auto Object = User::FindObject(Handle);
    DWORD Count = 0;
    if (Object && Object->Type == Object::Kind::Device)
        return SendToDevice(*Object, { .Major = IoManager::kWrite, .In = { .Guest = (uint64_t)Buffer, .Size = Size } }, Written, Request);
    if (Object && Object->Type == Object::Kind::Pipe) return Pipes::Write(*Object->Pipe, Buffer, Size, Written, Request);
    if ((uint64_t)Handle <= 0x30) {
        User::Print({ (const char*)UcBuffer(Buffer, Size), Size });
        Count = Size;
    } else if (!IsFile(Handle)) {
        return User::Fail(6, 0);
    } else {
        int64_t Offset = Request ? (int64_t)UcPtr(Request)->Offset : 0;
        if (!WriteFile(Handle, UcBuffer(Buffer, Size), Size, &Count, Request ? &Offset : nullptr)) return User::Fail(5, 0);
    }
    Store(Written, Count);
    User::CompleteRequest(Request, 0, Count);
    return 1;
}

// Of the process, for a handle; all of them without a request. False if there are none.
static bool CancelRequests(HANDLE Handle, Overlapped* Request) {
    auto Object = User::FindObject(Handle);
    if (!Object) return false;
    if (Object->Type == Object::Kind::Pipe) return Pipes::Cancel(*Object->Pipe, Request);
    return Object->Type == Object::Kind::Device && IoManager::Cancel({ .File = Object->File, .Pid = User::Current()->Pid, .Tag = (uint64_t)Request });
}

// Where the process parameters have STD_INPUT_HANDLE (-10), _OUTPUT_ (-11) or _ERROR_ (-12).
static HANDLE* StandardHandle(uint32_t Which) {
    uint32_t Index = 0xFFFFFFF6 - Which;
    return Index < 3 ? UcPtr((HANDLE*)(User::Current()->Parameters + 0x20 + 8 * Index)) : nullptr;
}

static uint32_t Attributes(const std::wstring& Path) {
    auto Info = VirtualFs::Query(User::NtPathOf(Path));
    if (!Info) return User::Fail(2, 0xFFFFFFFFu);
    return Info->Attributes ? Info->Attributes : Info->Directory ? 0x10u : 0x80u;
}

static int Delete(const std::wstring& Path) {
    HANDLE Handle = Open(Path, 0x10000, 3, 0x04000000);
    if (Handle == INVALID_HANDLE_VALUE) return 0;
    VirtualFs::Close(Handle);
    return 1;
}

// Changes to a directory, if it is one.
static NTSTATUS ChangeDirectory(const std::wstring& Path) {
    auto NtPath = User::NtPathOf(Path);
    auto Info = VirtualFs::Query(NtPath);
    if (!Info) return (NTSTATUS)0xC0000034;
    if (!Info->Directory) return (NTSTATUS)0xC0000103; // STATUS_NOT_A_DIRECTORY
    User::SetCurrentDirectory(VirtualFs::DosPath(NtPath));
    return 0;
}

// The usual rule for texts: the length, or the room that it needs with its terminator.
template <typename Char> static uint32_t CopyDirectory(uint32_t Room, Char* Out) {
    std::basic_string<Char> Text;
    if constexpr (sizeof(Char) == 1) Text = Narrow(std::wstring_view(User::CurrentDirectory()));
    else Text = User::CurrentDirectory();
    if (Text.size() >= Room) return (uint32_t)Text.size() + 1;
    User::CopyText(Out, Text);
    return (uint32_t)Text.size();
}

static int SetDirectory(const std::wstring& Path) {
    auto Status = ChangeDirectory(Path);
    return Status >= 0 ? 1 : User::Fail(User::ErrorOf(Status), 0);
}

void User::RegisterFiles() {
    AddHandler("CreateFileW", [](const wchar_t* Path, uint32_t Access, uint32_t, void* Security, uint32_t Disposition, uint32_t Flags, HANDLE) {
        return Open(TextOf(Path), Access, Disposition, Flags, Security);
    });
    AddHandler("CreateFileA", [](const char* Path, uint32_t Access, uint32_t, void* Security, uint32_t Disposition, uint32_t Flags, HANDLE) {
        return Open(TextOf(Path), Access, Disposition, Flags, Security);
    });
    AddHandler("ReadFile", Read);
    AddHandler("WriteFile", Write);
    AddHandler("DeviceIoControl",
        [](HANDLE Handle, uint32_t Code, void* In, uint32_t InSize, void* Out, uint32_t OutSize, uint32_t* Returned, Overlapped* Request) {
            auto Object = FindObject(Handle);
            if (!Object || Object->Type != Object::Kind::Device) return Fail(6, 0);
            return SendToDevice(*Object,
                { .Major = IoManager::kDeviceControl,
                    .Code = Code,
                    .In = { .Guest = (uint64_t)In, .Size = InSize },
                    .Out = { .Guest = (uint64_t)Out, .Size = OutSize } },
                Returned, Request);
        });
    AddHandler("GetFileSizeEx", [](HANDLE Handle, int64_t* Size) {
        int64_t Value = 0;
        if (!IsFile(Handle) || !GetFileSizeEx(Handle, &Value)) return Fail(6, 0);
        Store(Size, Value);
        return 1;
    });
    AddHandler("SetFilePointerEx", [](HANDLE Handle, int64_t Distance, int64_t* New, uint32_t Method) {
        int64_t Base = 0;
        if (!IsFile(Handle)) return Fail(6, 0);
        if (Method == 1) GetFilePosition(Handle, &Base);
        if (Method == 2) GetFileSizeEx(Handle, &Base);
        if (!SetFilePosition(Handle, Base + Distance)) return Fail(131, 0);
        Store(New, Base + Distance);
        return 1;
    });
    AddHandler("SetEndOfFile", [](HANDLE Handle) {
        int64_t Position = 0;
        return IsFile(Handle) && GetFilePosition(Handle, &Position) && SetFileLength(Handle, Position) ? 1 : Fail(6, 0);
    });
    AddHandler("FlushFileBuffers", [](HANDLE Handle) {
        auto Object = FindObject(Handle);
        if (Object && Object->Type == Object::Kind::Pipe) Pipes::Flush(*Object->Pipe);
        return 1;
    });
    AddHandler("GetFileType", [](HANDLE Handle) { return IsFile(Handle) ? 1u : FindObject(Handle) ? 3u : 2u; });
    AddHandler("GetStdHandle", [](uint32_t Which) {
        auto Place = StandardHandle(Which);
        return Place ? *Place : Fail(6, INVALID_HANDLE_VALUE);
    });
    AddHandler("SetStdHandle", [](uint32_t Which, HANDLE Handle) {
        auto Place = StandardHandle(Which);
        if (!Place) return Fail(6, 0);
        *Place = Handle;
        return 1;
    });
    AddHandler("GetFileAttributesW", [](const wchar_t* Path) { return Attributes(TextOf(Path)); });
    AddHandler("GetFileAttributesA", [](const char* Path) { return Attributes(TextOf(Path)); });
    AddHandler("SetFileAttributesW", [](const wchar_t* Path, uint32_t) { return Attributes(TextOf(Path)) == 0xFFFFFFFF ? 0 : 1; });
    AddHandler("DeleteFileW", [](const wchar_t* Path) { return Delete(TextOf(Path)); });
    AddHandler("DeleteFileA", [](const char* Path) { return Delete(TextOf(Path)); });

    AddHandler("GetCurrentDirectoryW", CopyDirectory<wchar_t>);
    AddHandler("GetCurrentDirectoryA", CopyDirectory<char>);
    AddHandler("RtlGetCurrentDirectory_U", [](uint32_t Bytes, wchar_t* Out) { return CopyDirectory(Bytes / 2, Out) * 2; });
    AddHandler("SetCurrentDirectoryW", [](const wchar_t* Path) { return SetDirectory(TextOf(Path)); });
    AddHandler("SetCurrentDirectoryA", [](const char* Path) { return SetDirectory(TextOf(Path)); });
    AddHandler("RtlSetCurrentDirectory_U", [](UNICODE_STRING* Path) {
        auto Host = UcPtr(Path);
        return ChangeDirectory({ UcBuffer(Host->Buffer, Host->Length), Host->Length / 2u });
    });

    AddHandler("GetFinalPathNameByHandleW", [](HANDLE Handle, wchar_t* Out, uint32_t Room, uint32_t Flags) {
        auto Path = IsFile(Handle) ? VirtualFs::GetPath(Handle) : std::wstring();
        if (Path.size() < 3) return Fail(6, 0u);
        if (Flags & 4) Path = Path.substr(2);                                    // without a volume
        else if (Flags & 2) Path = FilterManager::VolumeName() + Path.substr(2); // the volume's NT name
        else
            Path = Flags & 1 ? L"\\\\?\\Volume{4b45564c-4152-0000-0000-100000000000}" + Path.substr(2) : L"\\\\?\\" + Path; // its GUID, or its letter
        if (Path.size() >= Room) return (uint32_t)Path.size() + 1;
        CopyText(Out, Path);
        return (uint32_t)Path.size();
    });
    AddHandler("GetOverlappedResult", [](HANDLE, Overlapped* Request, uint32_t* Count, int Wait) {
        auto Host = UcPtr(Request);
        while (__atomic_load_n(&Host->Status, __ATOMIC_ACQUIRE) == kPending) {
            if (!Wait || IsEnding()) return Fail(996, 0);
            Sleep(1);
        }
        Store(Count, (uint32_t)Host->Transferred);
        return (int32_t)Host->Status >= 0 ? 1 : Fail(ErrorOf((NTSTATUS)Host->Status), 0);
    });
    AddHandler("CancelIo", [](HANDLE Handle) { return CancelRequests(Handle, nullptr), 1; });
    AddHandler("CancelIoEx", [](HANDLE Handle, Overlapped* Request) { return CancelRequests(Handle, Request) ? 1 : Fail(1168, 0); });
}
