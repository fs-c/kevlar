// Files, devices of the driver, and named pipes.
#include "engine/engine.h"
#include "engine/gaps.h"
#include "env/virtual_fs.h"
#include "kernel/io/io_device.h"
#include "kernel/io/io_manager.h"
#include "kernel/ps/ps_process.h"
#include "user/handlers.h"

#include <algorithm>

using User::Object;
using User::Store;

struct Overlapped { // OVERLAPPED
    uint64_t Status, Transferred, Offset;
    HANDLE Event;
};
static constexpr uint64_t kPending = 0x103;

// Also on a driver's thread, for which a bad address of the program must not be an error.
static void Complete(Overlapped* Guest, uint64_t Status, uint64_t Transferred) {
    Overlapped Request;
    auto Uc = CurrentEngine();
    if (!Guest || !UnicornMem::Read(Uc, (uint64_t)Guest, &Request, sizeof(Request))) return;
    UnicornMem::Write(Uc, (uint64_t)&Guest->Transferred, &Transferred, 8);
    UnicornMem::Write(Uc, (uint64_t)&Guest->Status, &Status, 8);
    if (Status != kPending && Request.Event) SetEvent((HANDLE)((uint64_t)Request.Event & ~1ULL));
}

static HANDLE Open(std::wstring Path, uint32_t Access, uint32_t Disposition, uint32_t Flags) {
    if (Path.starts_with(L"\\\\.\\") && !(Path.size() > 5 && Path[5] == L':')) {
        auto Name = Path.substr(4), Rest = std::wstring();
        if (auto End = Name.find(L'\\'); End != std::wstring::npos) { // the driver gets what follows the device's name
            Rest = Name.substr(End);
            Name.resize(End);
        }
        uint64_t Device = DeviceTracker::FindByName(L"\\DosDevices\\" + Name);
        if (!Device) Device = DeviceTracker::FindByName(L"\\??\\" + Name);
        if (!Device) {
            Gaps::Report(Gaps::Kind::Missing, "device " + Narrow(std::wstring_view(Name)), "the driver does not offer it");
            return User::Fail(2, INVALID_HANDLE_VALUE);
        }
        uint64_t File = IoManager::AllocateFileObject(Device, Rest);
        auto Result = IoManager::Send({ .Device = Device, .File = File });
        Logger::Log("{CYN}\tThe program opens device %ls -> 0x%x{RESET}\n", Name.c_str(), (uint32_t)Result.Status);
        if (Result.Status < 0) return User::Fail(User::ErrorOf(Result.Status), INVALID_HANDLE_VALUE);
        return User::AddObject({ .Type = Object::Kind::Device, .Device = Device, .File = File });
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
    return Handle;
}

// Sends a request to a device. If it stays pending, an overlapped one is completed later.
static int SendToDevice(const Object& Device, IoManager::Request Send, uint32_t* Transferred, Overlapped* Request) {
    Send.Device = Device.Device;
    Send.File = Device.File;
    if (Request) Send.Offset = (int64_t)UcPtr(Request)->Offset;
    Complete(Request, kPending, 0);
    auto Later = [Request](const IoManager::Result& Result) { Complete(Request, (uint32_t)Result.Status, Result.Information); };
    auto Result = IoManager::Send(Send, Request ? std::function<void(const IoManager::Result&)>(Later) : nullptr);
    if (Result.Status == kPending) return User::Fail(997, 0);
    Store(Transferred, (uint32_t)Result.Information);
    Complete(Request, (uint32_t)Result.Status, Result.Information);
    return Result.Status >= 0 ? 1 : User::Fail(User::ErrorOf(Result.Status), 0);
}

static int ReadPipe(Object& Pipe, void* Buffer, uint32_t Size, uint32_t* Read, Overlapped* Request) {
    if (Pipe.Messages.empty()) { // the client is silent
        Complete(Request, kPending, 0);
        if (Request) return User::Fail(997, 0);
        User::WaitForEnd();
        return User::Fail(109, 0);
    }
    auto& Message = Pipe.Messages.front();
    uint32_t Count = std::min<uint32_t>(Size, (uint32_t)Message.size());
    memcpy(UcBuffer(Buffer, Count), Message.data(), Count);
    bool Whole = Count == Message.size();
    if (Whole) Pipe.Messages.erase(Pipe.Messages.begin());
    else Message.erase(Message.begin(), Message.begin() + Count);
    Store(Read, Count);
    Complete(Request, Whole ? 0 : 0x80000005, Count);
    Logger::Log("{CYN}\tThe pipe's client sent %u bytes{RESET}\n", Count);
    return Whole ? 1 : User::Fail(234, 0);
}

static int Read(HANDLE Handle, void* Buffer, uint32_t Size, uint32_t* Read, Overlapped* Request) {
    auto Object = User::FindObject(Handle);
    if (Object && Object->Type == Object::Kind::Pipe) return ReadPipe(*Object, Buffer, Size, Read, Request);
    if (Object && Object->Type == Object::Kind::Device)
        return SendToDevice(*Object, { .Major = IoManager::kRead, .Out = { .Guest = (uint64_t)Buffer, .Size = Size } }, Read, Request);
    if (!IsFileHandle(Handle)) return User::Fail(6, 0);
    DWORD Count = 0;
    int64_t Offset = Request ? (int64_t)UcPtr(Request)->Offset : 0;
    bool Ok = ReadFile(Handle, UcBuffer(Buffer, Size), Size, &Count, Request ? &Offset : nullptr);
    Store(Read, Count);
    Complete(Request, Ok && (Count || !Size) ? 0 : 0xC0000011, Count);
    if (Request && !Count && Size) return User::Fail(38, 0);
    return Ok ? 1 : User::Fail(5, 0);
}

static int Write(HANDLE Handle, const void* Buffer, uint32_t Size, uint32_t* Written, Overlapped* Request) {
    auto Object = User::FindObject(Handle);
    DWORD Count = 0;
    if (Object && Object->Type == Object::Kind::Device)
        return SendToDevice(*Object, { .Major = IoManager::kWrite, .In = { .Guest = (uint64_t)Buffer, .Size = Size } }, Written, Request);
    if (Object || (uint64_t)Handle <= 0x30) { // a pipe's client, or the console
        Logger::Log("{CYN}\tThe program writes %u bytes to %s{RESET}\n", Size, Object ? "the pipe" : "the console");
        Count = Size;
    } else if (!IsFileHandle(Handle)) {
        return User::Fail(6, 0);
    } else {
        int64_t Offset = Request ? (int64_t)UcPtr(Request)->Offset : 0;
        if (!WriteFile(Handle, UcBuffer(Buffer, Size), Size, &Count, Request ? &Offset : nullptr)) return User::Fail(5, 0);
    }
    Store(Written, Count);
    Complete(Request, 0, Count);
    return 1;
}

static HANDLE CreatePipe(const std::wstring& Name) {
    Object Pipe{ Object::Kind::Pipe };
    auto& P = *User::Current();
    Pipe.Name = Narrow(std::wstring_view(Name));
    if (!P.HasPipe.exchange(true))
        for (auto& Text : P.Options.PipeMessages) {
            std::vector<uint8_t> Bytes;
            for (size_t I = 0; I + 1 < Text.size(); I += 2) Bytes.push_back((uint8_t)strtoul(Text.substr(I, 2).c_str(), nullptr, 16));
            Pipe.Messages.push_back(Bytes);
        }
    Logger::Log("{CYN}\tThe program creates the pipe %ls{RESET}\n", Name.c_str());
    return User::AddObject(std::move(Pipe));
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

void User::RegisterFiles() {
    AddHandler("CreateFileW", [](const wchar_t* Path, uint32_t Access, uint32_t, void*, uint32_t Disposition, uint32_t Flags, HANDLE) {
        return Open(TextOf(Path), Access, Disposition, Flags);
    });
    AddHandler("CreateFileA", [](const char* Path, uint32_t Access, uint32_t, void*, uint32_t Disposition, uint32_t Flags, HANDLE) {
        return Open(TextOf(Path), Access, Disposition, Flags);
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
        if (!IsFileHandle(Handle) || !GetFileSizeEx(Handle, &Value)) return Fail(6, 0);
        Store(Size, Value);
        return 1;
    });
    AddHandler("SetFilePointerEx", [](HANDLE Handle, int64_t Distance, int64_t* New, uint32_t Method) {
        int64_t Base = 0;
        if (!IsFileHandle(Handle)) return Fail(6, 0);
        if (Method == 1) GetFilePosition(Handle, &Base);
        if (Method == 2) GetFileSizeEx(Handle, &Base);
        if (!SetFilePosition(Handle, Base + Distance)) return Fail(131, 0);
        Store(New, Base + Distance);
        return 1;
    });
    AddHandler("SetEndOfFile", [](HANDLE Handle) {
        int64_t Position = 0;
        return IsFileHandle(Handle) && GetFilePosition(Handle, &Position) && SetFileLength(Handle, Position) ? 1 : Fail(6, 0);
    });
    AddHandler("FlushFileBuffers", [](HANDLE) { return 1; });
    AddHandler("GetFileType", [](HANDLE Handle) { return IsFileHandle(Handle) ? 1u : FindObject(Handle) ? 3u : 2u; });
    AddHandler("GetStdHandle", [](uint32_t Which) { return (HANDLE)(uint64_t)(0x10 + 0x10 * (0xFFFFFFF6 - Which)); });
    AddHandler("SetStdHandle", [](uint32_t, HANDLE) { return 1; });
    AddHandler("GetConsoleMode", [](HANDLE, uint32_t*) { return Fail(6, 0); });
    AddHandler("GetFileAttributesW", [](const wchar_t* Path) { return Attributes(TextOf(Path)); });
    AddHandler("GetFileAttributesA", [](const char* Path) { return Attributes(TextOf(Path)); });
    AddHandler("SetFileAttributesW", [](const wchar_t* Path, uint32_t) { return Attributes(TextOf(Path)) == 0xFFFFFFFF ? 0 : 1; });
    AddHandler("DeleteFileW", [](const wchar_t* Path) { return Delete(TextOf(Path)); });
    AddHandler("DeleteFileA", [](const char* Path) { return Delete(TextOf(Path)); });

    AddHandler("CreateNamedPipeA",
        [](const char* Name, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, void*) { return CreatePipe(TextOf(Name)); });
    AddHandler("CreateNamedPipeW",
        [](const wchar_t* Name, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, void*) { return CreatePipe(TextOf(Name)); });
    AddHandler("ConnectNamedPipe", [](HANDLE Handle, Overlapped* Request) {
        auto Pipe = FindObject(Handle);
        if (!Pipe || Pipe->Type != Object::Kind::Pipe) return Fail(6, 0);
        if (!Pipe->Messages.empty() && !Pipe->Connected) {
            Pipe->Connected = true;
            return Fail(535, 0); // the client was there first
        }
        Complete(Request, kPending, 0);
        if (Request) return Fail(997, 0);
        WaitForEnd();
        return 0;
    });
    AddHandler("DisconnectNamedPipe", [](HANDLE Handle) {
        auto Pipe = FindObject(Handle);
        if (!Pipe) return Fail(6, 0);
        Pipe->Connected = false;
        return 1;
    });
    AddHandler("GetNamedPipeClientProcessId", [](HANDLE, uint32_t*) { return Fail(230, 0); });
    AddHandler("GetOverlappedResult", [](HANDLE, Overlapped* Request, uint32_t* Count, int Wait) {
        auto Host = UcPtr(Request);
        while (__atomic_load_n(&Host->Status, __ATOMIC_ACQUIRE) == kPending) {
            if (!Wait || IsEnding()) return Fail(996, 0);
            Sleep(1);
        }
        Store(Count, (uint32_t)Host->Transferred);
        return (int32_t)Host->Status >= 0 ? 1 : Fail(ErrorOf((NTSTATUS)Host->Status), 0);
    });
    AddHandler("CancelIo", [](HANDLE) { return 1; });
}
