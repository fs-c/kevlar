#include "env/virtual_fs.h"

#include "base/logger.h"
#include "base/problems.h"
#include "engine/gaps.h"
#include "env/host_path.h"
#include "nt/nt_define.h"
#include "win32/text.h"

#include <filesystem>
#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <fcntl.h>
#include <sys/stat.h>

namespace fs = std::filesystem;

namespace {

constexpr ULONG kFileDirectoryFileOption = 0x1;
constexpr ULONG kFileNonDirectoryFileOption = 0x40;
constexpr ULONG kFileDeleteOnCloseOption = 0x1000;
constexpr ACCESS_MASK kWriteAccess = GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA;

enum : ULONG { kSuperseded = 0, kOpened = 1, kCreated = 2, kOverwritten = 3 };

struct OpenedFile {
    std::wstring GuestPath;
    std::string HostPath;
    bool DeleteOnClose = false;
    VirtualFs::Listing Listing;
    std::shared_ptr<void> Opening = std::make_shared<char>(); // the same for duplicates of a handle
};

std::mutex Lock;
fs::path RootDirectory;
std::map<std::string, std::string> Overlays;     // lower-case "c/windows/..." -> host path
std::map<std::string, std::string> MissingFiles; // names by the same keys
std::map<HANDLE, OpenedFile> OpenFiles;

// The drive letter followed by the path's components, or nothing if this is not a file path.
std::optional<std::vector<std::wstring>> ParsePath(std::wstring_view Path) {
    for (auto Prefix : { L"\\??\\", L"\\\\?\\", L"\\DosDevices\\", L"\\GLOBAL??\\" })
        if (EatPrefix(Path, Prefix)) break;
    EatPrefix(Path, L"GLOBALROOT");

    std::vector<std::wstring> Parts;
    if (EatPrefix(Path, L"\\SystemRoot\\") || EatPrefix(Path, L"SystemRoot\\")) {
        Parts = { L"C", L"Windows" };
    } else if (EatPrefix(Path, L"\\Device\\HarddiskVolume")) {
        while (!Path.empty() && iswdigit(Path[0])) Path.remove_prefix(1);
        if (!Path.empty() && Path[0] != L'\\') return std::nullopt;
        Parts = { L"C" };
    } else if (Path.size() >= 2 && Path[1] == L':' && iswalpha(Path[0])) {
        Parts = { std::wstring(1, (wchar_t)towupper(Path[0])) };
        Path.remove_prefix(2);
    } else {
        return std::nullopt;
    }

    for (auto& Part : SplitPath(Path, true)) {
        if (Part == L"." || Part == L".." || Part.find(L'\0') != Part.npos) return std::nullopt;
        Parts.push_back(Part);
    }
    return Parts;
}

std::vector<std::string> NarrowAll(const std::vector<std::wstring>& Parts) {
    std::vector<std::string> Out;
    for (auto& Part : Parts) Out.push_back(Narrow(Part));
    return Out;
}

std::string OverlayKey(const std::vector<std::wstring>& Parts) {
    std::wstring Key;
    for (auto& Part : Parts) Key += Part + L"/";
    for (auto& C : Key) C = (wchar_t)towlower(C);
    return Narrow(Key);
}

const std::string* FindOverlay(const std::vector<std::wstring>& Parts) {
    auto It = Overlays.find(OverlayKey(Parts));
    return It == Overlays.end() ? nullptr : &It->second;
}

// Requires the lock. The name of a file that the guest should have, and that neither the run nor the guest itself supplied.
const std::string* FindMissing(const std::vector<std::wstring>& Parts) {
    auto It = MissingFiles.find(OverlayKey(Parts));
    std::error_code Ec;
    return It == MissingFiles.end() || fs::exists(ResolveIgnoringCase(RootDirectory, NarrowAll(Parts)), Ec) ? nullptr : &It->second;
}

// Requires the lock.
void ReportIfMissing(const std::vector<std::wstring>& Parts) {
    if (auto Name = FindMissing(Parts))
        Gaps::Report(Gaps::Kind::Missing, *Name, FindOverlay(Parts) ? "its file is opened: a stand-in without exports" : "its file is not there");
}

std::wstring DisplayPath(const std::vector<std::wstring>& Parts) {
    std::wstring Out = Parts[0] + L":";
    for (size_t I = 1; I < Parts.size(); I++) Out += L"\\" + Parts[I];
    return Parts.size() == 1 ? Out + L"\\" : Out;
}

int64_t ToNtTime(const timespec& T) { return T.tv_sec * 10000000LL + T.tv_nsec / 100 + 116444736000000000LL; }

std::optional<VirtualFs::FileInfo> Stat(const std::string& HostPath) {
    struct stat St;
    if (HostPath.empty() || stat(HostPath.c_str(), &St) != 0) return std::nullopt;
    VirtualFs::FileInfo Info;
    Info.Directory = S_ISDIR(St.st_mode);
    Info.Size = Info.Directory ? 0 : St.st_size;
    Info.Attributes = Info.Directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    Info.AccessTime = ToNtTime(St.st_atim);
    Info.WriteTime = ToNtTime(St.st_mtim);
    Info.ChangeTime = ToNtTime(St.st_ctim);
    Info.CreationTime = Info.WriteTime;
    Info.Id = St.st_ino;
    return Info;
}

} // namespace

bool VirtualFs::Initialize(const std::string& Root) {
    std::lock_guard Guard(Lock);
    RootDirectory = Root;
    Overlays.clear();
    MissingFiles.clear();
    std::error_code Ec;
    for (auto Directory : { "C/Windows/System32/drivers", "C/Windows/System32/config", "C/Windows/System32/LogFiles", "C/ProgramData" }) {
        fs::create_directories(RootDirectory / Directory, Ec);
        if (Ec) {
            Problems::Report("start", Gaps::Text("cannot create %s: %s", (RootDirectory / Directory).c_str(), Ec.message().c_str()));
            return false;
        }
    }
    return true;
}

void VirtualFs::AddOverlay(std::wstring_view NtPath, const std::string& HostPath) {
    std::lock_guard Guard(Lock);
    auto Parts = ParsePath(NtPath);
    if (!Parts) return;
    Overlays[OverlayKey(*Parts)] = HostPath;
    MissingFiles.erase(OverlayKey(*Parts));
}

void VirtualFs::AddMissing(std::wstring_view NtPath, const std::string& HostPath) {
    std::lock_guard Guard(Lock);
    auto Parts = ParsePath(NtPath);
    if (!Parts) return;
    if (!HostPath.empty()) Overlays[OverlayKey(*Parts)] = HostPath;
    MissingFiles[OverlayKey(*Parts)] = Narrow(Parts->back());
}

bool VirtualFs::Has(std::wstring_view NtPath) {
    {
        std::lock_guard Guard(Lock);
        auto Parts = ParsePath(NtPath);
        if (!Parts || FindMissing(*Parts)) return false;
    }
    return Stat(ToHostPath(NtPath)).has_value();
}

std::string VirtualFs::ToHostPath(std::wstring_view NtPath) {
    std::lock_guard Guard(Lock);
    auto Parts = ParsePath(NtPath);
    if (!Parts) return {};
    auto Path = ResolveIgnoringCase(RootDirectory, NarrowAll(*Parts));
    std::error_code Ec;
    if (!fs::exists(Path, Ec))
        if (auto Overlay = FindOverlay(*Parts)) return *Overlay;
    return Path.string();
}

std::wstring VirtualFs::DosPath(std::wstring_view NtPath) {
    auto Parts = ParsePath(NtPath);
    return Parts ? DisplayPath(*Parts) : std::wstring();
}

NTSTATUS VirtualFs::Open(const OpenRequest& Request, HANDLE* Handle, ULONG* Information) {
    std::lock_guard Guard(Lock);
    *Handle = nullptr;

    std::wstring FullPath(Request.Path);
    if (Request.Root) {
        auto Root = OpenFiles.find(Request.Root);
        if (Root == OpenFiles.end()) return STATUS_INVALID_HANDLE;
        FullPath = Root->second.GuestPath + L"\\" + FullPath;
    }

    // \??\ itself is the directory of drives.
    bool IsDriveList = FullPath == L"\\??\\" || FullPath == L"\\??";
    std::vector<std::wstring> Parts;
    fs::path Path = RootDirectory;
    if (!IsDriveList) {
        auto Parsed = ParsePath(FullPath);
        if (!Parsed) return STATUS_OBJECT_NAME_NOT_FOUND;
        Parts = std::move(*Parsed);
        Path = ResolveIgnoringCase(RootDirectory, NarrowAll(Parts));
    }

    std::error_code Ec;
    bool Exists = fs::exists(Path, Ec);
    if (!Exists) ReportIfMissing(Parts);
    const std::string* Overlay = Exists ? nullptr : FindOverlay(Parts);
    bool Replaces = Request.Disposition == 0 || Request.Disposition == 4 || Request.Disposition == 5;
    if (Overlay) {
        Exists = true;
        if ((Request.Access & kWriteAccess) || Replaces) {
            fs::create_directories(Path.parent_path(), Ec);
            if (!fs::copy_file(*Overlay, Path, Ec)) return STATUS_ACCESS_DENIED;
        } else {
            Path = *Overlay;
        }
    }

    if (Exists && Request.Disposition == 2) return STATUS_OBJECT_NAME_COLLISION;
    if (!Exists && (Request.Disposition == 1 || Request.Disposition == 4)) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (Request.Disposition > 5) return STATUS_INVALID_PARAMETER;

    bool WantsDirectory = Request.Options & kFileDirectoryFileOption;
    bool IsDirectory = Exists ? fs::is_directory(Path, Ec) : WantsDirectory;
    if (Exists && WantsDirectory && !IsDirectory) return STATUS_NOT_A_DIRECTORY;
    if (IsDirectory && (Request.Options & kFileNonDirectoryFileOption)) return STATUS_FILE_IS_A_DIRECTORY;
    if (!Exists) {
        fs::create_directories(IsDirectory ? Path : Path.parent_path(), Ec);
        if (Ec) return STATUS_OBJECT_PATH_NOT_FOUND;
    }

    DWORD Disposition = IsDirectory || (!Replaces && Exists) ? OPEN_EXISTING : CREATE_ALWAYS;
    HANDLE Opened = CreateFileA(Path.c_str(), IsDirectory ? GENERIC_READ : Request.Access, 0, nullptr, Disposition, 0, nullptr);
    if (Opened == INVALID_HANDLE_VALUE) return STATUS_ACCESS_DENIED;

    OpenFiles[Opened] = { IsDriveList ? std::wstring(L"\\??") : DisplayPath(Parts), Path.string(),
        (Request.Options & kFileDeleteOnCloseOption) && !Overlay, {} };
    *Handle = Opened;
    *Information = !Exists ? kCreated : !Replaces || IsDirectory ? kOpened : Request.Disposition == 0 ? kSuperseded : kOverwritten;
    return STATUS_SUCCESS;
}

bool VirtualFs::Close(HANDLE Handle) {
    OpenedFile File;
    {
        std::lock_guard Guard(Lock);
        auto It = OpenFiles.find(Handle);
        if (It == OpenFiles.end()) return false;
        File = std::move(It->second);
        OpenFiles.erase(It);
    }
    CloseHandle(Handle);
    std::error_code Ec;
    if (File.DeleteOnClose && File.Opening.use_count() == 1) fs::remove(File.HostPath, Ec); // keeps non-empty directories
    return true;
}

HANDLE VirtualFs::Duplicate(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = OpenFiles.find(Handle);
    HANDLE New = It == OpenFiles.end() ? nullptr : DuplicateHandle(Handle);
    if (New) OpenFiles[New] = OpenedFile(It->second);
    return New;
}

std::optional<VirtualFs::FileInfo> VirtualFs::Query(std::wstring_view NtPath) {
    {
        std::lock_guard Guard(Lock);
        if (auto Parts = ParsePath(NtPath)) ReportIfMissing(*Parts);
    }
    return Stat(ToHostPath(NtPath));
}

std::optional<VirtualFs::FileInfo> VirtualFs::Query(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = OpenFiles.find(Handle);
    return It == OpenFiles.end() ? std::nullopt : Stat(It->second.HostPath);
}

std::wstring VirtualFs::GetPath(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = OpenFiles.find(Handle);
    return It == OpenFiles.end() ? std::wstring() : It->second.GuestPath;
}

void VirtualFs::SetDeleteOnClose(HANDLE Handle, bool Enabled) {
    std::lock_guard Guard(Lock);
    auto It = OpenFiles.find(Handle);
    // Overlays are host files outside the root and must survive.
    if (It != OpenFiles.end() && It->second.HostPath.starts_with(RootDirectory.string())) It->second.DeleteOnClose = Enabled;
}

bool VirtualFs::IsDeleteOnClose(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = OpenFiles.find(Handle);
    return It != OpenFiles.end() && It->second.DeleteOnClose;
}

std::optional<std::vector<VirtualFs::DirectoryEntry>> VirtualFs::List(HANDLE Handle) {
    std::string HostPath;
    bool IsRoot = false;
    {
        std::lock_guard Guard(Lock);
        auto It = OpenFiles.find(Handle);
        if (It == OpenFiles.end()) return std::nullopt;
        HostPath = It->second.HostPath;
        IsRoot = It->second.GuestPath.size() <= 3; // "C:\"
    }
    std::error_code Ec;
    if (!fs::is_directory(HostPath, Ec)) return std::nullopt;
    std::vector<DirectoryEntry> Entries;
    for (auto& Entry : fs::directory_iterator(HostPath, Ec)) {
        auto Info = Stat(Entry.path().string());
        if (Info) Entries.push_back({ Widen(Entry.path().filename().string()), *Info });
    }
    // NTFS orders names by their upper-case form.
    auto Upper = [](const std::wstring& Name) {
        std::wstring Out = Name;
        for (auto& C : Out) C = (wchar_t)towupper(C);
        return Out;
    };
    std::sort(Entries.begin(), Entries.end(), [&](auto& A, auto& B) { return Upper(A.Name) < Upper(B.Name); });
    if (!IsRoot) {
        auto Self = Stat(HostPath), Parent = Stat(fs::path(HostPath).parent_path().string());
        if (Self && Parent) {
            Entries.insert(Entries.begin(), { L"..", *Parent });
            Entries.insert(Entries.begin(), { L".", *Self });
        }
    }
    return Entries;
}

NTSTATUS VirtualFs::Rename(HANDLE Handle, std::wstring_view Target, bool ReplaceIfExists) {
    std::lock_guard Guard(Lock);
    auto It = OpenFiles.find(Handle);
    if (It == OpenFiles.end()) return STATUS_INVALID_HANDLE;
    auto& File = It->second;
    if (!File.HostPath.starts_with(RootDirectory.string())) return STATUS_ACCESS_DENIED; // an overlay: a host file outside the root
    auto Current = ParsePath(L"\\??\\" + File.GuestPath);
    if (!Current || Current->size() < 2) return STATUS_ACCESS_DENIED;
    std::optional<std::vector<std::wstring>> Parts;
    if (Target.find(L'\\') == std::wstring_view::npos) {
        if (Target.empty()) return STATUS_OBJECT_NAME_INVALID;
        Parts = *Current;
        Parts->back() = std::wstring(Target);
    } else {
        Parts = ParsePath(Target);
    }
    if (!Parts || Parts->size() < 2) return STATUS_OBJECT_NAME_INVALID;
    if ((*Parts)[0] != (*Current)[0]) return STATUS_NOT_SAME_DEVICE;
    auto Destination = ResolveIgnoringCase(RootDirectory, NarrowAll(*Parts));
    std::error_code Ec;
    bool Exists = fs::exists(Destination, Ec) || FindOverlay(*Parts);
    bool SameFile = fs::exists(Destination, Ec) && fs::equivalent(Destination, File.HostPath, Ec);
    if (Exists && !SameFile && !ReplaceIfExists) return STATUS_OBJECT_NAME_COLLISION;
    if (Exists && !SameFile && fs::is_directory(Destination, Ec)) return STATUS_ACCESS_DENIED;
    if (!fs::is_directory(Destination.parent_path(), Ec)) return STATUS_OBJECT_PATH_NOT_FOUND;
    fs::rename(File.HostPath, Destination, Ec);
    if (Ec) return STATUS_ACCESS_DENIED;
    Logger::Log("{CYN}\tRenamed %ls to %ls{RESET}\n", File.GuestPath.c_str(), DisplayPath(*Parts).c_str());
    File.HostPath = Destination.string();
    File.GuestPath = DisplayPath(*Parts);
    return STATUS_SUCCESS;
}

std::optional<VirtualFs::Listing> VirtualFs::GetListing(HANDLE Handle) {
    std::lock_guard Guard(Lock);
    auto It = OpenFiles.find(Handle);
    if (It == OpenFiles.end()) return std::nullopt;
    return It->second.Listing;
}

void VirtualFs::SetListing(HANDLE Handle, const Listing& Position) {
    std::lock_guard Guard(Lock);
    if (auto It = OpenFiles.find(Handle); It != OpenFiles.end()) It->second.Listing = Position;
}

bool VirtualFs::SetTimes(HANDLE Handle, int64_t AccessTime, int64_t WriteTime) {
    std::string HostPath;
    {
        std::lock_guard Guard(Lock);
        auto It = OpenFiles.find(Handle);
        if (It == OpenFiles.end() || !It->second.HostPath.starts_with(RootDirectory.string())) return false;
        HostPath = It->second.HostPath;
    }
    auto ToTimespec = [](int64_t Time) {
        timespec T = { 0, UTIME_OMIT };
        if (Time > 0) {
            int64_t Unix = Time - 116444736000000000LL;
            T = { (time_t)(Unix / 10000000), (long)(Unix % 10000000) * 100 };
        }
        return T;
    };
    timespec Times[2] = { ToTimespec(AccessTime), ToTimespec(WriteTime) };
    return utimensat(AT_FDCWD, HostPath.c_str(), Times, 0) == 0;
}
