#include "env/virtual_fs.h"

#include "base/logger.h"
#include "env/host_path.h"
#include "nt/nt_define.h"
#include "win32/text.h"

#include <filesystem>
#include <map>
#include <mutex>
#include <sys/stat.h>

namespace fs = std::filesystem;

namespace {

constexpr ULONG FILE_DIRECTORY_FILE_OPTION = 0x1;
constexpr ULONG FILE_NON_DIRECTORY_FILE_OPTION = 0x40;
constexpr ULONG FILE_DELETE_ON_CLOSE_OPTION = 0x1000;
constexpr ACCESS_MASK kWriteAccess = GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA;

enum : ULONG { kSuperseded = 0, kOpened = 1, kCreated = 2, kOverwritten = 3 };

struct OpenedFile {
    std::wstring GuestPath;
    std::string HostPath;
    bool DeleteOnClose = false;
};

std::mutex Lock;
fs::path RootDirectory;
std::map<std::string, std::string> Overlays; // lower-case "c/windows/..." -> host path
std::map<HANDLE, OpenedFile> OpenFiles;

// The drive letter followed by the path's components, or nothing if this is not a file path.
std::optional<std::vector<std::wstring>> ParsePath(std::wstring_view path) {
    for (auto prefix : { L"\\??\\", L"\\\\?\\", L"\\DosDevices\\", L"\\GLOBAL??\\" })
        if (EatPrefix(path, prefix)) break;
    EatPrefix(path, L"GLOBALROOT");

    std::vector<std::wstring> parts;
    if (EatPrefix(path, L"\\SystemRoot\\") || EatPrefix(path, L"SystemRoot\\")) {
        parts = { L"C", L"Windows" };
    } else if (EatPrefix(path, L"\\Device\\HarddiskVolume")) {
        while (!path.empty() && iswdigit(path[0])) path.remove_prefix(1);
        if (!path.empty() && path[0] != L'\\') return std::nullopt;
        parts = { L"C" };
    } else if (path.size() >= 2 && path[1] == L':' && iswalpha(path[0])) {
        parts = { std::wstring(1, (wchar_t)towupper(path[0])) };
        path.remove_prefix(2);
    } else {
        return std::nullopt;
    }

    for (auto& part : SplitPath(path, true)) {
        if (part == L"." || part == L".." || part.find(L'\0') != part.npos) return std::nullopt;
        parts.push_back(part);
    }
    return parts;
}

std::vector<std::string> NarrowAll(const std::vector<std::wstring>& parts) {
    std::vector<std::string> out;
    for (auto& part : parts) out.push_back(Narrow(part));
    return out;
}

std::string OverlayKey(const std::vector<std::wstring>& parts) {
    std::wstring key;
    for (auto& part : parts) key += part + L"/";
    for (auto& c : key) c = (wchar_t)towlower(c);
    return Narrow(key);
}

const std::string* FindOverlay(const std::vector<std::wstring>& parts) {
    auto it = Overlays.find(OverlayKey(parts));
    return it == Overlays.end() ? nullptr : &it->second;
}

std::wstring DisplayPath(const std::vector<std::wstring>& parts) {
    std::wstring out = parts[0] + L":";
    for (size_t i = 1; i < parts.size(); i++) out += L"\\" + parts[i];
    return parts.size() == 1 ? out + L"\\" : out;
}

int64_t ToNtTime(const timespec& t) { return t.tv_sec * 10000000LL + t.tv_nsec / 100 + 116444736000000000LL; }

std::optional<VirtualFs::FileInfo> Stat(const std::string& hostPath) {
    struct stat st;
    if (hostPath.empty() || stat(hostPath.c_str(), &st) != 0) return std::nullopt;
    VirtualFs::FileInfo info;
    info.Directory = S_ISDIR(st.st_mode);
    info.Size = info.Directory ? 0 : st.st_size;
    info.Attributes = info.Directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    info.AccessTime = ToNtTime(st.st_atim);
    info.WriteTime = ToNtTime(st.st_mtim);
    info.ChangeTime = ToNtTime(st.st_ctim);
    info.CreationTime = info.WriteTime;
    return info;
}

} // namespace

bool VirtualFs::Initialize(const std::string& root) {
    std::lock_guard Guard(Lock);
    RootDirectory = root;
    Overlays.clear();
    std::error_code ec;
    for (auto directory : { "C/Windows/System32/drivers", "C/Windows/System32/config", "C/Windows/System32/LogFiles", "C/ProgramData" }) {
        fs::create_directories(RootDirectory / directory, ec);
        if (ec) {
            Logger::Log("{RED}Cannot create %s: %s{RESET}\n", (RootDirectory / directory).c_str(), ec.message().c_str());
            return false;
        }
    }
    return true;
}

void VirtualFs::AddOverlay(std::wstring_view ntPath, const std::string& hostPath) {
    std::lock_guard Guard(Lock);
    if (auto parts = ParsePath(ntPath)) Overlays[OverlayKey(*parts)] = hostPath;
}

std::string VirtualFs::ToHostPath(std::wstring_view ntPath) {
    std::lock_guard Guard(Lock);
    auto parts = ParsePath(ntPath);
    if (!parts) return {};
    auto path = ResolveIgnoringCase(RootDirectory, NarrowAll(*parts));
    std::error_code ec;
    if (!fs::exists(path, ec))
        if (auto overlay = FindOverlay(*parts)) return *overlay;
    return path.string();
}

NTSTATUS VirtualFs::Open(const OpenRequest& request, HANDLE* handle, ULONG* information) {
    std::lock_guard Guard(Lock);
    *handle = nullptr;

    std::wstring fullPath(request.Path);
    if (request.Root) {
        auto root = OpenFiles.find(request.Root);
        if (root == OpenFiles.end()) return STATUS_INVALID_HANDLE;
        fullPath = root->second.GuestPath + L"\\" + fullPath;
    }

    // \??\ itself is the directory of drives.
    bool isDriveList = fullPath == L"\\??\\" || fullPath == L"\\??";
    std::vector<std::wstring> parts;
    fs::path path = RootDirectory;
    if (!isDriveList) {
        auto parsed = ParsePath(fullPath);
        if (!parsed) return STATUS_OBJECT_NAME_NOT_FOUND;
        parts = std::move(*parsed);
        path = ResolveIgnoringCase(RootDirectory, NarrowAll(parts));
    }

    std::error_code ec;
    bool exists = fs::exists(path, ec);
    const std::string* overlay = exists ? nullptr : FindOverlay(parts);
    bool replaces = request.Disposition == 0 || request.Disposition == 4 || request.Disposition == 5;
    if (overlay) {
        exists = true;
        if ((request.Access & kWriteAccess) || replaces) {
            fs::create_directories(path.parent_path(), ec);
            if (!fs::copy_file(*overlay, path, ec)) return STATUS_ACCESS_DENIED;
        } else {
            path = *overlay;
        }
    }

    if (exists && request.Disposition == 2) return STATUS_OBJECT_NAME_COLLISION;
    if (!exists && (request.Disposition == 1 || request.Disposition == 4)) return STATUS_OBJECT_NAME_NOT_FOUND;
    if (request.Disposition > 5) return STATUS_INVALID_PARAMETER;

    bool wantsDirectory = request.Options & FILE_DIRECTORY_FILE_OPTION;
    bool isDirectory = exists ? fs::is_directory(path, ec) : wantsDirectory;
    if (exists && wantsDirectory && !isDirectory) return STATUS_NOT_A_DIRECTORY;
    if (isDirectory && (request.Options & FILE_NON_DIRECTORY_FILE_OPTION)) return STATUS_FILE_IS_A_DIRECTORY;
    if (!exists) {
        fs::create_directories(isDirectory ? path : path.parent_path(), ec);
        if (ec) return STATUS_OBJECT_PATH_NOT_FOUND;
    }

    DWORD disposition = isDirectory || !(replaces || !exists) ? OPEN_EXISTING : CREATE_ALWAYS;
    HANDLE opened = CreateFileA(path.c_str(), isDirectory ? GENERIC_READ : request.Access, 0, nullptr, disposition, 0, nullptr);
    if (opened == INVALID_HANDLE_VALUE) return STATUS_ACCESS_DENIED;

    OpenFiles[opened] = { isDriveList ? std::wstring(L"\\??") : DisplayPath(parts), path.string(), (request.Options & FILE_DELETE_ON_CLOSE_OPTION) && !overlay };
    *handle = opened;
    *information = !exists ? kCreated : !replaces || isDirectory ? kOpened : request.Disposition == 0 ? kSuperseded : kOverwritten;
    return STATUS_SUCCESS;
}

bool VirtualFs::Close(HANDLE handle) {
    OpenedFile file;
    {
        std::lock_guard Guard(Lock);
        auto it = OpenFiles.find(handle);
        if (it == OpenFiles.end()) return false;
        file = std::move(it->second);
        OpenFiles.erase(it);
    }
    CloseHandle(handle);
    std::error_code ec;
    if (file.DeleteOnClose) fs::remove(file.HostPath, ec); // keeps non-empty directories
    return true;
}

std::optional<VirtualFs::FileInfo> VirtualFs::Query(std::wstring_view ntPath) { return Stat(ToHostPath(ntPath)); }

std::optional<VirtualFs::FileInfo> VirtualFs::Query(HANDLE handle) {
    std::lock_guard Guard(Lock);
    auto it = OpenFiles.find(handle);
    return it == OpenFiles.end() ? std::nullopt : Stat(it->second.HostPath);
}

std::wstring VirtualFs::GetPath(HANDLE handle) {
    std::lock_guard Guard(Lock);
    auto it = OpenFiles.find(handle);
    return it == OpenFiles.end() ? std::wstring() : it->second.GuestPath;
}

void VirtualFs::SetDeleteOnClose(HANDLE handle, bool enabled) {
    std::lock_guard Guard(Lock);
    auto it = OpenFiles.find(handle);
    // Overlays are host files outside the root and must survive.
    if (it != OpenFiles.end() && it->second.HostPath.starts_with(RootDirectory.string())) it->second.DeleteOnClose = enabled;
}
