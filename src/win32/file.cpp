#include "win32/handles.h"

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

HANDLE CreateFileA(const char* Path, DWORD Access, DWORD, SECURITY_ATTRIBUTES*, DWORD Disposition, DWORD, HANDLE) {
    if (!Path) return INVALID_HANDLE_VALUE;
    bool Write = (Access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;

    int Flags = O_CLOEXEC | (Write ? O_RDWR : O_RDONLY);
    switch (Disposition) {
    case CREATE_NEW: Flags |= O_CREAT | O_EXCL; break;
    case CREATE_ALWAYS: Flags |= O_CREAT | O_TRUNC; break;
    case OPEN_ALWAYS: Flags |= O_CREAT; break;
    case TRUNCATE_EXISTING: Flags |= O_TRUNC; break;
    default: break;
    }

    int Fd = ::open(Path, Flags, 0666);
    if (Fd < 0 && errno == EISDIR) Fd = ::open(Path, O_CLOEXEC | O_RDONLY | O_DIRECTORY);
    if (Fd < 0) return INVALID_HANDLE_VALUE;

    auto Object = std::make_shared<HandleObject>(HandleType::File);
    Object->Fd = Fd;
    Object->Signaled = true;
    struct stat St;
    Object->Directory = fstat(Fd, &St) == 0 && S_ISDIR(St.st_mode);
    return AddHandle(Object);
}

static std::shared_ptr<HandleObject> FindFile(HANDLE H) {
    auto Object = FindHandle(H);
    return Object && Object->Type == HandleType::File ? Object : nullptr;
}

// Runs a positional read or write until n bytes are done, the file ends or an error occurs.
template <class Io> static BOOL Transfer(HANDLE H, DWORD N, DWORD* Done, const int64_t* Offset, Io Operation) {
    if (Done) *Done = 0;
    auto File = FindFile(H);
    if (!File) return FALSE;
    std::lock_guard Guard(File->Lock);
    off_t Position = Offset ? (off_t)*Offset : lseek(File->Fd, 0, SEEK_CUR);
    if (Position < 0) return FALSE;
    DWORD Total = 0;
    while (Total < N) {
        ssize_t R = Operation(File->Fd, Total, N - Total, Position + Total);
        if (R < 0 && errno == EINTR) continue;
        if (R < 0 && Total == 0) return FALSE;
        if (R <= 0) break;
        Total += (DWORD)R;
    }
    lseek(File->Fd, Position + Total, SEEK_SET);
    if (Done) *Done = Total;
    return TRUE;
}

BOOL ReadFile(HANDLE H, void* Buf, DWORD N, DWORD* Read, const int64_t* Offset) {
    return Transfer(H, N, Read, Offset, [&](int Fd, size_t At, size_t Left, off_t Pos) { return ::pread(Fd, (char*)Buf + At, Left, Pos); });
}
BOOL WriteFile(HANDLE H, const void* Buf, DWORD N, DWORD* Written, const int64_t* Offset) {
    return Transfer(H, N, Written, Offset, [&](int Fd, size_t At, size_t Left, off_t Pos) { return ::pwrite(Fd, (const char*)Buf + At, Left, Pos); });
}

BOOL GetFileSizeEx(HANDLE H, int64_t* Size) {
    auto File = FindFile(H);
    struct stat St;
    if (!File || fstat(File->Fd, &St) != 0) return FALSE;
    *Size = File->Directory ? 0 : St.st_size;
    return TRUE;
}
BOOL GetFilePosition(HANDLE H, int64_t* Position) {
    auto File = FindFile(H);
    if (!File) return FALSE;
    *Position = lseek(File->Fd, 0, SEEK_CUR);
    return *Position >= 0;
}
BOOL SetFilePosition(HANDLE H, int64_t Position) {
    auto File = FindFile(H);
    return File && lseek(File->Fd, Position, SEEK_SET) >= 0;
}
BOOL SetFileLength(HANDLE H, int64_t Length) {
    auto File = FindFile(H);
    return File && ftruncate(File->Fd, Length) == 0;
}
bool IsFileHandle(HANDLE H) { return FindFile(H) != nullptr; }
bool IsDirectoryHandle(HANDLE H) {
    auto File = FindFile(H);
    return File && File->Directory;
}
