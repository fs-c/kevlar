#include "win32/handles.h"

#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

HANDLE CreateFileA(const char* path, DWORD access, DWORD, SECURITY_ATTRIBUTES*, DWORD disposition, DWORD, HANDLE) {
    if (!path) return INVALID_HANDLE_VALUE;
    bool write = (access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;

    int flags = O_CLOEXEC | (write ? O_RDWR : O_RDONLY);
    switch (disposition) {
    case CREATE_NEW: flags |= O_CREAT | O_EXCL; break;
    case CREATE_ALWAYS: flags |= O_CREAT | O_TRUNC; break;
    case OPEN_ALWAYS: flags |= O_CREAT; break;
    case TRUNCATE_EXISTING: flags |= O_TRUNC; break;
    default: break;
    }

    int fd = ::open(path, flags, 0666);
    if (fd < 0 && errno == EISDIR) fd = ::open(path, O_CLOEXEC | O_RDONLY | O_DIRECTORY);
    if (fd < 0) return INVALID_HANDLE_VALUE;

    auto object = std::make_shared<HandleObject>(HandleType::File);
    object->Fd = fd;
    object->Signaled = true;
    struct stat st;
    object->Directory = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode);
    return AddHandle(object);
}

static std::shared_ptr<HandleObject> FindFile(HANDLE h) {
    auto object = FindHandle(h);
    return object && object->Type == HandleType::File ? object : nullptr;
}

// Runs a positional read or write until n bytes are done, the file ends or an error occurs.
template <class Io> static BOOL Transfer(HANDLE h, DWORD n, DWORD* done, const int64_t* offset, Io io) {
    if (done) *done = 0;
    auto file = FindFile(h);
    if (!file) return FALSE;
    std::lock_guard Guard(file->Lock);
    off_t position = offset ? (off_t)*offset : lseek(file->Fd, 0, SEEK_CUR);
    if (position < 0) return FALSE;
    DWORD total = 0;
    while (total < n) {
        ssize_t r = io(file->Fd, total, n - total, position + total);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && total == 0) return FALSE;
        if (r <= 0) break;
        total += (DWORD)r;
    }
    lseek(file->Fd, position + total, SEEK_SET);
    if (done) *done = total;
    return TRUE;
}

BOOL ReadFile(HANDLE h, void* buf, DWORD n, DWORD* read, const int64_t* offset) {
    return Transfer(h, n, read, offset, [&](int fd, size_t at, size_t left, off_t pos) { return ::pread(fd, (char*)buf + at, left, pos); });
}
BOOL WriteFile(HANDLE h, const void* buf, DWORD n, DWORD* written, const int64_t* offset) {
    return Transfer(h, n, written, offset, [&](int fd, size_t at, size_t left, off_t pos) { return ::pwrite(fd, (const char*)buf + at, left, pos); });
}

BOOL GetFileSizeEx(HANDLE h, int64_t* size) {
    auto file = FindFile(h);
    struct stat st;
    if (!file || fstat(file->Fd, &st) != 0) return FALSE;
    *size = file->Directory ? 0 : st.st_size;
    return TRUE;
}
BOOL GetFilePosition(HANDLE h, int64_t* position) {
    auto file = FindFile(h);
    if (!file) return FALSE;
    *position = lseek(file->Fd, 0, SEEK_CUR);
    return *position >= 0;
}
BOOL SetFilePosition(HANDLE h, int64_t position) {
    auto file = FindFile(h);
    return file && lseek(file->Fd, position, SEEK_SET) >= 0;
}
BOOL SetFileLength(HANDLE h, int64_t length) {
    auto file = FindFile(h);
    return file && ftruncate(file->Fd, length) == 0;
}
bool IsFileHandle(HANDLE h) { return FindFile(h) != nullptr; }
bool IsDirectoryHandle(HANDLE h) {
    auto file = FindFile(h);
    return file && file->Directory;
}
