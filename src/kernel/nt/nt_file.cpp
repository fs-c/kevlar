#include "kernel/nt/nt_file.h"
#include "engine/gaps.h"
#include "env/virtual_fs.h"
#include "env/virtual_registry.h"
#include "kernel/nt/nt_memory.h"
#include "kernel/ob/handle_manager.h"
#include "kernel/ob/ob_directory.h"

NTSTATUS OpenGuestFile(const char* Api, PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock,
    ULONG Disposition, ULONG Options) {
    auto Path = ReadObjectName(ObjectAttributes);
    HANDLE Handle = nullptr;
    ULONG Information = 0;
    NTSTATUS Status = VirtualFs::Open({ Path, ReadObjectRoot(ObjectAttributes), DesiredAccess, Disposition, Options }, &Handle, &Information);
    if (auto HostHandle = UcPtr(FileHandle)) *HostHandle = Handle;
    WriteIoStatus(IoStatusBlock, Status, Information);
    Logger::Log("{CYN}\t%s: %ls access=%x disposition=%u options=%x -> %08x handle=%p{RESET}\n", Api, Path.c_str(), DesiredAccess, Disposition,
        Options, Status, Handle);
    return Status;
}

NTSTATUS h_NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer,
    ULONG EaLength) {
    return OpenGuestFile("NtCreateFile", FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, CreateDisposition, CreateOptions);
}

NTSTATUS h_ZwOpenFile(
    PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions) {
    return OpenGuestFile("ZwOpenFile", FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, 1 /* FILE_OPEN */, OpenOptions);
}

// Turns the ByteOffset of a read or write into a file offset; null means the current position.
static const int64_t* ResolveOffset(HANDLE FileHandle, PLARGE_INTEGER ByteOffset, int64_t& Offset) {
    auto Host = UcPtr(ByteOffset);
    if (!Host || Host->QuadPart == -2) return nullptr; // FILE_USE_FILE_POINTER_POSITION
    Offset = Host->QuadPart;
    if (Offset == -1 && !GetFileSizeEx(FileHandle, &Offset)) return nullptr; // FILE_WRITE_TO_END_OF_FILE
    return &Offset;
}

NTSTATUS h_NtReadFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key) {
    DWORD Read = 0;
    int64_t Offset = 0;
    auto OffsetPtr = ResolveOffset(FileHandle, ByteOffset, Offset);
    NTSTATUS Status = !IsFileHandle(FileHandle)                                        ? STATUS_INVALID_HANDLE
                      : !ReadFile(FileHandle, UcPtr(Buffer), Length, &Read, OffsetPtr) ? STATUS_INVALID_PARAMETER
                      : Read == 0 && Length != 0                                       ? STATUS_END_OF_FILE
                                                                                       : STATUS_SUCCESS;
    WriteIoStatus(IoStatusBlock, Status, Read);
    Logger::Log("{CYN}\tNtReadFile: handle=%p offset=%s len=%u -> %08x read=%u{RESET}\n", FileHandle,
        OffsetPtr ? std::to_string(Offset).c_str() : "current", Length, Status, Read);
    return Status;
}

NTSTATUS h_NtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key) {
    DWORD Written = 0;
    int64_t Offset = 0;
    auto OffsetPtr = ResolveOffset(FileHandle, ByteOffset, Offset);
    NTSTATUS Status = !IsFileHandle(FileHandle)                                            ? STATUS_INVALID_HANDLE
                      : !WriteFile(FileHandle, UcPtr(Buffer), Length, &Written, OffsetPtr) ? STATUS_ACCESS_DENIED
                                                                                           : STATUS_SUCCESS;
    WriteIoStatus(IoStatusBlock, Status, Written);
    Logger::Log("{CYN}\tNtWriteFile: handle=%p offset=%s len=%u -> %08x{RESET}\n", FileHandle, OffsetPtr ? std::to_string(Offset).c_str() : "current",
        Length, Status);
    return Status;
}

NTSTATUS h_ZwFlushBuffersFile(HANDLE FileHandle, PVOID IoStatusBlock) {
    NTSTATUS Status = IsFileHandle(FileHandle) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
    WriteIoStatus(IoStatusBlock, Status, 0);
    return Status;
}

NTSTATUS h_ZwSetInformationFile(
    HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass) {
    auto HostInfo = (uint8_t*)UcPtr(FileInformation);
    int64_t Value = 0;
    if (HostInfo) memcpy(&Value, HostInfo, std::min<size_t>(Length, sizeof(Value)));

    NTSTATUS Status = STATUS_SUCCESS;
    if (!IsFileHandle(FileHandle)) {
        Status = STATUS_INVALID_HANDLE;
    } else {
        switch ((int)FileInformationClass) {
        case 13: // FileDispositionInformation
        case 64: // FileDispositionInformationEx
            VirtualFs::SetDeleteOnClose(FileHandle, Value & 1);
            break;
        case 14: // FilePositionInformation
            if (!SetFilePosition(FileHandle, Value)) Status = STATUS_INVALID_PARAMETER;
            break;
        case 20: // FileEndOfFileInformation
            if (!SetFileLength(FileHandle, Value)) Status = STATUS_ACCESS_DENIED;
            break;
        default: Gaps::Report(Gaps::Kind::Ignored, Gaps::Text("ZwSetInformationFile class %d", (int)FileInformationClass));
        }
    }
    WriteIoStatus(IoStatusBlock, Status, 0);
    return Status;
}

NTSTATUS h_ZwDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, ULONG IoControlCode,
    PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength) {
    WriteIoStatus(IoStatusBlock, STATUS_SUCCESS, 0);
    Gaps::Report(Gaps::Kind::Unimplemented, "ZwDeviceIoControlFile",
        Gaps::Text("handle=%p ioctl=0x%x in=%u out=%u, reporting success", FileHandle, IoControlCode, InputBufferLength, OutputBufferLength));
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwClose(HANDLE Handle) {
    Logger::Log("{CYN}\tZwClose: handle=%p{RESET}\n", Handle);
    if (!Handle || VirtualFs::Close(Handle)) return STATUS_SUCCESS;
    if (VirtualReg::IsHandle(Handle)) {
        VirtualReg::CloseKeyHandle(Handle);
    } else if (SectionHandleManager::IsSectionHandle(Handle)) {
        SectionHandleManager::FreeHandle(Handle);
    } else if (!HandleManager::GetHandle((uintptr_t)Handle)) {
        // Thread handles are host handles. Objects in guest memory are not in the host's
        // table, so this does nothing for them.
        CloseHandle(Handle);
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, PVOID FileInformation,
    ULONG Length, uint32_t FileInformationClass, BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName, BOOLEAN RestartScan) {
    NTSTATUS Status = IsDirectoryHandle(FileHandle) ? STATUS_NO_MORE_FILES : STATUS_INVALID_HANDLE;
    WriteIoStatus(IoStatusBlock, Status, 0);
    Gaps::Report(Gaps::Kind::Unimplemented, "NtQueryDirectoryFile",
        Gaps::Text("handle=%p class=%u filter=%ls -> %08x", FileHandle, FileInformationClass, ReadUnicodeString(FileName).c_str(), Status));
    return Status;
}
