#pragma once
// Pipes between programs: named ones and those of CreatePipe. Both ends are here, so what one
// process writes, another one reads. A pipe can also have a client that only exists on the
// command line, and sends --pipe-message.
#include <cstdint>
#include <memory>
#include <string>

struct Overlapped;

namespace Pipes {

struct Instance; // of a pipe: a connection between a server and one client at a time

struct End {
    std::shared_ptr<Instance> Pipe;
    int Side = 0;            // 0: the server
    bool Overlapped = false; // opened with FILE_FLAG_OVERLAPPED: requests with an OVERLAPPED do not wait
};

bool IsPath(const std::wstring& Path); // \\.\pipe\NAME
std::wstring NameOf(const End& End);   // NAME in lower case; empty for those of CreatePipe

// ReadFile, WriteFile, and what CreateFile, CloseHandle and CancelIo do with a pipe.
void* Open(const std::wstring& Path, uint32_t Access, uint32_t Flags, bool Inherit);
int Read(End& End, void* Buffer, uint32_t Size, uint32_t* Read, Overlapped* Request);
int Write(End& End, const void* Buffer, uint32_t Size, uint32_t* Written, Overlapped* Request);
bool Cancel(End& End, Overlapped* Request); // null: all requests of the process. False if there is none
void Flush(End& End);
void Close(End& End);
void CancelAll(uint64_t Pid); // the process ends

void RegisterHandlers();

}
