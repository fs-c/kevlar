#pragma once
// Sections whose views show the same memory: those of programs, and those that drivers give a
// name, so that programs and drivers can open each other's. Other sections of drivers are in
// kernel/nt/nt_memory.cpp.
#include "kernel/handlers.h"

#include <cstdint>
#include <memory>
#include <string>

namespace SharedSections {

struct Section {
    std::wstring Name; // empty if it has none
    std::wstring File; // the DOS path of the mapped file; empty: only memory
    uint8_t* Host = nullptr;
    uint64_t Size = 0;     // whole pages
    uint64_t FileSize = 0; // what of it belongs to the file
    bool Image = false, Writable = false;

    ~Section();
};

struct Request {
    std::wstring Name;
    HANDLE File = nullptr;
    std::wstring ImagePath; // a host file to map as an image instead
    uint64_t Size = 0;      // 0: the file's
    uint32_t Protection = PAGE_READWRITE, Attributes = 0;
};
constexpr NTSTATUS kNameExists = 0x40000000; // a success: Out is the one that has the name

NTSTATUS Create(const Request& Request, std::shared_ptr<Section>& Out);
std::shared_ptr<Section> Find(const std::wstring& Name); // as long as it has handles or views

// Views belong to the process that the calling host thread is in; if that runs no program, they
// are at kernel addresses. An address of 0 is chosen; a size of 0 is the rest.
NTSTATUS Map(const std::shared_ptr<Section>& Section, uint64_t& Address, uint64_t Offset, uint64_t& Size, uint32_t Protection);
bool Unmap(uint64_t Address); // of a view, or in it; false if there is none
bool Flush(uint64_t Address); // writes a view's changes to its file, which unmapping does too
bool IsView(uint64_t Base);
void ProcessEnded(uint64_t Pid);

}
