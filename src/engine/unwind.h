#pragma once
// Stack unwinding for x64 Windows code, from the unwind data in PE images.
// https://learn.microsoft.com/cpp/build/exception-handling-x64
#include "win32/win32.h"

#include <cstdint>
#include <functional>
#include <optional>

namespace Unwind {

// Reads guest memory; false if it is not accessible.
using Reader = std::function<bool(uint64_t Address, void* Out, size_t Size)>;

struct Function {
    uint64_t ImageBase = 0;
    uint64_t EntryAddress = 0; // of the RUNTIME_FUNCTION
    RUNTIME_FUNCTION Entry = {};
};

// Makes an image known. Its exception directory is remembered, because drivers can wipe headers.
// Pid: the only process that has a program's image; 0 for drivers, and for DLLs, which are at the
// same address in every process.
void RegisterImage(const uint8_t* Image, uint64_t Size, uint64_t Base, uint64_t Pid = 0);
void ForgetImages(uint64_t Pid); // of a process that ended
bool IsInImage(uint64_t Address);
// The function that contains Pc. Nothing for leaf functions, which have no unwind data.
std::optional<Function> FindFunction(const Reader& Read, uint64_t Pc);

struct Frame {
    uint64_t Establisher = 0; // what language handlers identify the frame by
    uint64_t Handler = 0;     // language-specific handler, or 0
    uint64_t HandlerData = 0;
};

enum HandlerType : uint32_t { kNoHandler = 0, kExceptionHandler = 1, kTerminationHandler = 2 };

// Changes Context from the function at Pc to its caller. A handler is only reported if it is
// of the wanted type and Pc is neither in the prologue nor in an epilogue.
bool VirtualUnwind(const Reader& Read, const Function* Function, uint64_t Pc, uint32_t WantedHandler, CONTEXT& Context, Frame& Out);

}
