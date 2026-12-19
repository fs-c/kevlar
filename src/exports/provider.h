#pragma once
// Host implementations of kernel exports, by name.
#include <cstddef>
#include <cstdint>
#include <string>
#include <type_traits>

#include "win32/win32.h"

namespace Provider {

// What a handler takes and returns, as far as it can be told from its C++ type.
struct Signature {
    enum class Result : uint8_t { Unknown, None, Status, Boolean, Pointer, Value };
    int Arity = -1; // -1: unknown
    bool Variadic = false;
    Result Returns = Result::Unknown;
};

struct Function {
    PVOID Handler = nullptr;
    Signature Info;
};

void AddFunction(const char* Name, PVOID Handler, Signature Info = {});

template <typename R> constexpr Signature::Result ResultOf() {
    using Result = Signature::Result;
    if constexpr (std::is_void_v<R>) return Result::None;
    else if constexpr (std::is_same_v<R, NTSTATUS>) return Result::Status;
    else if constexpr (std::is_same_v<R, BOOLEAN>) return Result::Boolean;
    else if constexpr (std::is_pointer_v<R>) return Result::Pointer;
    else return Result::Value;
}

template <typename R, typename... A> void AddFuncImpl(const char* Name, R (*Handler)(A...)) {
    AddFunction(Name, (PVOID)Handler, { (int)sizeof...(A), false, ResultOf<R>() });
}
template <typename R, typename... A> void AddFuncImpl(const char* Name, R (*Handler)(A..., ...)) {
    AddFunction(Name, (PVOID)Handler, { (int)sizeof...(A), true, ResultOf<R>() });
}

// Copies a data export to guest memory. Requires an initialized engine.
bool AddDataImpl(const char* Name, const void* Value, size_t Size);

PVOID FindFunction(const std::string& Name);               // null if there is no handler
const Function* FindFunctionInfo(const std::string& Name); // stays valid
// Guest address of a data export, 0 if there is none.
uint64_t FindData(const std::string& Name, size_t* Size = nullptr);
void SetDataAddress(const std::string& Name, uint64_t Address); // it moved

// Handler for imports that have none: logs and returns 0.
uint64_t UnimplementedStub();

}
