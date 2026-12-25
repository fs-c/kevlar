#pragma once
// Host implementations of kernel exports, by name.
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <type_traits>

#include "win32/win32.h"

namespace Provider {

// What a handler takes and returns, as far as it can be told from its C++ type.
struct Signature {
    enum class Result : uint8_t { Unknown, None, Status, Boolean, Pointer, Value };
    // Of a parameter with less than 32 bits. The guest leaves anything in the bits above, but
    // compiled handlers count on a caller that extends them.
    enum class Narrow : uint8_t { No, Bool, Unsigned8, Signed8, Unsigned16, Signed16 };
    static constexpr int kMaxNarrow = 16; // parameters
    int Arity = -1;                       // -1: unknown
    bool Variadic = false;
    Result Returns = Result::Unknown;
    uint8_t ResultBytes = 8; // the rest of RAX is 0
    std::array<Narrow, kMaxNarrow> Parameters = {};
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

template <typename T> constexpr Signature::Narrow NarrowOf() {
    using Narrow = Signature::Narrow;
    if constexpr (std::is_same_v<T, bool>) return Narrow::Bool;
    else if constexpr (std::is_integral_v<T> && sizeof(T) == 1) return std::is_signed_v<T> ? Narrow::Signed8 : Narrow::Unsigned8;
    else if constexpr (std::is_integral_v<T> && sizeof(T) == 2) return std::is_signed_v<T> ? Narrow::Signed16 : Narrow::Unsigned16;
    else return Narrow::No;
}

template <typename R, typename... A> constexpr Signature SignatureOf(bool Variadic) {
    static_assert(sizeof...(A) <= Signature::kMaxNarrow);
    Signature Result{ .Arity = (int)sizeof...(A), .Variadic = Variadic, .Returns = ResultOf<R>(), .Parameters = { NarrowOf<A>()... } };
    if constexpr (std::is_void_v<R>) Result.ResultBytes = 0;
    else Result.ResultBytes = sizeof(R);
    return Result;
}

template <typename R, typename... A> void AddFuncImpl(const char* Name, R (*Handler)(A...)) {
    AddFunction(Name, (PVOID)Handler, SignatureOf<R, A...>(false));
}
template <typename R, typename... A> void AddFuncImpl(const char* Name, R (*Handler)(A..., ...)) {
    AddFunction(Name, (PVOID)Handler, SignatureOf<R, A...>(true));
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
