#pragma once
// Host implementations of kernel exports, by name.
#include <cstddef>
#include <cstdint>
#include <string>

#include "win32/win32.h"

namespace Provider {

void AddFuncImpl(const char* name, PVOID function);
template <typename F> void AddFuncImpl(const char* name, F* function) { AddFuncImpl(name, (PVOID)function); }

// Copies a data export to guest memory. Requires an initialized engine.
bool AddDataImpl(const char* name, const void* data, size_t size);

PVOID FindFunction(const std::string& name);  // null if there is no handler
// Guest address of a data export, 0 if there is none.
uint64_t FindData(const std::string& name, size_t* size = nullptr);
void SetDataAddress(const std::string& name, uint64_t address); // it moved

// Handler for imports that have none: logs and returns 0.
uint64_t unimplemented_stub();

}
