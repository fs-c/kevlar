#pragma once
// The kernel's own lists of callbacks. Drivers find them in the code of the functions that register callbacks, and read
// them to see who else has registered some.
#include "kernel/callbacks.h"

namespace CallbackLists {

void Initialize(); // once the system modules and the object types exist

// The registration's entry in its list, for Remove; 0 if there is no list for it.
uint64_t Add(const Callbacks::Registration& Registration);
void Remove(uint64_t Entry);

// The handle of ObRegisterCallbacks, which its entries refer to.
uint64_t CreateObjectHandle(uint16_t Count, uint64_t Context, const std::wstring& Altitude);

}
