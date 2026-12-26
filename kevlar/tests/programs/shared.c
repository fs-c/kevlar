// DLLs of the test programs, shared.dll and, with LATER, later.dll. Every process has its own Value.
#include "win32.h"

static volatile DWORD Value;
static volatile DWORD* const Pointer = &Value; // relocated

__declspec(dllexport) void SetValue(DWORD value) { *Pointer = value; }
#ifdef LATER
__declspec(dllexport) DWORD LaterValue(void) { return Value * 1000; }
#else
__declspec(dllexport) DWORD GetValue(void) { return Value; }
__declspec(dllexport) DWORD ProcessOfDll(void) { return GetCurrentProcessId(); } // DLLs import, too
#endif

int start(void* module, DWORD reason, void* reserved) { return 1; }
