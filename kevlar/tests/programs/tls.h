// Static thread variables, __declspec(thread), without the C runtime that has this otherwise: the linker takes _tls_used for the
// directory of the image. Before including it, define OnTls, which is called when threads and the process start and end.
#pragma once
#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
#pragma section(".CRT$XLB", read)
DWORD _tls_index = 0;
static __declspec(allocate(".tls")) char firstVariable = 0;
static __declspec(allocate(".tls$ZZZ")) char lastVariable = 0;
static __declspec(allocate(".CRT$XLB")) void (*const callbacks[])(void*, DWORD, void*) = { OnTls, 0 };
const struct {
    const void *Start, *End;
    DWORD* Index;
    const void* Callbacks;
    DWORD ZeroFill, Characteristics;
} _tls_used = { &firstVariable, &lastVariable, &_tls_index, callbacks, 0, 0 };
