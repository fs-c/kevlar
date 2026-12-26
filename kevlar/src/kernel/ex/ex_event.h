#pragma once
// Events that have handles and names. Drivers and programs share them: a name stands for the same event in both.
#include "kernel/handlers.h"

// The KEVENT for an event of the host: always the same one, however many handles there are to the event.
// 0 if the handle is not one to an event.
uint64_t EventObjectOf(HANDLE Handle);
