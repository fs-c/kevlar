#pragma once
// Executive functions without a better place: callback objects, time zones and firmware.
#include "kernel/handlers.h"

typedef struct CallbackObject {
    ULONG Signature;
    KSPIN_LOCK Lock;
    LIST_ENTRY RegisteredCallbacks;
    BOOLEAN AllowMultipleCallbacks;
    UCHAR Reserved[3];
} CallbackObject;
