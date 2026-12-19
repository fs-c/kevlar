// Fails to load.
#include "ddk.h"

NTSTATUS DriverEntry(PVOID driver, UNICODE_STRING* registryPath) { return STATUS_ACCESS_DENIED; }
