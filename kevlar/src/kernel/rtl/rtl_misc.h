#pragma once
// Run-time library functions: versions, times, GUIDs, images, unwinding and raising exceptions.
#include "kernel/handlers.h"

uint64_t h_RtlRandomEx(PULONG Seed);
NTSTATUS h_RtlGetVersion(RTL_OSVERSIONINFOW* LpVersionInformation);
void h_RtlTimeToTimeFields(PLARGE_INTEGER Time, PTIME_FIELDS TimeFields);
PIMAGE_NT_HEADERS h_RtlImageNtHeader(PVOID ImageBase);
PRUNTIME_FUNCTION h_RtlLookupFunctionEntry(uint64_t ControlPc, uint64_t* ImageBase, PVOID HistoryTable);
PVOID h_RtlVirtualUnwind(DWORD HandlerType, uint64_t ImageBase, uint64_t ControlPc, PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord,
    PVOID* HandlerData, uint64_t* EstablisherFrame, PVOID ContextPointers);
void h_RtlCaptureContext(PCONTEXT ContextRecord);
void h_ExRaiseStatus(NTSTATUS Status);
void h_ExRaiseAccessViolation();
void h_ExRaiseDatatypeMisalignment();
BOOLEAN h_RtlTimeFieldsToTime(PTIME_FIELDS TimeFields, PLARGE_INTEGER Time);
NTSTATUS h_RtlGUIDFromString(PUNICODE_STRING GuidString, GUID* Guid);
NTSTATUS h_RtlStringFromGUID(GUID* Guid, PUNICODE_STRING GuidString);
ULONG h_RtlWalkFrameChain(PVOID* Callers, ULONG Count, ULONG Flags);
PVOID h_RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage);

std::string FormatGuid(const GUID& Guid); // "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}"
