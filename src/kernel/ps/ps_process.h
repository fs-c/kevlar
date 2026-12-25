#pragma once
#include "nt/common.h"

// The EPROCESS of a process and the ETHREAD of a thread, created on first use; 0 if there is
// no such process or thread (any longer).
uint64_t GetProcessObject(uint64_t Pid);
uint64_t GetThreadObject(uint64_t Tid);
// The process that a handle names; 0 if it names none.
uint64_t ProcessIdFromHandle(HANDLE Handle);

NTSTATUS h_ZwOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, PVOID ObjectAttributes, PVOID ClientId);
PVOID h_PsGetThreadTeb(_ETHREAD* Thread);
PVOID h_PsGetCurrentThreadTeb();
PVOID h_PsGetProcessWow64Process(_EPROCESS* Process);
_PEB* h_PsGetProcessPeb(_EPROCESS* Process);
HANDLE h_PsGetProcessInheritedFromUniqueProcessId(_EPROCESS* Process);
LONGLONG h_PsGetProcessCreateTimeQuadPart(_EPROCESS* Process);
NTSTATUS h_PsLookupProcessByProcessId(HANDLE ProcessId, _EPROCESS** Process);
HANDLE h_PsGetProcessId(_EPROCESS* Process);
_EPROCESS* h_PsGetCurrentProcess();
_EPROCESS* h_PsGetCurrentThreadProcess();
HANDLE h_PsGetCurrentThreadId();
HANDLE h_PsGetCurrentThreadProcessId();
bool h_PsIsProtectedProcess(_EPROCESS* Process);
PACCESS_TOKEN h_PsReferencePrimaryToken(_EPROCESS* Process);
NTSTATUS h_PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine);
NTSTATUS h_PsSetCreateProcessNotifyRoutine(void* NotifyRoutine, BOOLEAN Remove);
NTSTATUS h_PsSetCreateProcessNotifyRoutineEx(void* NotifyRoutine, BOOLEAN Remove);
NTSTATUS h_PsSetCreateThreadNotifyRoutineEx(uint32_t NotifyType, PVOID NotifyInformation);
NTSTATUS h_PsRemoveCreateThreadNotifyRoutine(void* NotifyRoutine);
NTSTATUS h_PsCreateSystemThread(PHANDLE ThreadHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, HANDLE ProcessHandle, void* ClientId,
    void* StartRoutine, PVOID StartContext);
NTSTATUS h_PsTerminateSystemThread(NTSTATUS Exitstatus);
NTSTATUS h_PsSetCreateThreadNotifyRoutine(PVOID NotifyRoutine);
NTSTATUS h_PsSetLoadImageNotifyRoutine(PVOID NotifyRoutine);
NTSTATUS h_PsLookupThreadByThreadId(HANDLE ThreadId, PVOID* Thread);
HANDLE h_PsGetThreadId(_ETHREAD* Thread);
HANDLE h_PsGetThreadProcessId(_ETHREAD* Thread);
HANDLE h_PsGetThreadProcess(_ETHREAD* Thread);
char* h_PsGetProcessImageFileName(_EPROCESS* Process);
BOOLEAN h_PsIsSystemThread(_ETHREAD* Thread);
NTSTATUS h_PsAcquireProcessExitSynchronization(_EPROCESS* Process);
void h_PsReleaseProcessExitSynchronization(_EPROCESS* Process);
NTSTATUS h_PsSetCreateProcessNotifyRoutineEx2(uint32_t NotifyType, PVOID NotifyInformation, BOOLEAN Remove);
NTSTATUS h_PsSuspendProcess(void* Process);
NTSTATUS h_PsResumeProcess(void* Process);
void* h_PsGetProcessSectionBaseAddress(void* Process);
NTSTATUS h_PsGetProcessExitStatus(void* Process);
void* h_PsGetProcessWin32Process(void* Process);
ULONG h_PsGetProcessSessionId(void* Process);
PVOID h_PsReferenceSiloContext(PVOID Object);
NTSTATUS h_PsGetContextThread(PVOID Thread, PCONTEXT Context, uint8_t PreviousMode);
NTSTATUS h_ZwQueryInformationThread(HANDLE ThreadHandle, ULONG InfoClass, PVOID Info, ULONG Length, PULONG ReturnLength);
NTSTATUS h_ZwOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, PVOID ObjectAttributes, PVOID ClientId);
NTSTATUS h_ZwSuspendThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount);
NTSTATUS h_ZwResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount);
NTSTATUS h_ZwTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus);
