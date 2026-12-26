#pragma once
// Kernel functions about the current thread, processor, IRQL and time.
#include "kernel/ke/ke_apc.h"
#include "kernel/handlers.h"

PVOID h_KeGetCurrentThread(); // also PsGetCurrentThread
BOOLEAN h_KeAreAllApcsDisabled();
BOOLEAN h_KeAreApcsDisabled();
ULONG h_KeQueryTimeIncrement();
NTSTATUS h_KeDelayExecutionThread(char WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Interval);
ULONG_PTR h_KeIpiGenericCall(PVOID BroadcastFunction, ULONG_PTR Context);
uint64_t h_KeGetCurrentIrql();
uint64_t h_KeRaiseIrqlToDpcLevel();
void h_KfRaiseIrql(UCHAR NewIrql);
void h_KeLowerIrql(UCHAR NewIrql);
void h_KfLowerIrql(UCHAR NewIrql);
LARGE_INTEGER h_KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency);
void h_KeStackAttachProcess(void* Process, void* ApcState);
void h_KeUnstackDetachProcess(void* ApcState);
void h_KeAttachProcess(void* Process);
void h_KeDetachProcess();
BOOLEAN h_KeIsAttachedProcess();
BOOLEAN h_KeTestAlertThread(uint8_t AlertMode);
BOOLEAN h_KeAlertThread(void* Thread, uint8_t AlertMode);
uint64_t h_KeQueryActiveProcessorCountEx(uint16_t GroupNumber);
void h_KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime);
