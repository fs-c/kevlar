#pragma once
// Registry access (Zw*Key), on the virtual registry.
#include "kernel/handlers.h"

NTSTATUS h_ZwOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes);
NTSTATUS h_ZwFlushKey(HANDLE KeyHandle);
NTSTATUS h_ZwSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize);
NTSTATUS h_ZwDeleteKey(HANDLE KeyHandle);
NTSTATUS h_ZwEnumerateKey(HANDLE KeyHandle, ULONG Index, uint32_t KeyInformationClass, PVOID KeyInformation, ULONG Length, PULONG ResultLength);
NTSTATUS h_ZwEnumerateValueKey(
    HANDLE KeyHandle, ULONG Index, uint32_t KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, PULONG ResultLength);
NTSTATUS h_ZwDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName);
NTSTATUS h_ZwQueryMultipleValueKey(HANDLE KeyHandle, PVOID ValueEntries, ULONG EntryCount, PVOID Buffer, PULONG BufferLength, PULONG RequiredLength);
NTSTATUS h_ZwNotifyChangeKey(HANDLE KeyHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext, PVOID IoStatusBlock, ULONG CompletionFilter,
    BOOLEAN WatchTree, PVOID Buffer, ULONG BufferSize, BOOLEAN Asynchronous);
NTSTATUS h_ZwCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG TitleIndex, PUNICODE_STRING Class,
    ULONG CreateOptions, PULONG Disposition);
NTSTATUS h_ZwOpenKeyEx(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG OpenOptions);
NTSTATUS h_ZwQueryKey(HANDLE KeyHandle, uint32_t KeyInformationClass, PVOID KeyInformation, ULONG Length, PULONG ResultLength);
NTSTATUS h_ZwQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
    PVOID KeyValueInformation, ULONG Length, PULONG ResultLength);
