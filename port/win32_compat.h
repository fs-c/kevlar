#pragma once
#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cstdio>
#include <cstdarg>
#include <string>
#include <vector>
#include <algorithm>
#include <immintrin.h>

#define KEVLAR_FAKE_GAME_PID 0x1000ULL
#define KEVLAR_FAKE_GAME_TID 0x1008ULL
#define KEVLAR_FAKE_SERVICE_PID 0x1004ULL

// ---- calling conventions / MSVC keywords ----
#ifndef __forceinline
#define __forceinline inline __attribute__((always_inline))
#endif
#ifndef FORCEINLINE
#define FORCEINLINE inline
#endif
#ifndef WINAPI
#define WINAPI
#endif
#ifndef NTAPI
#define NTAPI
#endif
#ifndef APIENTRY
#define APIENTRY
#endif
#ifndef CALLBACK
#define CALLBACK
#endif
#ifndef __stdcall
#define __stdcall
#endif
#ifndef __fastcall
#define __fastcall
#endif
#ifndef __cdecl
#define __cdecl
#endif
#ifndef __declspec
#define __declspec(x)
#endif
#ifndef DECLSPEC_ALIGN
#define DECLSPEC_ALIGN(x) __attribute__((aligned(x)))
#endif
#ifndef IN
#define IN
#define OUT
#endif
#ifndef _Out_
#define _Out_
#define _In_
#define _In_opt_
#define _Out_opt_
#define _Inout_
#define _Inout_opt_
#define _Ret_maybenull_
#define _Printf_format_string_
#endif
#ifndef TRUE
#define TRUE 1
#define FALSE 0
#endif
#ifndef __try
#define __try try
#endif
#ifndef __except
#define __except(x) catch(...)
#endif
static inline unsigned long GetExceptionCode(void) { return 0; }

// ---- basic types ----
typedef int BOOL;
typedef unsigned char BOOLEAN;
typedef unsigned char BYTE, UCHAR;
typedef char CHAR, SCHAR, CCHAR;
typedef short SHORT;
typedef unsigned short USHORT, WORD;
typedef int INT;
typedef unsigned int UINT, ULONG, DWORD;
typedef int LONG;
typedef unsigned long long ULONG64, DWORD64, QWORD, ULONGLONG, UINT64, QWORD_PTR;
typedef long long LONGLONG, INT64, LONG64;
typedef size_t SIZE_T;
typedef long long LONG_PTR;
typedef unsigned long long ULONG_PTR, UINT_PTR, DWORD_PTR;
typedef void VOID;
typedef void *PVOID, *LPVOID;
typedef const void *LPCVOID, *PCVOID;
typedef void *HANDLE, *HINSTANCE, *HMODULE, *HLOCAL, *HGLOBAL;
typedef char *LPSTR, *PSTR, *PCHAR;
typedef const char *LPCSTR, *PCSTR;
typedef wchar_t WCHAR;
typedef WCHAR *PWSTR, *LPWSTR, *PWCH;
typedef const WCHAR *PCWSTR, *LPCWSTR, *PCWCH;
typedef BYTE *PBYTE, *PUCHAR, *LPBYTE;
typedef WORD *PWORD, *PUSHORT;
typedef DWORD *PDWORD, *PULONG;
typedef INT* PINT;
typedef LONG* PLONG;
typedef ULONGLONG *PULONGLONG, *PULONG64, *PUINT64;
typedef LONGLONG* PLONGLONG;
typedef SIZE_T* PSIZE_T;
typedef ULONG_PTR* PULONG_PTR;
typedef HANDLE* PHANDLE;
typedef void** PVOID_PTR;
typedef LONG NTSTATUS;
typedef LONG HRESULT;
typedef ULONG ACCESS_MASK;
typedef UCHAR KIRQL;
typedef ULONG_PTR KAFFINITY;
typedef DWORD LCID;
typedef DWORD COLORREF;
typedef USHORT ATOM;
typedef USHORT LANGID;
typedef LONG_PTR LPARAM, WPARAM, LRESULT;
typedef unsigned long long DWORD64_PTR;
typedef int errno_t;
typedef size_t rsize_t;
typedef wchar_t* BSTR;

// ---- Win32 structs not in ntoskrnl_struct.h ----
typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY* Flink;
    struct _LIST_ENTRY* Blink;
} LIST_ENTRY, *PLIST_ENTRY;

typedef struct _SINGLE_LIST_ENTRY {
    struct _SINGLE_LIST_ENTRY* Next;
} SINGLE_LIST_ENTRY, *PSINGLE_LIST_ENTRY;

typedef union _LARGE_INTEGER {
    struct { ULONG LowPart; LONG HighPart; };
    struct { ULONG LowPart; LONG HighPart; } u;
    LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef union _ULARGE_INTEGER {
    struct { ULONG LowPart; ULONG HighPart; };
    struct { ULONG LowPart; ULONG HighPart; } u;
    ULONGLONG QuadPart;
} ULARGE_INTEGER, *PULARGE_INTEGER;

typedef struct _GUID {
    ULONG Data1;
    USHORT Data2;
    USHORT Data3;
    UCHAR Data4[8];
} GUID, *PGUID;

typedef struct _EXCEPTION_REGISTRATION_RECORD {
    struct _EXCEPTION_REGISTRATION_RECORD* Next;
    PVOID Handler;
} EXCEPTION_REGISTRATION_RECORD, *PEXCEPTION_REGISTRATION_RECORD;

typedef struct _NT_TIB {
    struct _EXCEPTION_REGISTRATION_RECORD* ExceptionList;
    PVOID StackBase;
    PVOID StackLimit;
    PVOID SubSystemTib;
    union { PVOID FiberData; DWORD Version; };
    PVOID ArbitraryUserPointer;
    struct _NT_TIB* Self;
} NT_TIB, *PNT_TIB;

typedef struct _M128A {
    ULONGLONG Low;
    LONGLONG High;
} M128A, *PM128A;

typedef struct _XMM_SAVE_AREA32 {
    USHORT ControlWord;
    USHORT StatusWord;
    UCHAR TagWord;
    UCHAR Reserved1;
    USHORT ErrorOpcode;
    ULONG ErrorOffset;
    USHORT ErrorSelector;
    USHORT Reserved2;
    ULONG DataOffset;
    USHORT DataSelector;
    USHORT Reserved3;
    ULONG MxCsr;
    ULONG MxCsr_Mask;
    M128A FloatRegisters[8];
    M128A XmmRegisters[16];
    UCHAR Reserved4[96];
} XMM_SAVE_AREA32, *PXMM_SAVE_AREA32;

typedef struct DECLSPEC_ALIGN(16) _CONTEXT {
    ULONG64 P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
    DWORD ContextFlags;
    DWORD MxCsr;
    WORD SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    DWORD EFlags;
    ULONG64 Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
    ULONG64 Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;
    ULONG64 R8, R9, R10, R11, R12, R13, R14, R15;
    ULONG64 Rip;
    union {
        XMM_SAVE_AREA32 FltSave;
        struct {
            M128A Header[2];
            M128A Legacy[8];
            M128A Xmm0, Xmm1, Xmm2, Xmm3, Xmm4, Xmm5, Xmm6, Xmm7;
            M128A Xmm8, Xmm9, Xmm10, Xmm11, Xmm12, Xmm13, Xmm14, Xmm15;
        };
    };
    M128A VectorRegister[26];
    ULONG64 VectorControl;
    ULONG64 DebugControl;
    ULONG64 LastBranchToRip;
    ULONG64 LastBranchFromRip;
    ULONG64 LastExceptionToRip;
    ULONG64 LastExceptionFromRip;
} CONTEXT, *PCONTEXT;

#define CONTEXT_AMD64 0x00100000
#define CONTEXT_CONTROL (CONTEXT_AMD64 | 0x1L)
#define CONTEXT_INTEGER (CONTEXT_AMD64 | 0x2L)
#define CONTEXT_SEGMENTS (CONTEXT_AMD64 | 0x4L)
#define CONTEXT_FLOATING_POINT (CONTEXT_AMD64 | 0x8L)
#define CONTEXT_DEBUG_REGISTERS (CONTEXT_AMD64 | 0x10L)
#define CONTEXT_FULL (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)

typedef struct _EXCEPTION_RECORD {
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    struct _EXCEPTION_RECORD* ExceptionRecord;
    PVOID ExceptionAddress;
    DWORD NumberParameters;
    DWORD __unusedAlignment;
    ULONG_PTR ExceptionInformation[15];
} EXCEPTION_RECORD, *PEXCEPTION_RECORD;

typedef struct _EXCEPTION_POINTERS {
    PEXCEPTION_RECORD ExceptionRecord;
    PCONTEXT ContextRecord;
} EXCEPTION_POINTERS, *PEXCEPTION_POINTERS;

typedef struct _SYSTEMTIME {
    WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds;
} SYSTEMTIME, *PSYSTEMTIME;

typedef struct _FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME, *PFILETIME;

typedef struct _TIME_ZONE_INFORMATION {
    LONG Bias;
    WCHAR StandardName[32];
    SYSTEMTIME StandardDate;
    LONG StandardBias;
    WCHAR DaylightName[32];
    SYSTEMTIME DaylightDate;
    LONG DaylightBias;
} TIME_ZONE_INFORMATION, *PTIME_ZONE_INFORMATION;

typedef struct _SYSTEM_INFO {
    union { DWORD dwOemId; struct { WORD wProcessorArchitecture; WORD wReserved; }; };
    DWORD dwPageSize;
    LPVOID lpMinimumApplicationAddress;
    LPVOID lpMaximumApplicationAddress;
    DWORD_PTR dwActiveProcessorMask;
    DWORD dwNumberOfProcessors;
    DWORD dwProcessorType;
    DWORD dwAllocationGranularity;
    WORD wProcessorLevel;
    WORD wProcessorRevision;
} SYSTEM_INFO, *LPSYSTEM_INFO;

typedef struct _MEMORY_BASIC_INFORMATION {
    PVOID BaseAddress;
    PVOID AllocationBase;
    DWORD AllocationProtect;
    WORD PartitionId;
    SIZE_T RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
} MEMORY_BASIC_INFORMATION, *PMEMORY_BASIC_INFORMATION;

typedef struct _COORD { SHORT X; SHORT Y; } COORD, *PCOORD;
typedef struct _SMALL_RECT { SHORT Left; SHORT Top; SHORT Right; SHORT Bottom; } SMALL_RECT, *PSMALL_RECT;
typedef struct _CONSOLE_SCREEN_BUFFER_INFO {
    COORD dwSize;
    COORD dwCursorPosition;
    WORD wAttributes;
    SMALL_RECT srWindow;
    COORD dwMaximumWindowSize;
} CONSOLE_SCREEN_BUFFER_INFO, *PCONSOLE_SCREEN_BUFFER_INFO;

typedef struct _WIN32_FILE_ATTRIBUTE_DATA {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
} WIN32_FILE_ATTRIBUTE_DATA, *LPWIN32_FILE_ATTRIBUTE_DATA;

typedef struct _RTL_OSVERSIONINFOW {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} RTL_OSVERSIONINFOW, *PRTL_OSVERSIONINFOW;

typedef struct _RTL_OSVERSIONINFOEXW {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
    USHORT wServicePackMajor;
    USHORT wServicePackMinor;
    USHORT wSuiteMask;
    UCHAR wProductType;
    UCHAR wReserved;
} RTL_OSVERSIONINFOEXW, *PRTL_OSVERSIONINFOEXW;

typedef struct _SECURITY_ATTRIBUTES {
    DWORD nLength;
    LPVOID lpSecurityDescriptor;
    BOOL bInheritHandle;
} SECURITY_ATTRIBUTES, *PSECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES;

typedef struct _PROCESS_INFORMATION {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD dwProcessId;
    DWORD dwThreadId;
} PROCESS_INFORMATION, *PPROCESS_INFORMATION;

typedef struct _STARTUPINFOW {
    DWORD cb;
    LPWSTR lpReserved;
    LPWSTR lpDesktop;
    LPWSTR lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2;
    LPBYTE lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW, *LPSTARTUPINFOW;

// forward declarations used by ntoskrnl_struct.h
struct _PEB;
struct _XSAVE_FORMAT;
struct _KSCHEDULING_GROUP;
struct _KUMS_CONTEXT_HEADER;
struct _PO_PROCESS_ENERGY_CONTEXT;
union _KGDTENTRY64;
struct _KTSS64;
struct _KSPIN_LOCK_QUEUE;
union _KIDTENTRY64;
struct _KLOCK_ENTRY;
struct _KWAIT_BLOCK;
struct _KAPC;
struct _KDPC;
struct _KTIMER;
struct _KDEVICE_QUEUE_ENTRY;
struct _KDEVICE_QUEUE;
struct _DISPATCHER_HEADER;
struct _KEVENT;
struct _KPROCESS;
struct _KTHREAD;
struct _ETHREAD;
struct _EPROCESS;
struct _DRIVER_OBJECT;
struct _DEVICE_OBJECT;
struct _FILE_OBJECT;
struct _IRP;
struct _IO_STACK_LOCATION;
struct _MDL;
struct _OBJECT_TYPE;
struct _OBJECT_TYPE_INITIALIZER;
struct _EX_PUSH_LOCK;
struct _EX_RUNDOWN_REF;
struct _EX_FAST_REF;
struct _RTL_AVL_TREE;
struct _SE_AUDIT_PROCESS_CREATION_INFO;
struct _ALPC_PROCESS_CONTEXT;
struct _PS_PROTECTION;
struct _MMSUPPORT_FLAGS;
struct _MMSUPPORT_INSTANCE;
struct _MMSUPPORT_SHARED;
struct _MMSUPPORT_FULL;
union _PS_INTERLOCKED_TIMER_DELAY_VALUES;
struct _WNF_STATE_NAME;
struct _JOBOBJECT_WAKE_FILTER;
struct _PS_PROCESS_WAKE_INFORMATION;
struct _PS_DYNAMIC_ENFORCED_ADDRESS_RANGES;
struct _CLIENT_ID;
struct _KSEMAPHORE;
union _PS_CLIENT_SECURITY_CONTEXT;
struct _PS_PROPERTY_SET;
struct _RTL_BALANCED_NODE;
struct _KLOCK_ENTRY_LOCK_STATE;
struct _RTL_RB_TREE;
union _KLOCK_ENTRY_BOOST_BITMAP;
struct _FAST_MUTEX;
struct _KPCR;
struct _KPRCB;
struct _KDESCRIPTOR;
struct _KSPECIAL_REGISTERS;
struct _KPROCESSOR_STATE;
struct _OWNER_ENTRY;
struct _ERESOURCE;
struct _SYSTEM_MODULE_EX;
struct _LDR_DATA_TABLE_ENTRY;
struct _KLDR_DATA_TABLE_ENTRY;
struct _KGATE;
struct _KGUARDED_MUTEX;
struct _RTL_PROCESS_MODULE_INFORMATION;
struct _RTL_PROCESS_MODULES;
struct _UNICODE_STRING;
struct _OBJECT_ATTRIBUTES;
struct _IO_STATUS_BLOCK;
struct _TIME_FIELDS;
struct _FILE_NETWORK_OPEN_INFORMATION;
struct _STRING;
struct _PRIMITIVE_UNICODE_STRING;
struct _WAIT_CONTEXT_BLOCK;
struct _KAFFINITY_EX;
union _KEXECUTE_OPTIONS;
union _KSTACK_COUNT;
union _KWAIT_STATUS_REGISTER;
struct _RUNTIME_FUNCTION;

// ---- PE structures ----
#define IMAGE_DOS_SIGNATURE 0x5A4D
#define IMAGE_NT_SIGNATURE 0x00004550
#define IMAGE_FILE_MACHINE_AMD64 0x8664
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x20b
#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES 16
#define IMAGE_DIRECTORY_ENTRY_EXPORT 0
#define IMAGE_DIRECTORY_ENTRY_IMPORT 1
#define IMAGE_DIRECTORY_ENTRY_RESOURCE 2
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION 3
#define IMAGE_DIRECTORY_ENTRY_SECURITY 4
#define IMAGE_DIRECTORY_ENTRY_BASERELOC 5
#define IMAGE_DIRECTORY_ENTRY_DEBUG 6
#define IMAGE_DIRECTORY_ENTRY_TLS 9
#define IMAGE_DIRECTORY_ENTRY_IAT 12
#define IMAGE_SCN_CNT_CODE 0x00000020
#define IMAGE_SCN_MEM_EXECUTE 0x20000000
#define IMAGE_SCN_MEM_READ 0x40000000
#define IMAGE_SCN_MEM_WRITE 0x80000000
#define IMAGE_FILE_EXECUTABLE_IMAGE 0x0002
#define IMAGE_FILE_LARGE_ADDRESS_AWARE 0x0020
#define IMAGE_SUBSYSTEM_NATIVE 1
#define IMAGE_REL_BASED_ABSOLUTE 0
#define IMAGE_REL_BASED_HIGHLOW 3
#define IMAGE_REL_BASED_DIR64 10
#define IMAGE_DEBUG_TYPE_CODEVIEW 2
#define IMAGE_DEBUG_TYPE_MISC 4
#define IMAGE_ORDINAL_FLAG64 0x8000000000000000ULL
#define IMAGE_ORDINAL64(x) ((WORD)((x) & 0xFFFF))
#define IMAGE_SNAP_BY_ORDINAL64(x) (((x) & IMAGE_ORDINAL_FLAG64) != 0)

typedef struct _IMAGE_DOS_HEADER {
    WORD e_magic; WORD e_cblp; WORD e_cp; WORD e_crlc; WORD e_cparhdr; WORD e_minalloc;
    WORD e_maxalloc; WORD e_ss; WORD e_sp; WORD e_csum; WORD e_ip; WORD e_cs; WORD e_lfarlc;
    WORD e_ovno; WORD e_res[4]; WORD e_oemid; WORD e_oeminfo; WORD e_res2[10]; LONG e_lfanew;
} IMAGE_DOS_HEADER, *PIMAGE_DOS_HEADER;

typedef struct _IMAGE_FILE_HEADER {
    WORD Machine; WORD NumberOfSections; DWORD TimeDateStamp; DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols; WORD SizeOfOptionalHeader; WORD Characteristics;
} IMAGE_FILE_HEADER, *PIMAGE_FILE_HEADER;

typedef struct _IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress; DWORD Size;
} IMAGE_DATA_DIRECTORY, *PIMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_OPTIONAL_HEADER64 {
    WORD Magic; BYTE MajorLinkerVersion; BYTE MinorLinkerVersion; DWORD SizeOfCode;
    DWORD SizeOfInitializedData; DWORD SizeOfUninitializedData; DWORD AddressOfEntryPoint;
    DWORD BaseOfCode; ULONGLONG ImageBase; DWORD SectionAlignment; DWORD FileAlignment;
    WORD MajorOperatingSystemVersion; WORD MinorOperatingSystemVersion; WORD MajorImageVersion;
    WORD MinorImageVersion; WORD MajorSubsystemVersion; WORD MinorSubsystemVersion;
    DWORD Win32VersionValue; DWORD SizeOfImage; DWORD SizeOfHeaders; DWORD CheckSum;
    WORD Subsystem; WORD DllCharacteristics; ULONGLONG SizeOfStackReserve; ULONGLONG SizeOfStackCommit;
    ULONGLONG SizeOfHeapReserve; ULONGLONG SizeOfHeapCommit; DWORD LoaderFlags; DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER64, *PIMAGE_OPTIONAL_HEADER64;
typedef IMAGE_OPTIONAL_HEADER64 IMAGE_OPTIONAL_HEADER;
typedef PIMAGE_OPTIONAL_HEADER64 PIMAGE_OPTIONAL_HEADER;

typedef struct _IMAGE_NT_HEADERS64 {
    DWORD Signature; IMAGE_FILE_HEADER FileHeader; IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64, *PIMAGE_NT_HEADERS64;
typedef IMAGE_NT_HEADERS64 IMAGE_NT_HEADERS;
typedef PIMAGE_NT_HEADERS64 PIMAGE_NT_HEADERS;

typedef struct _IMAGE_SECTION_HEADER {
    BYTE Name[8];
    union { DWORD PhysicalAddress; DWORD VirtualSize; } Misc;
    DWORD VirtualAddress; DWORD SizeOfRawData; DWORD PointerToRawData; DWORD PointerToRelocations;
    DWORD PointerToLinenumbers; WORD NumberOfRelocations; WORD NumberOfLinenumbers; DWORD Characteristics;
} IMAGE_SECTION_HEADER, *PIMAGE_SECTION_HEADER;

#define IMAGE_FIRST_SECTION(nt) ((PIMAGE_SECTION_HEADER)((uintptr_t)(nt) + 4 + sizeof(IMAGE_FILE_HEADER) + ((PIMAGE_NT_HEADERS)(nt))->FileHeader.SizeOfOptionalHeader))

typedef struct _IMAGE_IMPORT_DESCRIPTOR {
    union { DWORD Characteristics; DWORD OriginalFirstThunk; };
    DWORD TimeDateStamp; DWORD ForwarderChain; DWORD Name; DWORD FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR, *PIMAGE_IMPORT_DESCRIPTOR;

typedef struct _IMAGE_THUNK_DATA64 {
    union { ULONGLONG ForwarderString; ULONGLONG Function; ULONGLONG Ordinal; ULONGLONG AddressOfData; } u1;
} IMAGE_THUNK_DATA64, *PIMAGE_THUNK_DATA64;
typedef IMAGE_THUNK_DATA64 IMAGE_THUNK_DATA;
typedef PIMAGE_THUNK_DATA64 PIMAGE_THUNK_DATA;
#define IMAGE_SNAP_BY_ORDINAL(x) (((x) & IMAGE_ORDINAL_FLAG64) != 0)
#define IMAGE_ORDINAL(x) ((WORD)((x) & 0xFFFF))

typedef struct _IMAGE_IMPORT_BY_NAME {
    WORD Hint; CHAR Name[1];
} IMAGE_IMPORT_BY_NAME, *PIMAGE_IMPORT_BY_NAME;

typedef struct _IMAGE_EXPORT_DIRECTORY {
    DWORD Characteristics; DWORD TimeDateStamp; WORD MajorVersion; WORD MinorVersion;
    DWORD Name; DWORD Base; DWORD NumberOfFunctions; DWORD NumberOfNames;
    DWORD AddressOfFunctions; DWORD AddressOfNames; DWORD AddressOfNameOrdinals;
} IMAGE_EXPORT_DIRECTORY, *PIMAGE_EXPORT_DIRECTORY;

typedef struct _IMAGE_BASE_RELOCATION {
    DWORD VirtualAddress; DWORD SizeOfBlock;
} IMAGE_BASE_RELOCATION, *PIMAGE_BASE_RELOCATION;

typedef struct _IMAGE_DEBUG_DIRECTORY {
    DWORD Characteristics; DWORD TimeDateStamp; WORD MajorVersion; WORD MinorVersion;
    DWORD Type; DWORD SizeOfData; DWORD AddressOfRawData; DWORD PointerToRawData;
} IMAGE_DEBUG_DIRECTORY, *PIMAGE_DEBUG_DIRECTORY;

typedef struct _CV_INFO_PDB70 {
    DWORD CvSignature; GUID Signature; DWORD Age; BYTE PdbFileName[1];
} CV_INFO_PDB70, *PCV_INFO_PDB70;

// ---- constants ----
#define MAX_PATH 260
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#define INVALID_FILE_ATTRIBUTES ((DWORD)-1)
#define INFINITE 0xFFFFFFFFu
#define WAIT_OBJECT_0 0u
#define WAIT_TIMEOUT 258u
#define WAIT_FAILED 0xFFFFFFFFu
#define WAIT_ABANDONED 0x80u
#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define STD_ERROR_HANDLE ((DWORD)-12)
#define STD_INPUT_HANDLE ((DWORD)-10)
#define GENERIC_READ 0x80000000u
#define GENERIC_WRITE 0x40000000u
#define GENERIC_EXECUTE 0x20000000u
#define GENERIC_ALL 0x10000000u
#define FILE_READ_DATA 0x0001u
#define FILE_WRITE_DATA 0x0002u
#define FILE_APPEND_DATA 0x0004u
#define FILE_READ_ATTRIBUTES 0x0080u
#define FILE_WRITE_ATTRIBUTES 0x0100u
#define DELETE 0x00010000u
#define READ_CONTROL 0x00020000u
#define WRITE_DAC 0x00040000u
#define WRITE_OWNER 0x00080000u
#define SYNCHRONIZE 0x00100000u
#define STANDARD_RIGHTS_REQUIRED 0x000F0000u
#define FILE_GENERIC_READ (STANDARD_RIGHTS_REQUIRED|FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE)
#define FILE_GENERIC_WRITE (STANDARD_RIGHTS_REQUIRED|FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_ATTRIBUTES|SYNCHRONIZE)
#define KEY_QUERY_VALUE 0x0001u
#define KEY_SET_VALUE 0x0002u
#define KEY_CREATE_SUB_KEY 0x0004u
#define KEY_ENUMERATE_SUB_KEYS 0x0008u
#define KEY_NOTIFY 0x0010u
#define KEY_CREATE_LINK 0x0020u
#define KEY_READ (STANDARD_RIGHTS_REQUIRED|KEY_QUERY_VALUE|KEY_ENUMERATE_SUB_KEYS|KEY_NOTIFY)
#define KEY_WRITE (STANDARD_RIGHTS_REQUIRED|KEY_SET_VALUE|KEY_CREATE_SUB_KEY)
#define FILE_SHARE_READ 0x00000001u
#define FILE_SHARE_WRITE 0x00000002u
#define FILE_SHARE_DELETE 0x00000004u
#define CREATE_NEW 1u
#define CREATE_ALWAYS 2u
#define OPEN_EXISTING 3u
#define OPEN_ALWAYS 4u
#define TRUNCATE_EXISTING 5u
#define FILE_ATTRIBUTE_READONLY 0x1u
#define FILE_ATTRIBUTE_HIDDEN 0x2u
#define FILE_ATTRIBUTE_SYSTEM 0x4u
#define FILE_ATTRIBUTE_DIRECTORY 0x10u
#define FILE_ATTRIBUTE_NORMAL 0x80u
#define FILE_ATTRIBUTE_TEMPORARY 0x100u
#define FILE_FLAG_BACKUP_SEMANTICS 0x02000000u
#define FILE_FLAG_OPEN_REPARSE_POINT 0x00200000u
#define FILE_USE_FILE_POINTER_POSITION 0xFFFFFFFEu
#define PAGE_NOACCESS 0x01u
#define PAGE_READONLY 0x02u
#define PAGE_READWRITE 0x04u
#define PAGE_WRITECOPY 0x08u
#define PAGE_EXECUTE 0x10u
#define PAGE_EXECUTE_READ 0x20u
#define PAGE_EXECUTE_READWRITE 0x40u
#define MEM_COMMIT 0x1000u
#define MEM_RESERVE 0x2000u
#define MEM_RELEASE 0x8000u
#define MEM_PRIVATE 0x20000u
#define MEM_IMAGE 0x1000000u
#define ERROR_ACCESS_DENIED 5u
#define ERROR_FILE_NOT_FOUND 2u
#define ERROR_PATH_NOT_FOUND 3u
#define ERROR_SUCCESS 0u
#define ERROR_ALREADY_EXISTS 183u
#define THREAD_QUERY_LIMITED_INFORMATION 0x0800u
#define THREAD_ALL_ACCESS 0x1F03FFu
#define THREAD_PRIORITY_HIGHEST 2
#define HIGH_PRIORITY_CLASS 0x80u
#define CP_ACP 0
#define CP_UTF8 65001
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004u
#define FOREGROUND_BLUE 0x0001
#define FOREGROUND_GREEN 0x0002
#define FOREGROUND_RED 0x0004
#define FOREGROUND_INTENSITY 0x0008
#define BACKGROUND_BLUE 0x0010
#define BACKGROUND_GREEN 0x0020
#define BACKGROUND_RED 0x0040
#define BACKGROUND_INTENSITY 0x0080
#define DONT_RESOLVE_DLL_REFERENCES 0x00000001u
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS 0x00000004u
#define EXCEPTION_EXECUTE_HANDLER 1
#define EXCEPTION_CONTINUE_SEARCH 0
#define EXCEPTION_CONTINUE_EXECUTION (-1)
#define EXCEPTION_ACCESS_VIOLATION 0xC0000005u
#define EXCEPTION_INVALID_HANDLE 0xC0000008u
#define _TRUNCATE ((size_t)-1)
#define _WRITE_ABORT_MSG 0x1
#define _MM_HINT_T0 3
#define MAX_COMPUTERNAME_LENGTH 15
#define UNICODE_NULL ((WCHAR)0)
#define FILE_DEVICE_UNKNOWN 0x22
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#define CTL_CODE(dev, func, method, access) (((dev)<<16)|((access)<<14)|((func)<<2)|(method))
#define STATUS_SUCCESS ((NTSTATUS)0)
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define RTL_NUMBER_OF(x) (sizeof(x)/sizeof((x)[0]))
#define NUMBER_OF_PROCESSORS() 4

// ---- wide / string helpers ----
#ifndef _TRUNCATE
#endif
int MultiByteToWideChar(unsigned int CodePage, DWORD dwFlags, const char* lpMultiByteStr, int cbMultiByte, wchar_t* lpWideCharStr, int cchWideChar);
int WideCharToMultiByte(unsigned int CodePage, DWORD dwFlags, const wchar_t* lpWideCharStr, int cchWideChar, char* lpMultiByteStr, int cbMultiByte, const char* lpDefaultChar, BOOL* lpUsedDefaultChar);
int GetACP(void);
int GetOEMCP(void);
size_t wcslen(const wchar_t* s);
wchar_t* wcscpy(wchar_t* d, const wchar_t* s);
wchar_t* wcsncpy(wchar_t* d, const wchar_t* s, size_t n);
wchar_t* wcscat(wchar_t* d, const wchar_t* s);
wchar_t* wcsncat(wchar_t* d, const wchar_t* s, size_t n);
int wcscmp(const wchar_t* a, const wchar_t* b);
int wcsncmp(const wchar_t* a, const wchar_t* b, size_t n);
wchar_t* wcschr(const wchar_t* s, wchar_t c);
wchar_t* wcsrchr(const wchar_t* s, wchar_t c);
wchar_t* wcsstr(const wchar_t* h, const wchar_t* n);
wchar_t* wmemcpy(wchar_t* d, const wchar_t* s, size_t n);
wchar_t* wmemmove(wchar_t* d, const wchar_t* s, size_t n);
int wmemcmp(const wchar_t* a, const wchar_t* b, size_t n);
wchar_t* wmemchr(const wchar_t* s, wchar_t c, size_t n);
size_t wcsnlen(const wchar_t* s, size_t n);
int _stricmp(const char* a, const char* b);
int _strnicmp(const char* a, const char* b, size_t n);
int _wcsicmp(const wchar_t* a, const wchar_t* b);
int _wcsnicmp(const wchar_t* a, const wchar_t* b, size_t n);
wchar_t* _wcslwr(wchar_t* s);
wchar_t* _wcsdup(const wchar_t* s);
int towupper(int c);
int towlower(int c);
extern "C" size_t wcstombs(char* dst, const wchar_t* src, size_t n);
extern "C" size_t mbstowcs(wchar_t* dst, const char* src, size_t n);
size_t wcstombs_s(size_t* ret, char* dst, size_t dstsz, const wchar_t* src, size_t n);
int sprintf_s(char* buf, size_t n, const char* fmt, ...);
int strcpy_s(char* dst, size_t n, const char* src);
int strcpy_s(char* dst, rsize_t n, const char* src);
int strncpy_s(char* dst, size_t n, const char* src, size_t count);
int wcscpy_s(wchar_t* dst, size_t n, const wchar_t* src);
int wcscat_s(wchar_t* dst, size_t n, const wchar_t* src);
int swprintf_s(wchar_t* buf, size_t n, const wchar_t* fmt, ...);
int vswprintf_s(wchar_t* buf, size_t n, const wchar_t* fmt, va_list ap);
int _vsnwprintf(wchar_t* buf, size_t n, const wchar_t* fmt, va_list ap);
int _snprintf(char* buf, size_t n, const char* fmt, ...);
int _stricmp(const char* a, const char* b);
wchar_t* lstrcpyW(wchar_t* d, const wchar_t* s);
int lstrlenW(const wchar_t* s);
int lstrcmpW(const wchar_t* a, const wchar_t* b);
int lstrcmpiW(const wchar_t* a, const wchar_t* b);
int lstrcmpA(const char* a, const char* b);
int lstrlenA(const char* s);
int lstrcpyA(char* d, const char* s);
int _wcsnicmp(const wchar_t* a, const wchar_t* b, size_t n);

// ---- memory ----
void* _aligned_malloc(size_t size, size_t alignment);
void _aligned_free(void* p);
void* VirtualAlloc(void* addr, size_t size, DWORD type, DWORD protect);
BOOL VirtualFree(void* addr, size_t size, DWORD type);
BOOL VirtualProtect(void* addr, size_t size, DWORD newprot, DWORD* oldprot);
size_t VirtualQuery(const void* addr, MEMORY_BASIC_INFORMATION* mbi, size_t len);

// ---- timing ----
typedef LONGLONG QPC_INT;
BOOL QueryPerformanceCounter(LARGE_INTEGER* lpPerformanceCount);
BOOL QueryPerformanceFrequency(LARGE_INTEGER* lpFrequency);
ULONGLONG GetTickCount64(void);
DWORD GetTickCount(void);
void Sleep(DWORD ms);
void GetLocalTime(SYSTEMTIME* st);
void GetSystemTime(SYSTEMTIME* st);
BOOL SystemTimeToFileTime(const SYSTEMTIME* st, FILETIME* ft);
BOOL FileTimeToSystemTime(const FILETIME* ft, SYSTEMTIME* st);
DWORD GetTimeZoneInformation(TIME_ZONE_INFORMATION* tzi);

// ---- threads / sync ----
typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID);
HANDLE CreateThread(SECURITY_ATTRIBUTES* sa, size_t stack, LPTHREAD_START_ROUTINE fn, LPVOID param, DWORD flags, DWORD* tid);
void ExitThread(DWORD code);
HANDLE CreateEventW(SECURITY_ATTRIBUTES* sa, BOOL manual, BOOL initial, const wchar_t* name);
HANDLE CreateEventA(SECURITY_ATTRIBUTES* sa, BOOL manual, BOOL initial, const char* name);
HANDLE CreateEvent(SECURITY_ATTRIBUTES* sa, BOOL manual, BOOL initial, const char* name);
HANDLE CreateMutexW(SECURITY_ATTRIBUTES* sa, BOOL initial, const wchar_t* name);
HANDLE CreateMutex(SECURITY_ATTRIBUTES* sa, BOOL initial, const char* name);
HANDLE CreateSemaphoreW(SECURITY_ATTRIBUTES* sa, LONG initial, LONG max, const wchar_t* name);
BOOL SetEvent(HANDLE h);
BOOL ResetEvent(HANDLE h);
BOOL ReleaseMutex(HANDLE h);
DWORD WaitForSingleObject(HANDLE h, DWORD ms);
DWORD WaitForMultipleObjects(DWORD count, const HANDLE* handles, BOOL all, DWORD ms);
BOOL CloseHandle(HANDLE h);
DWORD GetCurrentThreadId(void);
DWORD GetCurrentProcessId(void);
HANDLE GetCurrentThread(void);
HANDLE GetCurrentProcess(void);
HANDLE OpenThread(DWORD access, BOOL inherit, DWORD tid);
BOOL SetThreadPriority(HANDLE h, int prio);
BOOL SetPriorityClass(HANDLE h, DWORD cls);
DWORD GetLastError(void);
void SetLastError(DWORD e);

// ---- files / console ----
HANDLE CreateFileW(const wchar_t* name, DWORD access, DWORD share, SECURITY_ATTRIBUTES* sa, DWORD disp, DWORD flags, HANDLE tmpl);
HANDLE CreateFileA(const char* name, DWORD access, DWORD share, SECURITY_ATTRIBUTES* sa, DWORD disp, DWORD flags, HANDLE tmpl);
BOOL ReadFile(HANDLE h, void* buf, DWORD n, DWORD* read, void* overlapped);
BOOL WriteFile(HANDLE h, const void* buf, DWORD n, DWORD* written, void* overlapped);
BOOL GetFileAttributesExW(const wchar_t* name, int level, WIN32_FILE_ATTRIBUTE_DATA* data);
DWORD GetFileAttributesW(const wchar_t* name);
BOOL DeleteFileW(const wchar_t* name);
HANDLE GetStdHandle(DWORD n);
BOOL GetConsoleMode(HANDLE h, DWORD* mode);
BOOL SetConsoleMode(HANDLE h, DWORD mode);
BOOL SetConsoleTextAttribute(HANDLE h, WORD attr);
BOOL GetConsoleScreenBufferInfo(HANDLE h, CONSOLE_SCREEN_BUFFER_INFO* info);
BOOL SetConsoleCursorPosition(HANDLE h, COORD pos);
BOOL FillConsoleOutputAttribute(HANDLE h, WORD attr, DWORD n, COORD pos, DWORD* written);
BOOL FillConsoleOutputCharacterA(HANDLE h, CHAR c, DWORD n, COORD pos, DWORD* written);

// ---- module / process ----
DWORD GetModuleFileNameA(HMODULE mod, char* buf, DWORD n);
HMODULE GetModuleHandleA(const char* name);
BOOL GetModuleHandleExA(DWORD flags, LPCSTR name, HMODULE* out);
HMODULE LoadLibraryA(const char* name);
HMODULE LoadLibraryExA(const char* name, HANDLE file, DWORD flags);
BOOL FreeLibrary(HMODULE mod);
void* GetProcAddress(HMODULE mod, const char* name);
void GetNativeSystemInfo(SYSTEM_INFO* si);
BOOL SetUnhandledExceptionFilter(void* fn);
int _set_abort_behavior(int flags, unsigned mask);

// ---- interlocked / intrinsics ----
#define InterlockedAdd64(dst, val) __atomic_add_fetch((dst), (val), __ATOMIC_SEQ_CST)
#define _InterlockedCompareExchange64(dst, exch, comp) __sync_val_compare_and_swap((dst), (comp), (exch))
#define _InterlockedCompareExchange(dst, exch, comp) __sync_val_compare_and_swap((dst), (comp), (exch))
static inline LONG InterlockedIncrement(volatile LONG* dst) { return __atomic_add_fetch(dst, 1, __ATOMIC_SEQ_CST); }
static inline LONG InterlockedDecrement(volatile LONG* dst) { return __atomic_sub_fetch(dst, 1, __ATOMIC_SEQ_CST); }

// Win32 NT status / struct aliases used by KEVLAR code
#define FILE_READ_ATTRIBUTES 0x0080u
#define FILE_WRITE_ATTRIBUTES 0x0100u
#define FILE_GENERIC_READ_X 0x00120089u
#define FILE_GENERIC_WRITE_X 0x00120116u
#define FILE_ALL_ACCESS 0x001F01FFu
#define FILE_ATTRIBUTE_ARCHIVE 0x20u
#define FILE_ATTRIBUTE_DEVICE 0x40u
#define FILE_ATTRIBUTE_COMPRESSED 0x800u
#define FILE_ATTRIBUTE_OFFLINE 0x1000u
#define FILE_ATTRIBUTE_NOT_CONTENT_INDEXED 0x2000u
#define FILE_ATTRIBUTE_ENCRYPTED 0x4000u
#define FILE_ATTRIBUTE_INTEGRITY_STREAM 0x8000u
#define FILE_ATTRIBUTE_VIRTUAL 0x10000u
#define FILE_ATTRIBUTE_NO_SCRUB_DATA 0x20000u
#define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x40000u
#define FILE_ATTRIBUTE_PINNED 0x80000u
#define FILE_ATTRIBUTE_UNPINNED 0x100000u
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x400000u

// misc helpers used by KEVLAR
static inline const wchar_t* wcsncat_s_impl(const wchar_t* a, const wchar_t* b, size_t n) { (void)a;(void)b;(void)n; return a; }
#define _countof(a) (sizeof(a)/sizeof((a)[0]))
#define MAXDWORD 0xFFFFFFFFu

typedef GUID* LPGUID;
typedef const GUID* LPCGUID;
typedef struct _RUNTIME_FUNCTION {
    DWORD BeginAddress;
    DWORD EndAddress;
    DWORD UnwindData;
} RUNTIME_FUNCTION, *PRUNTIME_FUNCTION;
typedef enum _EXCEPTION_DISPOSITION {
    ExceptionContinueExecution = 0,
    ExceptionContinueSearch = 1,
    ExceptionNestedException = 2,
    ExceptionCollidedUnwind = 3
} EXCEPTION_DISPOSITION;
struct _DISPATCHER_CONTEXT {
    ULONG64 ControlPc;
    ULONG64 ImageBase;
    PRUNTIME_FUNCTION FunctionEntry;
    ULONG64 EstablisherFrame;
    ULONG64 TargetIp;
    void* ContextRecord;
    void* LanguageHandler;
    void* HandlerData;
    void* HistoryTable;
    DWORD ScopeIndex;
    DWORD Fill0;
};
typedef char* LPCH;
typedef const char* LPCCH;
typedef unsigned char* PBOOLEAN;
typedef long long* PLONGLONG;
typedef const wchar_t* PCWSTR;
typedef wchar_t* LPWCH;
typedef const wchar_t* LPCWCH;
typedef char* PANSICHAR;
typedef const char* PCANSICHAR;
void compat_set_exe_path(const char* argv0);
struct _IO_STATUS_BLOCK;
int kevlar_vsnprintf(char* buf, size_t n, const char* fmt, va_list ap);
int kevlar_vswprintf(wchar_t* buf, size_t n, const wchar_t* fmt, va_list ap);

std::string kevlar_wtoa(const wchar_t* s);
std::wstring kevlar_atow(const char* s);

typedef ULONG_PTR KSPIN_LOCK;
typedef struct _GROUP_AFFINITY {
    KAFFINITY Mask;
    WORD Group;
    WORD Reserved[3];
} GROUP_AFFINITY, *PGROUP_AFFINITY;
typedef enum _IO_ALLOCATION_ACTION {
    KeepObject = 1,
    DeallocateObject,
    DeallocateObjectKeepRegisters
} IO_ALLOCATION_ACTION;
typedef enum _FIRMWARE_TYPE {
    FirmwareTypeUnknown = 0,
    FirmwareTypeBios = 1,
    FirmwareTypeUefi = 2,
    FirmwareTypeMax = 3
} FIRMWARE_TYPE, *PFIRMWARE_TYPE;
typedef struct _GENERIC_MAPPING {
    ACCESS_MASK GenericRead;
    ACCESS_MASK GenericWrite;
    ACCESS_MASK GenericExecute;
    ACCESS_MASK GenericAll;
} GENERIC_MAPPING, *PGENERIC_MAPPING;
typedef enum _POOL_TYPE {
    NonPagedPool = 0,
    NonPagedPoolExecute = 0,
    PagedPool = 1,
    NonPagedPoolMustSucceed = 2,
    DontUseThisType = 3,
    NonPagedPoolCacheAligned = 4,
    PagedPoolCacheAligned = 5,
    NonPagedPoolCacheAlignedMustS = 6,
    MaxPoolType = 7,
    NonPagedPoolBase = 0,
    NonPagedPoolBaseMustSucceed = 2,
    NonPagedPoolBaseCacheAligned = 4,
    NonPagedPoolBaseCacheAlignedMustS = 6,
    NonPagedPoolSession = 32,
    PagedPoolSession = 33,
    NonPagedPoolMustSucceedSession = 34,
    DontUseThisTypeSession = 35,
    NonPagedPoolCacheAlignedSession = 36,
    PagedPoolCacheAlignedSession = 37,
    NonPagedPoolCacheAlignedMustSSession = 38,
    NonPagedPoolNx = 512,
    NonPagedPoolNxCacheAligned = 516,
    NonPagedPoolSessionNx = 544
} POOL_TYPE;
typedef enum _OB_OPEN_REASON {
    ObCreateObject,
    ObOpenObjectByName,
    ObOpenObjectByPointer,
    ObOpenObjectByPointerWithTag,
    ObOpenObjectByNameEx
} OB_OPEN_REASON;
typedef enum _SECURITY_OPERATION_CODE {
    SetSecurityDescriptor,
    QuerySecurityDescriptor,
    DeleteSecurityDescriptor,
    AssignSecurityDescriptor
} SECURITY_OPERATION_CODE;

#define _InterlockedExchange64(dst, val) __atomic_exchange_n((volatile LONGLONG*)(dst), (LONGLONG)(val), __ATOMIC_SEQ_CST)
#define _InterlockedExchange(dst, val) __atomic_exchange_n((volatile LONG*)(dst), (LONG)(val), __ATOMIC_SEQ_CST)
#define _interlockedbittestandreset(addr, bit) ({ volatile LONG* _a = (volatile LONG*)(addr); LONG _m = 1L << (bit); LONG _o = __atomic_fetch_and(_a, ~_m, __ATOMIC_SEQ_CST); (BOOLEAN)((_o & _m) != 0); })
#define _interlockedbittestandset(addr, bit) ({ volatile LONG* _a = (volatile LONG*)(addr); LONG _m = 1L << (bit); LONG _o = __atomic_fetch_or(_a, _m, __ATOMIC_SEQ_CST); (BOOLEAN)((_o & _m) != 0); })

typedef struct _SLIST_ENTRY { struct _SLIST_ENTRY* Next; } SLIST_ENTRY, _SLIST_ENTRY, *PSLIST_ENTRY;
typedef union _SLIST_HEADER {
    struct { ULONGLONG Alignment; ULONGLONG Region; };
    struct { ULONGLONG Depth : 16; ULONGLONG Sequence : 48; ULONGLONG Reserved : 4; ULONGLONG NextEntry : 60; };
} SLIST_HEADER, *PSLIST_HEADER;
int StringFromGUID2(const GUID& g, wchar_t* buf, int cch);
typedef KSPIN_LOCK* PKSPIN_LOCK;
BOOL ReleaseSemaphore(HANDLE h, LONG releaseCount, LONG* prevCount);
#define GetFileExInfoStandard 0
#define GetFileExMaxInfoLevel 1
typedef PVOID PACCESS_TOKEN;
typedef PVOID PSECURITY_DESCRIPTOR;
typedef struct _LUID { DWORD LowPart; LONG HighPart; } LUID, *PLUID;
typedef struct _LUID_AND_ATTRIBUTES { LUID Luid; DWORD Attributes; } LUID_AND_ATTRIBUTES, *PLUID_AND_ATTRIBUTES;
typedef struct _TOKEN_PRIVILEGES { DWORD PrivilegeCount; LUID_AND_ATTRIBUTES Privileges[1]; } TOKEN_PRIVILEGES, *PTOKEN_PRIVILEGES;
typedef enum _TOKEN_INFORMATION_CLASS {
    TokenUser = 1, TokenGroups, TokenPrivileges, TokenOwner, TokenPrimaryGroup, TokenDefaultDacl,
    TokenSource, TokenType, TokenImpersonationLevel, TokenStatistics, TokenRestrictedSids,
    TokenSessionId, TokenGroupsAndPrivileges, TokenSessionReference, TokenSandBoxInert,
    TokenAuditPolicy, TokenOrigin, TokenElevationType, TokenLinkedToken, TokenElevation,
    TokenHasRestrictions, TokenAccessInformation, TokenVirtualizationAllowed, TokenVirtualizationEnabled,
    TokenIntegrityLevel, TokenUIAccess, TokenMandatoryPolicy, TokenLogonSid, TokenMax
} TOKEN_INFORMATION_CLASS;
#define SE_PRIVILEGE_ENABLED_BY_DEFAULT 0x00000001u
#define SE_PRIVILEGE_ENABLED 0x00000002u
int kevlar_vswprintf_s_args(wchar_t* buf, size_t n, const wchar_t* fmt, uint64_t* args);
int kevlar_vsnwprintf_args(wchar_t* buf, size_t n, const wchar_t* fmt, uint64_t* args);
typedef HANDLE HKEY, *PHKEY;
#define HKEY_CLASSES_ROOT ((HKEY)0x80000000ULL)
#define HKEY_CURRENT_USER ((HKEY)0x80000001ULL)
#define HKEY_LOCAL_MACHINE ((HKEY)0x80000002ULL)
#define HKEY_USERS ((HKEY)0x80000003ULL)
#define HKEY_CURRENT_CONFIG ((HKEY)0x80000005ULL)
LONG RegCreateKeyExW(HKEY, const wchar_t*, DWORD, wchar_t*, DWORD, DWORD, SECURITY_ATTRIBUTES*, HKEY*, DWORD*);
LONG RegSetValueExW(HKEY, const wchar_t*, DWORD, DWORD, const BYTE*, DWORD);
LONG RegOpenKeyExW(HKEY, const wchar_t*, DWORD, DWORD, HKEY*);
LONG RegDeleteValueW(HKEY, const wchar_t*);
LONG RegCloseKey(HKEY);
int strcat_s(char* dst, size_t n, const char* src);
int strncat_s(char* dst, size_t n, const char* src, size_t count);
int wcsncat_s(wchar_t* dst, size_t n, const wchar_t* src, size_t count);
template <size_t N> inline int strcat_s(char (&dst)[N], const char* src) { return strcat_s(dst, N, src); }
template <size_t N> inline int strcpy_s(char (&dst)[N], const char* src) { return strcpy_s(dst, N, src); }
template <size_t N> inline int strncpy_s(char (&dst)[N], const char* src, size_t count) { return strncpy_s(dst, N, src, count); }
template <size_t N> inline int wcscpy_s(wchar_t (&dst)[N], const wchar_t* src) { return wcscpy_s(dst, N, src); }
template <size_t N> inline int wcscat_s(wchar_t (&dst)[N], const wchar_t* src) { return wcscat_s(dst, N, src); }
typedef const char* PCCH;
typedef char* PCH;
typedef const wchar_t* PCWCH_T;

#define __rdtsc() __builtin_ia32_rdtsc()
#define __cpuidex(out, leaf, sub) do { int _l=(leaf), _s=(sub); unsigned _a,_b,_c,_d; __asm__ __volatile__("cpuid" : "=a"(_a), "=b"(_b), "=c"(_c), "=d"(_d) : "a"(_l), "c"(_s)); (out)[0]=(int)_a; (out)[1]=(int)_b; (out)[2]=(int)_c; (out)[3]=(int)_d; } while(0)
template <size_t N, typename... Args> inline int sprintf_s(char (&dst)[N], const char* fmt, Args... args) { return sprintf_s(dst, N, fmt, args...); }
template <size_t N, typename... Args> inline int swprintf_s(wchar_t (&dst)[N], const wchar_t* fmt, Args... args) { return swprintf_s(dst, N, fmt, args...); }
template <typename F> inline BOOL SetUnhandledExceptionFilter(F) { return TRUE; }
#include <cstdio>
#include <cerrno>
static inline int fopen_s(FILE** f, const char* path, const char* mode) { if (!f) return EINVAL; *f = fopen(path, mode); return *f ? 0 : errno; }
template <size_t N> inline size_t wcstombs_s(size_t* ret, char (&dst)[N], const wchar_t* src, size_t n) { return wcstombs_s(ret, dst, N, src, n); }
typedef void* FARPROC;
static inline void DebugBreak(void) {}
bool kevlar_read_handle_all(HANDLE h, std::vector<uint8_t>& out);
typedef struct _STRING* PSTRING;
typedef const struct _STRING* PCSTRING;
