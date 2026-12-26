// The few Win32 declarations that the test programs need.
#pragma once
typedef void* HANDLE;
typedef unsigned int DWORD;
typedef unsigned long long SIZE_T;
#define IMPORT __declspec(dllimport)
#define INFINITE 0xFFFFFFFF
typedef struct {
    DWORD ExceptionCode, ExceptionFlags;
    void *ExceptionRecord, *ExceptionAddress;
    DWORD NumberParameters;
    SIZE_T ExceptionInformation[15];
} EXCEPTION_RECORD;
typedef struct {
    EXCEPTION_RECORD* ExceptionRecord;
    void* ContextRecord;
} EXCEPTION_POINTERS;
IMPORT HANDLE CreateEventA(void* security, int manual, int initial, const char* name);
IMPORT int SetEvent(HANDLE event);
IMPORT int ResetEvent(HANDLE event);
IMPORT DWORD WaitForSingleObject(HANDLE handle, DWORD ms);
IMPORT DWORD WaitForMultipleObjects(DWORD count, const HANDLE* handles, int all, DWORD ms);
IMPORT HANDLE CreateThread(void* security, SIZE_T stack, DWORD (*start)(void*), void* argument, DWORD flags, DWORD* id);
IMPORT void Sleep(DWORD ms);
IMPORT DWORD ResumeThread(HANDLE thread);
IMPORT int GetExitCodeThread(HANDLE thread, DWORD* code);
IMPORT DWORD GetCurrentThreadId(void);
IMPORT DWORD GetCurrentProcessId(void);
IMPORT HANDLE GetCurrentThread(void);
IMPORT HANDLE OpenProcess(DWORD access, int inherit, DWORD id);
IMPORT void* GetModuleHandleA(const char* name);
IMPORT DWORD GetLastError(void);
IMPORT DWORD GetTickCount(void);
IMPORT int CloseHandle(HANDLE handle);
IMPORT DWORD GetFileAttributesA(const char* path);
IMPORT void* VirtualAlloc(void* address, SIZE_T size, DWORD type, DWORD protection);
IMPORT HANDLE CreateFileA(const char* path, DWORD access, DWORD share, void* security, DWORD disposition, DWORD flags, HANDLE source);
IMPORT int VirtualFree(void* address, SIZE_T size, DWORD type);
IMPORT int VirtualProtect(void* address, SIZE_T size, DWORD protection, DWORD* old);
typedef struct {
    void *BaseAddress, *AllocationBase;
    DWORD AllocationProtect;
    SIZE_T RegionSize;
    DWORD State, Protect, Type;
} MEMORY; // MEMORY_BASIC_INFORMATION
IMPORT SIZE_T VirtualQuery(const void* address, MEMORY* information, SIZE_T size);
IMPORT const char* GetCommandLineA(void);
IMPORT void* LoadLibraryA(const char* name);
IMPORT void* GetProcAddress(void* module, const char* name);
typedef struct {
    SIZE_T Internal, InternalHigh, Offset;
    HANDLE Event;
} OVERLAPPED;
IMPORT int GetOverlappedResult(HANDLE file, OVERLAPPED* request, DWORD* transferred, int wait);
IMPORT int ReadFile(HANDLE file, void* buffer, DWORD size, DWORD* read, OVERLAPPED* overlapped);
IMPORT int WriteFile(HANDLE file, const void* buffer, DWORD size, DWORD* written, OVERLAPPED* overlapped);
IMPORT int DeviceIoControl(HANDLE device, DWORD code, void* in, DWORD inSize, void* out, DWORD outSize, DWORD* returned, void* overlapped);
IMPORT __declspec(noreturn) void ExitProcess(DWORD code);

// Processes, and what they share.
typedef struct {
    DWORD Length;
    void* Descriptor;
    int Inherit;
} SECURITY;
typedef struct {
    DWORD Size;
    char *Reserved, *Desktop, *Title;
    DWORD Position[4], Console[3], Flags;
    unsigned short Show, MoreSize;
    void* More;
    HANDLE Standard[3];
} STARTUP;
typedef struct {
    HANDLE Process, Thread;
    DWORD Pid, Tid;
} PROCESS;
IMPORT int CreateProcessA(const char* program, char* commandLine, void* processSecurity, void* threadSecurity, int inherit, DWORD flags,
    void* environment, const char* directory, STARTUP* startup, PROCESS* process);
IMPORT int GetExitCodeProcess(HANDLE process, DWORD* code);
IMPORT int TerminateProcess(HANDLE process, DWORD code);
IMPORT int ReadProcessMemory(HANDLE process, const void* address, void* buffer, SIZE_T size, SIZE_T* read);
IMPORT int WriteProcessMemory(HANDLE process, void* address, const void* buffer, SIZE_T size, SIZE_T* written);
IMPORT HANDLE GetStdHandle(DWORD which);
IMPORT int SetHandleInformation(HANDLE handle, DWORD mask, DWORD flags);
IMPORT int DuplicateHandle(HANDLE from, HANDLE source, HANDLE to, HANDLE* target, DWORD access, int inherit, DWORD options);
IMPORT HANDLE OpenEventA(DWORD access, int inherit, const char* name);
IMPORT HANDLE CreateMutexA(void* security, int own, const char* name);
IMPORT int ReleaseMutex(HANDLE mutex);
IMPORT int CreatePipe(HANDLE* reader, HANDLE* writer, void* security, DWORD size);
IMPORT HANDLE CreateNamedPipeA(const char* name, DWORD mode, DWORD type, DWORD instances, DWORD out, DWORD in, DWORD timeout, void* security);
IMPORT int ConnectNamedPipe(HANDLE pipe, OVERLAPPED* request);
IMPORT int DisconnectNamedPipe(HANDLE pipe);
IMPORT int WaitNamedPipeA(const char* name, DWORD timeout);
IMPORT int PeekNamedPipe(HANDLE pipe, void* buffer, DWORD size, DWORD* read, DWORD* available, DWORD* left);
IMPORT int SetNamedPipeHandleState(HANDLE pipe, DWORD* mode, DWORD* count, DWORD* timeout);
IMPORT int CancelIo(HANDLE file);
IMPORT DWORD GetModuleFileNameA(void* module, char* name, DWORD size);

IMPORT void* AddVectoredExceptionHandler(DWORD first, int (*handler)(EXCEPTION_POINTERS*));
IMPORT DWORD RemoveVectoredExceptionHandler(void* handle);
IMPORT void* SetUnhandledExceptionFilter(int (*filter)(EXCEPTION_POINTERS*));

// Values of threads.
IMPORT DWORD FlsAlloc(void (*callback)(void*));
IMPORT int FlsFree(DWORD index);
IMPORT void* FlsGetValue(DWORD index);
IMPORT int FlsSetValue(DWORD index, void* value);
IMPORT __declspec(noreturn) void ExitThread(DWORD code);

// Files and mappings.
IMPORT int SetFilePointerEx(HANDLE file, long long distance, long long* position, DWORD method);
IMPORT int GetFileSizeEx(HANDLE file, long long* size);
IMPORT DWORD GetFileType(HANDLE file);
IMPORT int SetEndOfFile(HANDLE file);
IMPORT int DeleteFileA(const char* path);
IMPORT int SetCurrentDirectoryA(const char* path);
IMPORT DWORD GetCurrentDirectoryA(DWORD size, char* path);
IMPORT DWORD GetFinalPathNameByHandleW(HANDLE file, unsigned short* path, DWORD size, DWORD flags);
IMPORT HANDLE CreateFileMappingA(HANDLE file, void* security, DWORD protection, DWORD high, DWORD low, const char* name);
IMPORT HANDLE OpenFileMappingA(DWORD access, int inherit, const char* name);
IMPORT void* MapViewOfFile(HANDLE mapping, DWORD access, DWORD high, DWORD low, SIZE_T size);
IMPORT int UnmapViewOfFile(void* view);
IMPORT int FlushViewOfFile(void* view, SIZE_T size);
IMPORT int WriteConsoleA(HANDLE console, const char* text, DWORD size, DWORD* written, void* reserved);
IMPORT DWORD GetConsoleTitleA(char* title, DWORD size);
IMPORT int SetConsoleTitleA(const char* title);
IMPORT DWORD GetConsoleOutputCP(void);
IMPORT int SetConsoleOutputCP(DWORD page);

// Threads.
IMPORT DWORD QueueUserAPC(void (*routine)(SIZE_T), HANDLE thread, SIZE_T argument);
IMPORT DWORD SleepEx(DWORD ms, int alertable);
IMPORT DWORD WaitForSingleObjectEx(HANDLE handle, DWORD ms, int alertable);
IMPORT DWORD SuspendThread(HANDLE thread);

// A CONTEXT, of which only some registers have names here.
typedef struct __declspec(align(16)) {
    SIZE_T Home[6];
    DWORD Flags, Mxcsr, Segments[3], EFlags;
    SIZE_T Debug[6], Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi, Others[8], Rip, Rest[122];
} CONTEXT;
_Static_assert(sizeof(CONTEXT) == 0x4D0, "the size of a CONTEXT");
IMPORT __attribute__((returns_twice)) void RtlCaptureContext(CONTEXT* context);
IMPORT void RtlRestoreContext(CONTEXT* context, EXCEPTION_RECORD* record);
IMPORT int MultiByteToWideChar(DWORD page, DWORD flags, const void* text, int count, unsigned short* out, int size);
IMPORT int WideCharToMultiByte(DWORD page, DWORD flags, const unsigned short* text, int count, char* out, int size, const char* unknown, int* used);
// The thread pool of ntdll.dll
IMPORT int TpAllocTimer(void** timer, void (*callback)(void* instance, void* context, void* timer), void* context, void* environment);
IMPORT void TpSetTimer(void* timer, const long long* due, DWORD period, DWORD window);
IMPORT int TpSetTimerEx(void* timer, const long long* due, DWORD period, DWORD window);
IMPORT void TpWaitForTimer(void* timer, int cancel);
IMPORT void TpReleaseTimer(void* timer);
IMPORT int TpAllocWait(void** wait, void (*callback)(void* instance, void* context, void* wait, DWORD result), void* context, void* environment);
IMPORT void TpSetWait(void* wait, HANDLE object, const long long* timeout);
IMPORT void TpWaitForWait(void* wait, int cancel);
IMPORT void TpReleaseWait(void* wait);

// ntdll.dll
typedef struct {
    unsigned short Length, MaximumLength;
    const unsigned short* Buffer;
} UNICODE;
typedef struct {
    DWORD Length;
    HANDLE Root;
    UNICODE* Name;
    DWORD Attributes;
    void *Descriptor, *Quality;
} ATTRIBUTES;
IMPORT int LdrDisableThreadCalloutsForDll(void* module);
IMPORT int NtOpenProcessToken(HANDLE process, DWORD access, HANDLE* token);
IMPORT int NtOpenThreadToken(HANDLE thread, DWORD access, char self, HANDLE* token);
IMPORT int NtSetInformationThread(HANDLE thread, DWORD class, const void* data, DWORD size);
IMPORT int NtDuplicateToken(HANDLE token, DWORD access, ATTRIBUTES* attributes, char effective, DWORD type, HANDLE* copy);
IMPORT int NtQueryInformationToken(HANDLE token, DWORD class, void* data, DWORD size, DWORD* length);
IMPORT int NtAdjustPrivilegesToken(HANDLE token, char disableAll, const void* state, DWORD size, void* previous, DWORD* length);
IMPORT int NtAccessCheck(
    const void* descriptor, HANDLE token, DWORD access, const DWORD* generic, void* privileges, DWORD* length, DWORD* granted, int* status);
IMPORT int NtQuerySecurityObject(HANDLE object, DWORD parts, void* descriptor, DWORD size, DWORD* length);
IMPORT int NtSetSecurityObject(HANDLE object, DWORD parts, const void* descriptor);
IMPORT int NtOpenFile(HANDLE* file, DWORD access, ATTRIBUTES* attributes, SIZE_T* status, DWORD share, DWORD options);
IMPORT int NtDeviceIoControlFile(
    HANDLE file, HANDLE event, void* apc, void* context, SIZE_T* status, DWORD code, const void* in, DWORD inSize, void* out, DWORD outSize);
IMPORT int NtQueryInformationProcess(HANDLE process, DWORD class, void* data, DWORD size, DWORD* length);
IMPORT int NtNotifyChangeKey(
    HANDLE key, HANDLE event, void* apc, void* context, void* status, DWORD filter, int tree, void* buffer, DWORD size, int asynchronous);
IMPORT int NtQueryKey(HANDLE key, DWORD class, void* data, DWORD size, DWORD* length);
IMPORT int NtQueryMultipleValueKey(HANDLE key, void* entries, DWORD count, void* buffer, DWORD* size, DWORD* needed);
IMPORT int NtQueryLicenseValue(UNICODE* name, DWORD* type, void* data, DWORD size, DWORD* length);
IMPORT void RtlRaiseException(EXCEPTION_RECORD* record);
IMPORT int NtGetContextThread(HANDLE thread, CONTEXT* context);
IMPORT int NtSetContextThread(HANDLE thread, const CONTEXT* context);
IMPORT int NtClose(HANDLE handle);
IMPORT int NtProtectVirtualMemory(HANDLE process, void** address, SIZE_T* size, DWORD protection, DWORD* old);

// advapi32.dll
IMPORT int LookupPrivilegeValueA(const char* machine, const char* name, SIZE_T* privilege);
IMPORT int RegCreateKeyExA(
    HANDLE root, const char* name, DWORD reserved, char* type, DWORD options, DWORD access, void* security, HANDLE* key, DWORD* disposition);
IMPORT int RegOpenKeyExA(HANDLE root, const char* name, DWORD options, DWORD access, HANDLE* key);
IMPORT int RegSetValueExA(HANDLE key, const char* name, DWORD reserved, DWORD type, const void* data, DWORD size);
IMPORT int RegQueryValueExA(HANDLE key, const char* name, DWORD* reserved, DWORD* type, void* data, DWORD* size);
IMPORT int RegCloseKey(HANDLE key);
typedef struct {
    const char* Name;
    void (*Main)(DWORD, char**);
} SERVICE;
IMPORT int StartServiceCtrlDispatcherA(const SERVICE* table);
IMPORT HANDLE RegisterServiceCtrlHandlerA(const char* name, void (*handler)(DWORD));
IMPORT int SetServiceStatus(HANDLE service, DWORD* status);
IMPORT HANDLE OpenSCManagerA(const char* machine, const char* database, DWORD access);
IMPORT HANDLE CreateServiceA(HANDLE manager, const char* name, const char* displayName, DWORD access, DWORD type, DWORD start, DWORD errorControl,
    const char* path, const char* group, DWORD* tag, const char* dependencies, const char* account, const char* password);
IMPORT HANDLE OpenServiceA(HANDLE manager, const char* name, DWORD access);
IMPORT int StartServiceA(HANDLE service, DWORD count, const char** arguments);
IMPORT int ControlService(HANDLE service, DWORD control, DWORD* status);
IMPORT int QueryServiceStatus(HANDLE service, DWORD* status);
IMPORT int QueryServiceConfigA(HANDLE service, void* config, DWORD size, DWORD* needed);
IMPORT DWORD WaitServiceState(HANDLE service, DWORD states, DWORD timeout, HANDLE cancel);
IMPORT int DeleteService(HANDLE service);
IMPORT int CloseServiceHandle(HANDLE service);
