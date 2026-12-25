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
IMPORT DWORD WaitForSingleObject(HANDLE handle, DWORD ms);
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

// advapi32.dll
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
IMPORT int DeleteService(HANDLE service);
IMPORT int CloseServiceHandle(HANDLE service);
