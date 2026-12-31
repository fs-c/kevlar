// What functions of Windows get and give, as `read` knows it without --structs (x64).

struct ADDRINFOA {
    LONG ai_flags; //0x0
    LONG ai_family; //0x4
    LONG ai_socktype; //0x8
    LONG ai_protocol; //0xc
    SIZE_T ai_addrlen; //0x10
    CHAR* ai_canonname; //0x18
    struct SOCKADDR* ai_addr; //0x20
    struct ADDRINFOA* ai_next; //0x28
};

struct FILETIME {
    ULONG dwLowDateTime; //0x0
    ULONG dwHighDateTime; //0x4
};

struct BY_HANDLE_FILE_INFORMATION {
    ULONG dwFileAttributes; //0x0
    struct FILETIME ftCreationTime; //0x4
    struct FILETIME ftLastAccessTime; //0xc
    struct FILETIME ftLastWriteTime; //0x14
    ULONG dwVolumeSerialNumber; //0x1c
    ULONG nFileSizeHigh; //0x20
    ULONG nFileSizeLow; //0x24
    ULONG nNumberOfLinks; //0x28
    ULONG nFileIndexHigh; //0x2c
    ULONG nFileIndexLow; //0x30
};

struct CERT_CONTEXT {
    ULONG dwCertEncodingType; //0x0
    PVOID pbCertEncoded; //0x8
    ULONG cbCertEncoded; //0x10
    PVOID pCertInfo; //0x18
    PVOID hCertStore; //0x20
};

struct CPINFO {
    ULONG MaxCharSize; //0x0
    UCHAR DefaultChar[2]; //0x4
    UCHAR LeadByte[12]; //0x6
};

struct CRITICAL_SECTION {
    PVOID DebugInfo; //0x0
    LONG LockCount; //0x8
    LONG RecursionCount; //0xc
    HANDLE OwningThread; //0x10
    HANDLE LockSemaphore; //0x18
    ULONG_PTR SpinCount; //0x20
};

struct CRYPTPROTECT_PROMPTSTRUCT {
    ULONG cbSize; //0x0
    ULONG dwPromptFlags; //0x4
    PVOID hwndApp; //0x8
    WCHAR* szPrompt; //0x10
};

struct CRYPT_DATA_BLOB {
    ULONG cbData; //0x0
    PVOID pbData; //0x8
};

struct EXCEPTION_POINTERS {
    PVOID ExceptionRecord; //0x0
    PVOID ContextRecord; //0x8
};

struct HOSTENT {
    CHAR* h_name; //0x0
    CHAR* h_aliases; //0x8
    SHORT h_addrtype; //0x10
    SHORT h_length; //0x12
    CHAR* h_addr_list; //0x18
};

struct LUID {
    ULONG LowPart; //0x0
    LONG HighPart; //0x4
};

struct MEMORYSTATUSEX {
    ULONG dwLength; //0x0
    ULONG dwMemoryLoad; //0x4
    ULONGLONG ullTotalPhys; //0x8
    ULONGLONG ullAvailPhys; //0x10
    ULONGLONG ullTotalPageFile; //0x18
    ULONGLONG ullAvailPageFile; //0x20
    ULONGLONG ullTotalVirtual; //0x28
    ULONGLONG ullAvailVirtual; //0x30
    ULONGLONG ullAvailExtendedVirtual; //0x38
};

struct MEMORY_BASIC_INFORMATION {
    PVOID BaseAddress; //0x0
    PVOID AllocationBase; //0x8
    ULONG AllocationProtect; //0x10
    USHORT PartitionId; //0x14
    SIZE_T RegionSize; //0x18
    ULONG State; //0x20
    ULONG Protect; //0x24
    ULONG Type; //0x28
};

struct MODULEENTRY32 {
    ULONG dwSize; //0x0
    ULONG th32ModuleID; //0x4
    ULONG th32ProcessID; //0x8
    ULONG GlblcntUsage; //0xc
    ULONG ProccntUsage; //0x10
    PVOID modBaseAddr; //0x18
    ULONG modBaseSize; //0x20
    PVOID hModule; //0x28
    CHAR szModule[256]; //0x30
    CHAR szExePath[260]; //0x130
};

struct MODULEENTRY32W {
    ULONG dwSize; //0x0
    ULONG th32ModuleID; //0x4
    ULONG th32ProcessID; //0x8
    ULONG GlblcntUsage; //0xc
    ULONG ProccntUsage; //0x10
    PVOID modBaseAddr; //0x18
    ULONG modBaseSize; //0x20
    PVOID hModule; //0x28
    WCHAR szModule[256]; //0x30
    WCHAR szExePath[260]; //0x230
};

struct MODULEINFO {
    PVOID lpBaseOfDll; //0x0
    ULONG SizeOfImage; //0x8
    PVOID EntryPoint; //0x10
};

struct POINT {
    LONG x; //0x0
    LONG y; //0x4
};

struct MSG {
    PVOID hwnd; //0x0
    ULONG message; //0x8
    ULONG_PTR wParam; //0x10
    PVOID lParam; //0x18
    ULONG time; //0x20
    struct POINT pt; //0x24
};

struct OSVERSIONINFOA {
    ULONG dwOSVersionInfoSize; //0x0
    ULONG dwMajorVersion; //0x4
    ULONG dwMinorVersion; //0x8
    ULONG dwBuildNumber; //0xc
    ULONG dwPlatformId; //0x10
    CHAR szCSDVersion[128]; //0x14
};

struct OSVERSIONINFOW {
    ULONG dwOSVersionInfoSize; //0x0
    ULONG dwMajorVersion; //0x4
    ULONG dwMinorVersion; //0x8
    ULONG dwBuildNumber; //0xc
    ULONG dwPlatformId; //0x10
    WCHAR szCSDVersion[128]; //0x14
};

struct OVERLAPPED {
    ULONG_PTR Internal; //0x0
    ULONG_PTR InternalHigh; //0x8
    ULONG Offset; //0x10
    ULONG OffsetHigh; //0x14
    PVOID Pointer; //0x10
    HANDLE hEvent; //0x18
};

struct PROCESSENTRY32 {
    ULONG dwSize; //0x0
    ULONG cntUsage; //0x4
    ULONG th32ProcessID; //0x8
    ULONG_PTR th32DefaultHeapID; //0x10
    ULONG th32ModuleID; //0x18
    ULONG cntThreads; //0x1c
    ULONG th32ParentProcessID; //0x20
    LONG pcPriClassBase; //0x24
    ULONG dwFlags; //0x28
    CHAR szExeFile[260]; //0x2c
};

struct PROCESSENTRY32W {
    ULONG dwSize; //0x0
    ULONG cntUsage; //0x4
    ULONG th32ProcessID; //0x8
    ULONG_PTR th32DefaultHeapID; //0x10
    ULONG th32ModuleID; //0x18
    ULONG cntThreads; //0x1c
    ULONG th32ParentProcessID; //0x20
    LONG pcPriClassBase; //0x24
    ULONG dwFlags; //0x28
    WCHAR szExeFile[260]; //0x2c
};

struct PROCESS_INFORMATION {
    HANDLE hProcess; //0x0
    HANDLE hThread; //0x8
    ULONG dwProcessId; //0x10
    ULONG dwThreadId; //0x14
};

struct PROCESS_MEMORY_COUNTERS {
    ULONG cb; //0x0
    ULONG PageFaultCount; //0x4
    SIZE_T PeakWorkingSetSize; //0x8
    SIZE_T WorkingSetSize; //0x10
    SIZE_T QuotaPeakPagedPoolUsage; //0x18
    SIZE_T QuotaPagedPoolUsage; //0x20
    SIZE_T QuotaPeakNonPagedPoolUsage; //0x28
    SIZE_T QuotaNonPagedPoolUsage; //0x30
    SIZE_T PagefileUsage; //0x38
    SIZE_T PeakPagefileUsage; //0x40
};

struct QUERY_SERVICE_CONFIGA {
    ULONG dwServiceType; //0x0
    ULONG dwStartType; //0x4
    ULONG dwErrorControl; //0x8
    CHAR* lpBinaryPathName; //0x10
    CHAR* lpLoadOrderGroup; //0x18
    ULONG dwTagId; //0x20
    CHAR* lpDependencies; //0x28
    CHAR* lpServiceStartName; //0x30
    CHAR* lpDisplayName; //0x38
};

struct QUERY_SERVICE_CONFIGW {
    ULONG dwServiceType; //0x0
    ULONG dwStartType; //0x4
    ULONG dwErrorControl; //0x8
    WCHAR* lpBinaryPathName; //0x10
    WCHAR* lpLoadOrderGroup; //0x18
    ULONG dwTagId; //0x20
    WCHAR* lpDependencies; //0x28
    WCHAR* lpServiceStartName; //0x30
    WCHAR* lpDisplayName; //0x38
};

struct RECT {
    LONG left; //0x0
    LONG top; //0x4
    LONG right; //0x8
    LONG bottom; //0xc
};

struct SECURITY_ATTRIBUTES {
    ULONG nLength; //0x0
    PVOID lpSecurityDescriptor; //0x8
    BOOL bInheritHandle; //0x10
};

struct SERVICE_STATUS {
    ULONG dwServiceType; //0x0
    ULONG dwCurrentState; //0x4
    ULONG dwControlsAccepted; //0x8
    ULONG dwWin32ExitCode; //0xc
    ULONG dwServiceSpecificExitCode; //0x10
    ULONG dwCheckPoint; //0x14
    ULONG dwWaitHint; //0x18
};

struct SID_IDENTIFIER_AUTHORITY {
    UCHAR Value[6]; //0x0
};

struct SOCKADDR {
    USHORT sa_family; //0x0
    CHAR sa_data[14]; //0x2
};

struct STARTUPINFOA {
    ULONG cb; //0x0
    CHAR* lpReserved; //0x8
    CHAR* lpDesktop; //0x10
    CHAR* lpTitle; //0x18
    ULONG dwX; //0x20
    ULONG dwY; //0x24
    ULONG dwXSize; //0x28
    ULONG dwYSize; //0x2c
    ULONG dwXCountChars; //0x30
    ULONG dwYCountChars; //0x34
    ULONG dwFillAttribute; //0x38
    ULONG dwFlags; //0x3c
    USHORT wShowWindow; //0x40
    USHORT cbReserved2; //0x42
    PVOID lpReserved2; //0x48
    HANDLE hStdInput; //0x50
    HANDLE hStdOutput; //0x58
    HANDLE hStdError; //0x60
};

struct STARTUPINFOW {
    ULONG cb; //0x0
    WCHAR* lpReserved; //0x8
    WCHAR* lpDesktop; //0x10
    WCHAR* lpTitle; //0x18
    ULONG dwX; //0x20
    ULONG dwY; //0x24
    ULONG dwXSize; //0x28
    ULONG dwYSize; //0x2c
    ULONG dwXCountChars; //0x30
    ULONG dwYCountChars; //0x34
    ULONG dwFillAttribute; //0x38
    ULONG dwFlags; //0x3c
    USHORT wShowWindow; //0x40
    USHORT cbReserved2; //0x42
    PVOID lpReserved2; //0x48
    HANDLE hStdInput; //0x50
    HANDLE hStdOutput; //0x58
    HANDLE hStdError; //0x60
};

struct SYSTEMTIME {
    USHORT wYear; //0x0
    USHORT wMonth; //0x2
    USHORT wDayOfWeek; //0x4
    USHORT wDay; //0x6
    USHORT wHour; //0x8
    USHORT wMinute; //0xa
    USHORT wSecond; //0xc
    USHORT wMilliseconds; //0xe
};

struct SYSTEM_INFO {
    ULONG dwOemId; //0x0
    USHORT wProcessorArchitecture; //0x0
    USHORT wReserved; //0x2
    ULONG dwPageSize; //0x4
    PVOID lpMinimumApplicationAddress; //0x8
    PVOID lpMaximumApplicationAddress; //0x10
    ULONG_PTR dwActiveProcessorMask; //0x18
    ULONG dwNumberOfProcessors; //0x20
    ULONG dwProcessorType; //0x24
    ULONG dwAllocationGranularity; //0x28
    USHORT wProcessorLevel; //0x2c
    USHORT wProcessorRevision; //0x2e
};

struct THREADENTRY32 {
    ULONG dwSize; //0x0
    ULONG cntUsage; //0x4
    ULONG th32ThreadID; //0x8
    ULONG th32OwnerProcessID; //0xc
    LONG tpBasePri; //0x10
    LONG tpDeltaPri; //0x14
    ULONG dwFlags; //0x18
};

struct TIMEVAL {
    LONG tv_sec; //0x0
    LONG tv_usec; //0x4
};

struct TIME_ZONE_INFORMATION {
    LONG Bias; //0x0
    WCHAR StandardName[32]; //0x4
    struct SYSTEMTIME StandardDate; //0x44
    LONG StandardBias; //0x54
    WCHAR DaylightName[32]; //0x58
    struct SYSTEMTIME DaylightDate; //0x98
    LONG DaylightBias; //0xa8
};

struct WIN32_FIND_DATAA {
    ULONG dwFileAttributes; //0x0
    struct FILETIME ftCreationTime; //0x4
    struct FILETIME ftLastAccessTime; //0xc
    struct FILETIME ftLastWriteTime; //0x14
    ULONG nFileSizeHigh; //0x1c
    ULONG nFileSizeLow; //0x20
    ULONG dwReserved0; //0x24
    ULONG dwReserved1; //0x28
    CHAR cFileName[260]; //0x2c
    CHAR cAlternateFileName[14]; //0x130
};

struct WIN32_FIND_DATAW {
    ULONG dwFileAttributes; //0x0
    struct FILETIME ftCreationTime; //0x4
    struct FILETIME ftLastAccessTime; //0xc
    struct FILETIME ftLastWriteTime; //0x14
    ULONG nFileSizeHigh; //0x1c
    ULONG nFileSizeLow; //0x20
    ULONG dwReserved0; //0x24
    ULONG dwReserved1; //0x28
    WCHAR cFileName[260]; //0x2c
    WCHAR cAlternateFileName[14]; //0x234
};

struct WSADATA {
    USHORT wVersion; //0x0
    USHORT wHighVersion; //0x2
    USHORT iMaxSockets; //0x4
    USHORT iMaxUdpDg; //0x6
    CHAR* lpVendorInfo; //0x8
    CHAR szDescription[257]; //0x10
    CHAR szSystemStatus[129]; //0x111
};
