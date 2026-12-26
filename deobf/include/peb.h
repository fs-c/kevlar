// What a process has of its modules (x64), as `read` knows it without --structs.

struct LIST_ENTRY {
    struct LIST_ENTRY* Flink; //0x0
    struct LIST_ENTRY* Blink; //0x8
};

struct PEB_LDR_DATA {
    ULONG Length; //0x0
    UCHAR Initialized; //0x4
    PVOID SsHandle; //0x8
    struct LIST_ENTRY InLoadOrderModuleList; //0x10
    struct LIST_ENTRY InMemoryOrderModuleList; //0x20
    struct LIST_ENTRY InInitializationOrderModuleList; //0x30
};

struct PEB {
    UCHAR InheritedAddressSpace; //0x0
    UCHAR ReadImageFileExecOptions; //0x1
    UCHAR BeingDebugged; //0x2
    UCHAR BitField; //0x3
    PVOID Mutant; //0x8
    PVOID ImageBaseAddress; //0x10
    struct PEB_LDR_DATA* Ldr; //0x18
    PVOID ProcessParameters; //0x20
};
