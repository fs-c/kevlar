// What the callbacks of ObRegisterCallbacks get.

struct OB_PRE_OPERATION_PARAMETERS {
    ULONG DesiredAccess; //0x0
    ULONG OriginalDesiredAccess; //0x4
    PVOID SourceProcess; //0x8
    PVOID TargetProcess; //0x10
};

struct OB_PRE_OPERATION_INFORMATION {
    ULONG Operation; //0x0
    ULONG Flags; //0x4
    PVOID Object; //0x8
    PVOID ObjectType; //0x10
    PVOID CallContext; //0x18
    struct OB_PRE_OPERATION_PARAMETERS* Parameters; //0x20
};
