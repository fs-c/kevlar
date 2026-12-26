// The page that the kernel shares with all processes, at 0xfffff78000000000: the fields that are at
// the same place in all versions, times as the 64-bit values that they are read as.

struct KUSER_SHARED_DATA {
    ULONG TickCountLowDeprecated; //0x0
    ULONG TickCountMultiplier; //0x4
    ULONGLONG InterruptTime; //0x8
    ULONGLONG SystemTime; //0x14
    ULONGLONG TimeZoneBias; //0x20
    USHORT ImageNumberLow; //0x2c
    USHORT ImageNumberHigh; //0x2e
    WCHAR NtSystemRoot[260]; //0x30
    ULONG NtBuildNumber; //0x260
    ULONG NtProductType; //0x264
    ULONG NtMajorVersion; //0x26c
    ULONG NtMinorVersion; //0x270
    UCHAR ProcessorFeatures[64]; //0x274
    UCHAR KdDebuggerEnabled; //0x2d4
    ULONG NumberOfPhysicalPages; //0x2e8
    ULONGLONG TickCount; //0x320
};
