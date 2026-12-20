#include "nt/common.h"
#include "kernel/rtl/rtl_string.h"

NTSTATUS h_RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString) {
    auto HostDest = UcPtr(DestinationString);
    if (!HostDest) return (NTSTATUS)0xC0000005;
    if (!SourceString) {
        HostDest->Length = 0;
        HostDest->MaximumLength = 0;
        HostDest->Buffer = nullptr;
        return STATUS_SUCCESS;
    }
    auto HostSrc = UcPtr((PWSTR)SourceString);
    if (!HostSrc) return (NTSTATUS)0xC0000005;
    size_t Len = wcslen(HostSrc);
    HostDest->Length = (USHORT)(Len * sizeof(wchar_t));
    HostDest->MaximumLength = (USHORT)((Len + 1) * sizeof(wchar_t));
    HostDest->Buffer = (PWSTR)SourceString;
    return STATUS_SUCCESS;
}

void h_RtlInitAnsiString(STRING* DestinationString, const char* SourceString) {
    auto HostDest = UcPtr(DestinationString);
    if (SourceString) {
        auto HostSrc = UcPtr((char*)SourceString);
        size_t Len = strlen(HostSrc);
        HostDest->Length = (USHORT)Len;
        HostDest->MaximumLength = (USHORT)(Len + 1);
        HostDest->Buffer = (char*)SourceString;
    } else {
        HostDest->Length = 0;
        HostDest->MaximumLength = 0;
        HostDest->Buffer = nullptr;
    }
}

void h_RtlFreeAnsiString(STRING* AnsiString) {
    auto HostStr = UcPtr(AnsiString);
    HostStr->Length = 0;
    HostStr->MaximumLength = 0;
    HostStr->Buffer = nullptr;
}

NTSTATUS h_RtlDuplicateUnicodeString(int Flags, const UNICODE_STRING* Source, UNICODE_STRING* Destination) {
    auto HostSrc = UcPtr((UNICODE_STRING*)Source);
    auto HostDst = UcPtr(Destination);

    if ((Flags & ~3) != 0 || !Destination) return (NTSTATUS)0xC000000D;

    bool AddNul = (Flags & 1) != 0;
    bool AllocEmpty = (Flags & 2) != 0;

    if (AllocEmpty && !AddNul) return (NTSTATUS)0xC000000D;

    USHORT Length = 0;
    wchar_t* SrcBufHost = nullptr;
    if (HostSrc) {
        Length = HostSrc->Length;
        if (HostSrc->Buffer) SrcBufHost = UcPtr(HostSrc->Buffer);
    }

    if (AddNul && Length == 0xFFFE) return (NTSTATUS)0xC0000106;

    USHORT MaxLen = AddNul ? (USHORT)(Length + 2) : Length;
    if (!AllocEmpty && !Length) MaxLen = 0;

    wchar_t* DstBufUc = nullptr;
    if (MaxLen) {
        uint64_t BufAddr = UnicornMem::AllocatePool(CurrentEngine(), MaxLen);
        if (!BufAddr) return (NTSTATUS)0xC0000017;
        DstBufUc = (wchar_t*)BufAddr;
        auto DstBufHost = (wchar_t*)UnicornMem::UcToHost(BufAddr);
        if (Length && SrcBufHost && DstBufHost) memcpy(DstBufHost, SrcBufHost, Length);
        if (AddNul && DstBufHost) DstBufHost[(unsigned)Length >> 1] = 0;
    }

    HostDst->MaximumLength = MaxLen;
    HostDst->Length = Length;
    HostDst->Buffer = DstBufUc;

    Logger::Log("{CYN}\tRtlDuplicateUnicodeString : %ls = 0{RESET}\n", SrcBufHost ? SrcBufHost : L"(null)");
    return STATUS_SUCCESS;
}

void h_RtlCopyUnicodeString(PUNICODE_STRING Dest, PUNICODE_STRING Src) {
    auto HostDest = UcPtr(Dest);
    auto HostSrc = UcPtr(Src);
    UNICODE_STRING LocalSrc = *HostSrc;
    LocalSrc.Buffer = UcPtr(LocalSrc.Buffer);
    auto HostDestBuf = UcPtr(HostDest->Buffer);
    USHORT CopyLen = LocalSrc.Length;
    if (CopyLen > HostDest->MaximumLength - sizeof(wchar_t)) CopyLen = HostDest->MaximumLength - sizeof(wchar_t);
    if (HostDestBuf && LocalSrc.Buffer) {
        memcpy(HostDestBuf, LocalSrc.Buffer, CopyLen);
        HostDestBuf[CopyLen / sizeof(wchar_t)] = 0;
    }
    HostDest->Length = CopyLen;
}

// Appends Bytes bytes of text to Dest, with a terminator if there is room for it. The text may
// overlap Dest's buffer.
static NTSTATUS AppendText(PUNICODE_STRING GuestDest, const wchar_t* Text, size_t Bytes, const char* Api) {
    auto Dest = UcPtr(GuestDest);
    if (!Dest) return STATUS_ACCESS_VIOLATION;
    std::wstring Shown = Text ? std::wstring(Text, Bytes / sizeof(wchar_t)) : L"(null)"; // before the text may move
    NTSTATUS Status = STATUS_SUCCESS;
    if (Bytes) {
        auto Buffer = UcPtr(Dest->Buffer);
        if (Dest->Length + Bytes > Dest->MaximumLength) Status = STATUS_BUFFER_TOO_SMALL;
        else if (!Buffer || !Text) Status = STATUS_ACCESS_VIOLATION;
        else {
            memmove((uint8_t*)Buffer + Dest->Length, Text, Bytes);
            Dest->Length = (USHORT)(Dest->Length + Bytes);
            if (Dest->Length + sizeof(wchar_t) <= Dest->MaximumLength) Buffer[Dest->Length / sizeof(wchar_t)] = 0;
        }
    }
    Logger::Log("{CYN}\t%s: %ls -> 0x%08x{RESET}\n", Api, Shown.c_str(), Status);
    return Status;
}

NTSTATUS h_RtlAppendUnicodeToString(PUNICODE_STRING Destination, PCWSTR Source) {
    auto Text = UcPtr((PWSTR)Source);
    // As RtlInitUnicodeString() would count it.
    size_t Bytes = Text ? std::min<size_t>(wcslen(Text) * sizeof(wchar_t), 0xFFFC) : 0;
    return AppendText(Destination, Text, Bytes, "RtlAppendUnicodeToString");
}

NTSTATUS h_RtlAppendUnicodeStringToString(PUNICODE_STRING Destination, PUNICODE_STRING Source) {
    auto Src = UcPtr(Source);
    if (!Src) return STATUS_ACCESS_VIOLATION;
    return AppendText(Destination, Src->Length ? UcPtr(Src->Buffer) : nullptr, Src->Length, "RtlAppendUnicodeStringToString");
}

// Like the Rtl functions: the difference of the first characters that differ, else of the
// lengths. Case is folded for ASCII only.
template <class Char> static LONG CompareText(const Char* A, size_t LengthA, const Char* B, size_t LengthB, bool IgnoreCase) {
    for (size_t I = 0; I < std::min(LengthA, LengthB); I++) {
        auto Ca = (std::make_unsigned_t<Char>)A[I], Cb = (std::make_unsigned_t<Char>)B[I];
        if (IgnoreCase) {
            if (Ca >= 'a' && Ca <= 'z') Ca -= 'a' - 'A';
            if (Cb >= 'a' && Cb <= 'z') Cb -= 'a' - 'A';
        }
        if (Ca != Cb) return (LONG)Ca - (LONG)Cb;
    }
    return (LONG)LengthA - (LONG)LengthB;
}

LONG h_RtlCompareUnicodeString(PUNICODE_STRING Str1, PUNICODE_STRING Str2, BOOLEAN CaseInsensitive) {
    auto A = ReadUnicodeString(Str1), B = ReadUnicodeString(Str2);
    LONG Result = CompareText((const char16_t*)A.data(), A.size(), (const char16_t*)B.data(), B.size(), CaseInsensitive);
    Logger::Log("{CYN}\tComparing %ls to %ls -> %d{RESET}\n", A.c_str(), B.c_str(), Result);
    return Result;
}

BOOLEAN h_RtlEqualUnicodeString(PUNICODE_STRING Str1, PUNICODE_STRING Str2, BOOLEAN CaseInsensitive) {
    return h_RtlCompareUnicodeString(Str1, Str2, CaseInsensitive) == 0;
}

void h_RtlFreeUnicodeString(PUNICODE_STRING UnicodeString) {
    auto HostStr = UcPtr(UnicodeString);
    HostStr->Buffer = nullptr;
    HostStr->Length = 0;
    HostStr->MaximumLength = 0;
}

static std::string ReadAnsiString(STRING* GuestString) {
    auto Host = UcPtr(GuestString);
    if (!Host || !Host->Buffer || !Host->Length) return {};
    return std::string(UcPtr(Host->Buffer), Host->Length);
}

LONG h_RtlCompareString(const STRING* String1, const STRING* String2, BOOLEAN CaseInSensitive) {
    auto A = ReadAnsiString((STRING*)String1), B = ReadAnsiString((STRING*)String2);
    LONG Result = CompareText(A.data(), A.size(), B.data(), B.size(), CaseInSensitive);
    Logger::Log("{CYN}\tComparing %s to %s -> %d{RESET}\n", A.c_str(), B.c_str(), Result);
    return Result;
}

// Stores text in a STRING or UNICODE_STRING, with a terminator if there is room for it.
template <class String, class Char> static NTSTATUS StoreString(String* GuestDest, const std::basic_string<Char>& Text, bool Allocate) {
    auto Dest = UcPtr(GuestDest);
    if (!Dest) return STATUS_ACCESS_VIOLATION;
    size_t Bytes = Text.size() * sizeof(Char);
    if (Bytes + sizeof(Char) > 0xFFFF) return STATUS_INVALID_PARAMETER;
    if (Allocate) {
        Dest->Buffer = (Char*)UnicornMem::AllocatePool(CurrentEngine(), Bytes + sizeof(Char));
        if (!Dest->Buffer) return STATUS_NO_MEMORY;
        Dest->MaximumLength = (USHORT)(Bytes + sizeof(Char));
    }
    auto Buffer = UcPtr(Dest->Buffer);
    size_t Copied = std::min<size_t>(Bytes, Dest->MaximumLength);
    if (Buffer) {
        memcpy(Buffer, Text.data(), Copied);
        if (Copied + sizeof(Char) <= Dest->MaximumLength) Buffer[Copied / sizeof(Char)] = 0;
    }
    Dest->Length = (USHORT)Copied;
    return Copied < Bytes ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

NTSTATUS h_RtlAnsiStringToUnicodeString(PUNICODE_STRING Dest, STRING* Src, BOOLEAN AllocDest) {
    return StoreString(Dest, Widen(ReadAnsiString(Src)), AllocDest);
}
NTSTATUS h_RtlUnicodeStringToAnsiString(STRING* Dest, PUNICODE_STRING Src, BOOLEAN AllocDest) {
    return StoreString(Dest, Narrow(ReadUnicodeString(Src)), AllocDest);
}

NTSTATUS h_RtlMultiByteToUnicodeN(
    PWCH UnicodeString, ULONG MaxBytesInUnicodeString, PULONG BytesInUnicodeString, const CHAR* MultiByteString, ULONG BytesInMultiByteString) {
    auto HostOut = UcPtr(UnicodeString);
    auto HostIn = UcPtr((CHAR*)MultiByteString);
    if (!HostOut || !HostIn) return STATUS_ACCESS_VIOLATION;
    // One character per byte: the source may contain terminators and need not be valid UTF-8.
    ULONG Count = std::min<ULONG>(MaxBytesInUnicodeString / sizeof(wchar_t), BytesInMultiByteString);
    for (ULONG I = 0; I < Count; I++) HostOut[I] = (unsigned char)HostIn[I];
    if (auto HostBytes = UcPtr(BytesInUnicodeString)) *HostBytes = Count * sizeof(wchar_t);
    Logger::Log("{GRY}\tRtlMultiByteToUnicodeN: %s{RESET}\n", std::string(HostIn, strnlen(HostIn, BytesInMultiByteString)).c_str());
    return STATUS_SUCCESS;
}
