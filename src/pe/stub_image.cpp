#include "pe/stub_image.h"

#include "win32/win32.h"

#include <algorithm>

std::vector<uint8_t> BuildStubImage(const StubImageOptions& Options) {
    constexpr uint32_t kPage = 0x1000;
    std::vector<uint8_t> Image(2 * kPage);
    auto Dos = (PIMAGE_DOS_HEADER)Image.data();
    Dos->e_magic = IMAGE_DOS_SIGNATURE;
    Dos->e_lfanew = 0x80;
    auto Nt = (PIMAGE_NT_HEADERS)(Image.data() + Dos->e_lfanew);
    Nt->Signature = IMAGE_NT_SIGNATURE;
    Nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    Nt->FileHeader.NumberOfSections = 1;
    Nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    Nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | (Options.Dll ? 0x2000 /* IMAGE_FILE_DLL */ : 0);
    auto& Optional = Nt->OptionalHeader;
    Optional.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    Optional.SizeOfCode = kPage;
    Optional.BaseOfCode = kPage;
    Optional.ImageBase = Options.ImageBase;
    Optional.SectionAlignment = Optional.FileAlignment = kPage;
    Optional.SizeOfImage = Options.ClaimedSize ? Options.ClaimedSize : 2 * kPage;
    Optional.SizeOfHeaders = kPage;
    Optional.Subsystem = Options.Subsystem;
    Optional.MajorOperatingSystemVersion = Optional.MajorSubsystemVersion = 10;
    Optional.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    auto Section = IMAGE_FIRST_SECTION(Nt);
    memcpy(Section->Name, ".text", 5);
    Section->Misc.VirtualSize = Section->VirtualAddress = Section->SizeOfRawData = Section->PointerToRawData = kPage;
    Section->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE;
    std::fill(Image.begin() + kPage, Image.end(), 0xC3);
    return Image;
}
