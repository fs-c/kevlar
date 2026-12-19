#include "pe/stub_image.h"

#include "win32/win32.h"

#include <algorithm>

std::vector<uint8_t> BuildStubImage(const StubImageOptions& options) {
    constexpr uint32_t kPage = 0x1000;
    std::vector<uint8_t> image(2 * kPage);
    auto dos = (PIMAGE_DOS_HEADER)image.data();
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto nt = (PIMAGE_NT_HEADERS)(image.data() + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | (options.Dll ? 0x2000 /* IMAGE_FILE_DLL */ : 0);
    auto& optional = nt->OptionalHeader;
    optional.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    optional.SizeOfCode = kPage;
    optional.BaseOfCode = kPage;
    optional.ImageBase = options.ImageBase;
    optional.SectionAlignment = optional.FileAlignment = kPage;
    optional.SizeOfImage = options.ClaimedSize ? options.ClaimedSize : 2 * kPage;
    optional.SizeOfHeaders = kPage;
    optional.Subsystem = options.Subsystem;
    optional.MajorOperatingSystemVersion = optional.MajorSubsystemVersion = 10;
    optional.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    auto section = IMAGE_FIRST_SECTION(nt);
    memcpy(section->Name, ".text", 5);
    section->Misc.VirtualSize = section->VirtualAddress = section->SizeOfRawData = section->PointerToRawData = kPage;
    section->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE;
    std::fill(image.begin() + kPage, image.end(), 0xC3);
    return image;
}
