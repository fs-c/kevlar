#pragma once
// The driver's image as it is in memory (--dump-image), for disassemblers: code that the driver
// unpacked or decrypted, and data it wrote, in a PE file whose sections lie in the file where
// they lie in memory. The headers are those of the driver's file, with the image base where the
// image is mapped and the imports as in the file, so that tools read them. The values that point
// to kernel functions are listed separately, as the driver may have resolved them itself.
#include <cstdint>
#include <string>

class PEFile;

namespace ImageDump {

// Writes Directory/<name> and Directory/<name>.pointers.tsv (lines of RVA, tab and module!name, as
// --program-pointers reads them). False if the image is not mapped or the files cannot be written.
bool Write(const PEFile* Driver, const std::string& Name, uint64_t Base, const std::string& Directory);

}
