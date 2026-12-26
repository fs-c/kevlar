#include "app/requests.h"

#include "base/problems.h"
#include "engine/memory.h"
#include "env/drivers.h"
#include "user/library.h"
#include "user/process.h"
#include "win32/win32.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <unistd.h>

namespace {

bool Refuse(const std::string& Option, const std::string& Why) {
    Problems::Add("start", Option + ": " + Why);
    return false;
}

bool IsDirectory(const char* Option, const std::string& Path) {
    std::error_code Error;
    return Path.empty() || std::filesystem::is_directory(Path, Error) || Refuse(Option, "there is no directory " + Path);
}

bool IsReadable(const char* Option, const std::string& Path) {
    std::error_code Error;
    if (Path.empty()) return true;
    if (std::filesystem::is_directory(Path, Error)) return Refuse(Option, Path + " is a directory");
    return access(Path.c_str(), R_OK) == 0 || Refuse(Option, "cannot read " + Path + ": " + strerror(errno));
}

// An image that a place can be in.
struct Image {
    std::string Name;
    uint64_t Size;
    std::optional<uint64_t> Rva; // of the place; nothing if the image does not have the export
};

std::optional<Image> FindImage(const Drivers::Place& Place) {
    for (auto D : Drivers::All()) {
        if (!Drivers::IsIn(Place, *D)) continue;
        auto Address = Drivers::AddressOf(Place, *D);
        return Image{ D->Name, D->Size, Address ? std::optional(*Address - D->Base) : std::nullopt };
    }
    for (auto P : User::Processes()) {
        UnicornMem::InSpace Space(P->Pid);
        for (auto L : User::Modules()) {
            if (_stricmp(L->Name.c_str(), Place.Driver.c_str()) != 0) continue;
            if (Place.Export.empty()) return Image{ L->Name, L->Size, Place.Offset };
            auto Export = User::FindExport(*L, Place.Export);
            // A forwarder leads to another image, whose size is not looked at.
            if (Export.Address && Export.In != L) return Image{ L->Name, UINT64_MAX, 0 };
            return Image{ L->Name, L->Size, Export.Address ? std::optional(Export.Address - L->Base + Place.Offset) : std::nullopt };
        }
    }
    return std::nullopt; // drivers and DLLs can still be loaded
}

// OnlyExport: the place may be outside the image, for an end that is never reached.
bool CheckPlace(const char* Option, const Drivers::Place& Place, bool OnlyExport = false) {
    auto In = FindImage(Place);
    if (!In)
        return !Place.Driver.empty() || OnlyExport || Refuse(Option, Drivers::TextOf(Place) + " is a place in the first driver, and there is none");
    if (!In->Rva) return Refuse(Option, In->Name + " does not export " + Place.Export);
    if (*In->Rva < In->Size || OnlyExport) return true;
    char Size[24];
    snprintf(Size, sizeof(Size), "0x%llx", (unsigned long long)In->Size);
    return Refuse(Option, Drivers::TextOf(Place) + " is not in " + In->Name + ", which has " + Size + " bytes");
}

}

bool Requests::CheckFiles(const Options& Options) {
    if (!IsDirectory("--modules", Options.ModuleDirectory) || !IsDirectory("--dlls", Options.DllDirectory)) return false;
    return std::all_of(Options.Programs.begin(), Options.Programs.end(),
        [](auto& Program) { return IsReadable("--program", Program.Program) && IsReadable("--program-pointers", Program.PointerFile); });
}

bool Requests::CheckPlaces(const Options& Options) {
    for (auto P : User::Processes())
        if (P->Options.EntryRva >= P->Program->Size)
            return Refuse("--program-entry", "that is not in " + P->Program->Name + ", which has " + std::to_string(P->Program->Size) + " bytes");
    for (auto& Place : Options.TracedRoutines)
        if (!CheckPlace("--trace-routine", Place)) return false;
    return std::all_of(Options.Recordings.begin(), Options.Recordings.end(),
        [](auto& Asked) { return CheckPlace("--record", Asked.Routine) && CheckPlace("--record", Asked.Place, true); });
}
