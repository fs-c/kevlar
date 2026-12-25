// What programs expect to find in the registry of any Windows.
#include "env/kuser_shared_data.h"
#include "env/virtual_registry.h"
#include "user/handlers.h"

#include <variant>

static void AddUsual(const std::wstring& Key, const std::vector<std::pair<const wchar_t*, std::variant<std::wstring, uint32_t>>>& Values) {
    VirtualReg::CreateKey(Key);
    for (auto& [Name, Value] : Values) {
        if (VirtualReg::ReadValue(Key, Name)) continue; // a user's own registry comes first
        constexpr ULONG kText = 1;
        if (auto Text = std::get_if<std::wstring>(&Value)) VirtualReg::WriteString(Key, Name, kText, *Text);
        else VirtualReg::WriteDword(Key, Name, std::get<uint32_t>(Value));
    }
}

void User::AddRegistryDefaults() {
    const std::wstring Software = L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\",
                       Control = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\";
    const auto Build = std::to_wstring(Kusd::kBuildNumber);
    AddUsual(Software + L"Windows NT\\CurrentVersion",
        { { L"ProductName", L"Windows 10 Pro" }, { L"CurrentVersion", L"6.3" }, { L"CurrentMajorVersionNumber", 10u },
            { L"CurrentMinorVersionNumber", 0u }, { L"CurrentBuild", Build }, { L"CurrentBuildNumber", Build },
            { L"CurrentType", L"Multiprocessor Free" }, { L"DisplayVersion", L"24H2" }, { L"EditionID", L"Professional" },
            { L"InstallationType", L"Client" }, { L"SystemRoot", L"C:\\Windows" } });
    AddUsual(Software + L"Windows NT\\CurrentVersion\\Fonts", {});
    AddUsual(Software + L"Windows\\CurrentVersion",
        { { L"ProgramFilesDir", L"C:\\Program Files" }, { L"ProgramFilesDir (x86)", L"C:\\Program Files (x86)" },
            { L"ProgramW6432Dir", L"C:\\Program Files" }, { L"CommonFilesDir", L"C:\\Program Files\\Common Files" },
            { L"CommonFilesDir (x86)", L"C:\\Program Files (x86)\\Common Files" }, { L"CommonW6432Dir", L"C:\\Program Files\\Common Files" } });
    for (auto Name : { L"ComputerName", L"ActiveComputerName" }) AddUsual(Control + L"ComputerName\\" + Name, { { L"ComputerName", L"DESKTOP" } });
}
