// What a program finds and leaves in the file system and the registry, and memory that it maps from files.
#include "win32.h"

#define EXPECT(condition)                                                                                                                            \
    do {                                                                                                                                             \
        if (!(condition)) ExitProcess(1000 + __LINE__);                                                                                              \
    } while (0)
#define FAILS(call, error) EXPECT(!(call) && GetLastError() == (error))
#define NO_FILE ((HANDLE) - 1)
#define MACHINE ((HANDLE)0xFFFFFFFF80000002)

static DWORD count;
static long long where;

static int Same(const char* a, const char* b, int size) {
    for (int i = 0; i < size; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

static void Files(void) {
    char text[16];
    unsigned short path[64];
    HANDLE file = CreateFileA("C:\\Windows\\Temp\\kevlar.txt", 0xC0000000, 0, 0, 1, 0, 0);
    EXPECT(file != NO_FILE && GetFileType(file) == 1);
    EXPECT(WriteFile(file, "0123456789", 10, &count, 0) && count == 10);
    EXPECT(CreateFileA("C:\\Windows\\Temp\\kevlar.txt", 0x80000000, 0, 0, 1, 0, 0) == NO_FILE && GetLastError() == 80);
    EXPECT(
        SetFilePointerEx(file, -4, &where, 2) && where == 6 && ReadFile(file, text, sizeof(text), &count, 0) && count == 4 && Same(text, "6789", 4));
    EXPECT(ReadFile(file, text, sizeof(text), &count, 0) && count == 0);
    EXPECT(SetFilePointerEx(file, 8, 0, 0) && SetEndOfFile(file) && GetFileSizeEx(file, &where) && where == 8);
    EXPECT(GetFinalPathNameByHandleW(file, path, 64, 0) == 30 && path[2] == '?' && path[4] == 'C' && path[29] == 't');
    EXPECT(NtClose((HANDLE)((SIZE_T)file | 3)) == 0); // the lowest bits do not count
    FAILS(ReadFile(file, text, 1, &count, 0), 6);

    char directory[32];
    EXPECT(SetCurrentDirectoryA("C:\\Windows\\Temp") && GetCurrentDirectoryA(sizeof(directory), directory) == 15);
    EXPECT(GetFileAttributesA("KEVLAR.TXT") != 0xFFFFFFFF && GetFileAttributesA("..\\Temp\\kevlar.txt") != 0xFFFFFFFF);
    EXPECT(GetFileAttributesA(".") & 0x10);
    FAILS(SetCurrentDirectoryA("missing"), 2);
}

static void Mappings(void) {
    char text[8];
    HANDLE file = CreateFileA("kevlar.txt", 0xC0000000, 0, 0, 3, 0, 0), mapping = CreateFileMappingA(file, 0, 4, 0, 0, 0);
    char *view = MapViewOfFile(mapping, 6, 0, 0, 0), *copy = MapViewOfFile(mapping, 1, 0, 0, 0);
    EXPECT(view && copy && view != copy && Same(view, "01234567", 8) && !view[8]);
    view[0] = 'A';
    copy[1] = 'B'; // nobody else sees that
    EXPECT(copy[1] == 'B' && view[1] == '1' && FlushViewOfFile(view, 0));
    EXPECT(ReadFile(file, text, 8, &count, 0) && count == 8 && Same(text, "A1234567", 8));
    view[7] = 'Z';
    EXPECT(CloseHandle(mapping) && UnmapViewOfFile(view) && UnmapViewOfFile(copy));
    FAILS(UnmapViewOfFile(view), 487);
    EXPECT(SetFilePointerEx(file, 0, 0, 0) && ReadFile(file, text, 8, &count, 0) && Same(text, "A123456Z", 8));
    EXPECT(CloseHandle(file) && DeleteFileA("kevlar.txt") && GetFileAttributesA("kevlar.txt") == 0xFFFFFFFF);

    HANDLE shared = CreateFileMappingA(NO_FILE, 0, 4, 0, 0x20000, "Local\\KevlarMapping");
    EXPECT(shared && GetLastError() == 0 && CreateFileMappingA(NO_FILE, 0, 4, 0, 0x1000, "KevlarMapping") && GetLastError() == 183);
    HANDLE again = OpenFileMappingA(6, 0, "Global\\KevlarMapping");
    char *first = MapViewOfFile(shared, 6, 0, 0, 0), *second = MapViewOfFile(again, 6, 0, 0x10000, 0x1000);
    EXPECT(again && first && second);
    second[5] = 9;
    EXPECT(first[0x10005] == 9);
    FAILS(MapViewOfFile(shared, 6, 0, 0x100, 0), 1132);
    FAILS(OpenFileMappingA(6, 0, "KevlarMissing"), 2);
    FAILS(CreateFileMappingA(NO_FILE, 0, 4, 0, 0, 0), 87);
}

static void Registry(void) {
    HANDLE key = 0, again = 0;
    DWORD how = 0, type = 0, size = 4;
    char text[32];
    EXPECT(RegCreateKeyExA(MACHINE, "SOFTWARE\\Kevlar\\Test", 0, 0, 0, 0xF003F, 0, &key, &how) == 0 && how == 1);
    EXPECT(RegSetValueExA(key, "Name", 0, 1, "value", 6) == 0);
    EXPECT(RegOpenKeyExA(MACHINE, "software\\kevlar\\TEST", 0, 0x20019, &again) == 0);
    EXPECT(RegQueryValueExA(again, "name", 0, &type, text, &size) == 234 && size == 6);
    EXPECT(RegQueryValueExA(again, "name", 0, &type, text, &size) == 0 && type == 1 && Same(text, "value", 6));
    EXPECT(RegQueryValueExA(again, "missing", 0, &type, text, &size) == 2);
    EXPECT(RegCloseKey(key) == 0 && RegCloseKey(again) == 0);
    EXPECT(RegOpenKeyExA(MACHINE, "SOFTWARE\\Kevlar\\Missing", 0, 0x20019, &key) == 2);
    EXPECT(RegOpenKeyExA(MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, 0x20019, &key) == 0);
    size = sizeof(text);
    EXPECT(RegQueryValueExA(key, "CurrentBuild", 0, 0, text, &size) == 0 && Same(text, "26100", 6));
}

void start(void) {
    Files();
    Mappings();
    Registry();
    EXPECT(WriteFile(GetStdHandle(-11), "files: 1\nfiles: 2", 17, &count, 0) && WriteConsoleA(GetStdHandle(-11), " and 3\n", 7, &count, 0));
    char title[64] = "";
    DWORD size = GetConsoleTitleA(title, sizeof(title));
    EXPECT(size > 9 && Same(title + size - 9, "files.exe", 10));
    EXPECT(SetConsoleTitleA("Some title") && GetConsoleTitleA(title, sizeof(title)) == 10 && Same(title, "Some title", 11));
    EXPECT(GetConsoleTitleA(title, 5) == 0 && Same(title, "Some", 5));
    EXPECT(SetConsoleOutputCP(65001) && GetConsoleOutputCP() == 65001);
    ExitProcess(42);
}
