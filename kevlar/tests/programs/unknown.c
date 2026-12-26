// Calls an imported function without a handler, and one with a flag that its handler does not know.
#include "win32.h"
IMPORT SIZE_T KevlarNoSuchFunction(int);

IMPORT int LCMapStringW(DWORD locale, DWORD flags, const unsigned short* text, int count, unsigned short* out, int size);

void start(void) {
    unsigned short key[8];
    LCMapStringW(0x409, 0x400 /* LCMAP_SORTKEY */, L"text", -1, key, 8);
    ExitProcess(KevlarNoSuchFunction(1) == 0 ? 42 : 1);
}
