// DLLs that write down what the loader tells them: told.dll with static thread variables, quiet.dll without them and with QUIET, and
// refusing.dll with REFUSES, which does not want to be loaded.
#include "win32.h"

static char seen[64];
static DWORD length;
static void See(char what) { seen[length++ % (sizeof(seen) - 1)] = what; }

#ifdef TOLD
static void OnTls(void* module, DWORD reason, void* reserved) {
    See('.');
    See("pPTt"[reason]);
}
#include "tls.h"
static __declspec(thread) DWORD mine = 7;
__declspec(dllexport) DWORD* MineOfDll(void) { return &mine; }
__declspec(dllexport) const char* Told(void) { return seen; }
#else
__declspec(dllexport) const char* Seen(void) { return seen; }
#endif

int start(void* module, DWORD reason, void* reserved) {
    See("pPTt"[reason]);
#ifdef REFUSES
    return 0;
#endif
    if (reason == 0) { // the process ends
        DWORD written, since = GetTickCount();
        while (GetTickCount() - since < 30) {} // nobody stops the thread meanwhile
        seen[length] = '\n';
        WriteFile(GetStdHandle(-11), seen, length + 1, &written, 0);
    }
    return 1;
}
