// Calls an imported function without a handler.
#include "win32.h"
IMPORT SIZE_T KevlarNoSuchFunction(int);

void start(void) { ExitProcess(KevlarNoSuchFunction(1) == 0 ? 42 : 1); }
