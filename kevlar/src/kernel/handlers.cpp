#include "kernel/handlers.h"

void Kernel::RegisterHandlers() {
    RegisterDbgBugcheck();
    RegisterDbgMisc();
    RegisterDbgPrint();
    RegisterExEvent();
    RegisterExMisc();
    RegisterExPool();
    RegisterExPushlock();
    RegisterExSync();
    RegisterDriverLoader();
    RegisterFltFilter();
    RegisterHal();
    RegisterIoDevice();
    RegisterIoIrp();
    RegisterKeApc();
    RegisterKeEvent();
    RegisterKeMisc();
    RegisterKeSync();
    RegisterKeTimer();
    RegisterMmMdl();
    RegisterMmPool();
    RegisterMmVirtual();
    RegisterNtFile();
    RegisterNtMemory();
    RegisterNtQuery();
    RegisterNtRegistry();
    RegisterCmCallback();
    RegisterObDirectory();
    RegisterObObject();
    RegisterPsProcess();
    RegisterSeToken();
    RegisterCrtString();
    RegisterRtlMisc();
    RegisterRtlRegistry();
    RegisterRtlString();
}
