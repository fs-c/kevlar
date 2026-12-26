#include "kernel/callback_lists.h"

#include "engine/engine.h"
#include "engine/memory.h"
#include "exports/static_export_provider.h"
#include "kernel/handlers.h"

#include <cstddef>
#include <map>
#include <mutex>

namespace {

struct RoutineBlock { // EX_CALLBACK_ROUTINE_BLOCK
    uint64_t Rundown, Function, Context;
};
struct RegistryBlock { // CM_CALLBACK_CONTEXT_BLOCK
    LIST_ENTRY Link;
    uint32_t Calls, Reserved;
    uint64_t Cookie, Context, Function;
    UNICODE_STRING Altitude;
    LIST_ENTRY Objects;
};
static_assert(offsetof(RegistryBlock, Cookie) == 0x18 && offsetof(RegistryBlock, Objects) == 0x40);
struct ObjectBlock { // CALLBACK_ENTRY, what the handle points to
    uint16_t Version, Count;
    uint64_t Context;
    UNICODE_STRING Altitude;
};
struct ObjectItem { // CALLBACK_ENTRY_ITEM
    LIST_ENTRY Link;
    uint32_t Operations, Enabled;
    uint64_t Handle, Type, Pre, Post, Rundown;
};
static_assert(sizeof(ObjectBlock) == 0x20 && sizeof(ObjectItem) == 0x40);

struct Slot {
    uint64_t Array = 0; // the pointer to the entry; 0 for one that is linked
};
std::mutex Lock;
std::map<uint64_t, Slot> Entries;

template <typename T> T* Host(uint64_t Address) { return Address ? (T*)UnicornMem::UcToHost(Address) : nullptr; }

template <typename T> std::pair<uint64_t, T*> Create() {
    uint64_t Address = UnicornMem::AllocatePool(UnicornEmu::PrimaryEngine, sizeof(T));
    auto New = Host<T>(Address);
    if (New) memset((void*)New, 0, sizeof(T));
    return { Address, New };
}

void InitializeHead(uint64_t Head) {
    if (auto List = Host<LIST_ENTRY>(Head)) List->Flink = List->Blink = (PLIST_ENTRY)Head;
}

uint64_t Link(uint64_t Head, uint64_t Entry) {
    auto List = Host<LIST_ENTRY>(Head), New = Host<LIST_ENTRY>(Entry);
    auto Last = List ? Host<LIST_ENTRY>((uint64_t)List->Blink) : nullptr;
    if (!New || !Last) return 0;
    New->Flink = (PLIST_ENTRY)Head;
    New->Blink = List->Blink;
    Last->Flink = (PLIST_ENTRY)Entry;
    List->Blink = (PLIST_ENTRY)Entry;
    Entries[Entry] = {};
    return Entry;
}

uint64_t AddRoutine(uint64_t Array, uint64_t Function, uint64_t Context) {
    auto Slots = Host<uint64_t>(Array);
    for (int I = 0; Slots && I < KernelInternals::kMaxNotifyRoutines; I++) {
        if (Slots[I]) continue;
        auto [Address, Block] = Create<RoutineBlock>();
        if (!Block) return 0;
        *Block = { 0, Function, Context };
        Slots[I] = Address | 0xF; // EX_FAST_REF: with the number of references that it can still give away
        Entries[Address] = { Array + I * sizeof(uint64_t) };
        return Address;
    }
    return 0;
}

}

void CallbackLists::Initialize() {
    InitializeHead(UnicornEmu::Internals.RegistryCallbacks);
    for (auto Type : { PsProcessType, PsThreadType }) {
        if (auto HostType = Host<_OBJECT_TYPE>((uint64_t)Type)) HostType->TypeInfo.SupportsObjectCallbacks = 1;
    }
}

uint64_t CallbackLists::CreateObjectHandle(uint16_t Count, uint64_t Context, const std::wstring& Altitude) {
    size_t TextSize = Altitude.size() * sizeof(wchar_t), TextOffset = sizeof(ObjectBlock) + Count * sizeof(ObjectItem);
    uint64_t Address = UnicornMem::AllocatePool(UnicornEmu::PrimaryEngine, TextOffset + TextSize);
    if (auto Block = Host<ObjectBlock>(Address)) {
        *Block = { 0x100, Count, Context, { (USHORT)TextSize, (USHORT)TextSize, (PWSTR)(Address + TextOffset) } };
        memcpy((uint8_t*)Block + TextOffset, Altitude.data(), TextSize);
    }
    return Address;
}

uint64_t CallbackLists::Add(const Callbacks::Registration& R) {
    auto& Internals = UnicornEmu::Internals;
    std::lock_guard Guard(Lock);
    switch (R.Type) {
    case Callbacks::Kind::ProcessNotify: return AddRoutine(Internals.ProcessNotify, R.Routine, 0);
    case Callbacks::Kind::ProcessNotifyEx: return AddRoutine(Internals.ProcessNotify, R.Routine, 2);
    case Callbacks::Kind::ThreadNotify: return AddRoutine(Internals.ThreadNotify, R.Routine, R.Flags);
    case Callbacks::Kind::ImageNotify: return AddRoutine(Internals.ImageNotify, R.Routine, 0);
    case Callbacks::Kind::Registry: {
        if (!Internals.RegistryCallbacks) return 0;
        auto [Address, Block] = Create<RegistryBlock>();
        if (!Block) return 0;
        Block->Cookie = R.Handle;
        Block->Context = R.Context;
        Block->Function = R.Routine;
        InitializeHead(Address + offsetof(RegistryBlock, Objects));
        return Link(Internals.RegistryCallbacks, Address);
    }
    case Callbacks::Kind::Object: {
        auto Block = Host<ObjectBlock>(R.Handle);
        for (uint16_t I = 0; Block && I < Block->Count; I++) {
            auto Item = (ObjectItem*)(Block + 1) + I;
            if (Item->Handle) continue;
            uint64_t Address = R.Handle + sizeof(ObjectBlock) + I * sizeof(ObjectItem);
            *Item = { .Link = {},
                .Operations = R.Operations,
                .Enabled = 1,
                .Handle = R.Handle,
                .Type = R.ObjectType,
                .Pre = R.Routine,
                .Post = R.PostRoutine,
                .Rundown = 0 };
            return Link(R.ObjectType + offsetof(_OBJECT_TYPE, CallbackList), Address);
        }
        return 0;
    }
    default: return 0;
    }
}

void CallbackLists::Remove(uint64_t Entry) {
    std::lock_guard Guard(Lock);
    auto It = Entries.find(Entry);
    if (It == Entries.end()) return;
    if (uint64_t Array = It->second.Array) {
        if (auto Slot = Host<uint64_t>(Array)) *Slot = 0;
    } else if (auto Link = Host<LIST_ENTRY>(Entry)) {
        auto Next = Host<LIST_ENTRY>((uint64_t)Link->Flink), Previous = Host<LIST_ENTRY>((uint64_t)Link->Blink);
        if (Next && Previous) {
            Previous->Flink = Link->Flink;
            Next->Blink = Link->Blink;
        }
    }
    Entries.erase(It);
}
