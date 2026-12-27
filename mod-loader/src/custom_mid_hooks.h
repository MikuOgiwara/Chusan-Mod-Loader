// A fixed-size pool of mid-hooks any mod can install at runtime, at any
// offset it supplies - unlike every other hook in this loader (all
// hardwired in dllmain.cpp for specific known game builds), these are
// generic and mod-driven.
//
// Why a fixed pool: safetyhook::MidHookFn is `void (*)(Context&)` - a
// plain function pointer with no room for a closure or extra parameter,
// so there's no way to tell two installed hooks apart by their
// destination function alone. The fix is the same one dllmain.cpp
// already uses for its 10 built-in screen hooks (kScreenHookTrampolines):
// one distinct, compile-time-generated trampoline function per pool
// slot, each one only knowing its own fixed index. This bounds how many
// custom mid-hooks can exist at once to kMaxCustomMidHooks.
//
// This header knows nothing about mods, crash isolation, or ModAPI -
// just "install/uninstall a raw mid-hook, dispatched through a slot".
// dllmain.cpp's InstallMidHook/UninstallHook (ModAPI-facing) layer mod
// identity and SEH guarding on top of this.

#pragma once

#include <array>
#include <cstddef>

#include "safetyhook.hpp"

constexpr size_t kMaxCustomMidHooks = 256;

struct CustomMidHookSlot {
    bool in_use = false;
    void (*callback)(safetyhook::Context&, void*) = nullptr;
    void* user_data = nullptr;
    SafetyHookMid hook;
};

extern std::array<CustomMidHookSlot, kMaxCustomMidHooks> g_custom_mid_hooks;

// Finds a free slot, installs a real safetyhook mid-hook at `target`
// using that slot's own trampoline, and stores `callback`/`user_data` in
// it. Returns a 1-based handle (0 always means failure - either no free
// slot, or safetyhook itself failed to install the hook, e.g. an
// unhookable instruction sequence at `target`).
size_t InstallCustomMidHook(void* target, void (*callback)(safetyhook::Context&, void*), void* user_data);

// Frees the slot identified by `handle` (uninstalling the underlying
// hook via SafetyHookMid's destructor). No-op if handle is 0 or already
// freed.
void UninstallCustomMidHook(size_t handle);
