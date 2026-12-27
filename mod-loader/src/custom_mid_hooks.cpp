#include "custom_mid_hooks.h"

std::array<CustomMidHookSlot, kMaxCustomMidHooks> g_custom_mid_hooks;

template <size_t N>
void CustomMidHookTrampoline(safetyhook::Context& ctx) {
    auto& slot = g_custom_mid_hooks[N];
    if (!slot.in_use || !slot.callback) {
        return;
    }
    slot.callback(ctx, slot.user_data);
}

using CustomMidHookTrampolineFn = void (*)(safetyhook::Context&);

template <size_t... Is>
constexpr std::array<CustomMidHookTrampolineFn, kMaxCustomMidHooks> MakeCustomMidHookTrampolines(
        std::index_sequence<Is...>) {
    return {&CustomMidHookTrampoline<Is>...};
}

constexpr auto kCustomMidHookTrampolines =
        MakeCustomMidHookTrampolines(std::make_index_sequence<kMaxCustomMidHooks>{});

size_t InstallCustomMidHook(void* target, void (*callback)(safetyhook::Context&, void*), void* user_data) {
    for (size_t i = 0; i < kMaxCustomMidHooks; ++i) {
        if (g_custom_mid_hooks[i].in_use) {
            continue;
        }

        auto hook = safetyhook::create_mid(target, kCustomMidHookTrampolines[i]);
        if (!hook) {
            return 0;
        }

        g_custom_mid_hooks[i].in_use = true;
        g_custom_mid_hooks[i].callback = callback;
        g_custom_mid_hooks[i].user_data = user_data;
        g_custom_mid_hooks[i].hook = std::move(hook);
        return i + 1;
    }
    return 0;
}

void UninstallCustomMidHook(size_t handle) {
    if (handle == 0 || handle > kMaxCustomMidHooks) {
        return;
    }
    auto& slot = g_custom_mid_hooks[handle - 1];
    slot.in_use = false;
    slot.callback = nullptr;
    slot.user_data = nullptr;
    slot.hook = {}; // destroys the old SafetyHookMid, uninstalling it
}
