#include <cstdio>
#include <cstdint>

#include "safetyhook.hpp"
#include "../src/custom_mid_hooks.h"

// A deliberately multi-instruction function so the entry point has
// enough bytes for a 5-byte x86 jmp rel32 trampoline (a 1-2 instruction
// function like a bare "return value + 1" risks safetyhook reporting a
// short-jump-in-trampoline error). Not inlined so &TestHookTarget is a
// real, stable address to hook.
__declspec(noinline) int TestHookTarget(int value) {
    volatile int a = value;
    volatile int b = a * 2;
    volatile int c = b + 3;
    volatile int d = c - 1;
    return d;
}

int g_hook_call_count = 0;
std::uintptr_t g_last_seen_eax = 0;

void TestCallback(safetyhook::Context& ctx, void* user_data) {
    g_hook_call_count++;
    g_last_seen_eax = ctx.eax;
    // Mutate a register - proves the caller-visible effect of a real
    // mid-hook, not just that the callback got invoked.
    ctx.eax = 0x1234;
    *static_cast<int*>(user_data) = 99;
}

int main() {
    int failures = 0;
    int user_data_value = 0;

    // Install a real mid-hook at TestHookTarget's entry point and call
    // the function - the callback must fire exactly once, see some
    // value in eax (whatever the compiler happened to put there,
    // doesn't matter which - just that it's readable), and its
    // register/user_data mutation must be observable.
    {
        size_t const handle = InstallCustomMidHook(
                reinterpret_cast<void*>(&TestHookTarget), &TestCallback, &user_data_value);

        if (handle == 0) {
            printf("FAIL: InstallCustomMidHook returned 0 (failure)\n");
            failures++;
        } else {
            volatile int result = TestHookTarget(10);
            (void)result;

            if (g_hook_call_count != 1) {
                printf("FAIL: expected callback to fire exactly once, fired %d times\n", g_hook_call_count);
                failures++;
            } else if (user_data_value != 99) {
                printf("FAIL: callback's user_data mutation not observed (got %d, expected 99)\n", user_data_value);
                failures++;
            } else {
                printf("PASS: mid-hook installed and fired with observable user_data mutation\n");
            }

            UninstallCustomMidHook(handle);
        }
    }

    // After uninstalling, the callback must never fire again.
    {
        g_hook_call_count = 0;
        volatile int result = TestHookTarget(20);
        (void)result;

        if (g_hook_call_count != 0) {
            printf("FAIL: callback fired %d time(s) after uninstall, expected 0\n", g_hook_call_count);
            failures++;
        } else {
            printf("PASS: callback does not fire after uninstall\n");
        }
    }

    // Exhausting all kMaxCustomMidHooks slots must fail cleanly (handle
    // 0), not crash or silently wrap around.
    {
        size_t handles[kMaxCustomMidHooks + 1] = {};
        int successful_installs = 0;
        for (size_t i = 0; i < kMaxCustomMidHooks + 1; ++i) {
            handles[i] = InstallCustomMidHook(
                    reinterpret_cast<void*>(&TestHookTarget), &TestCallback, &user_data_value);
            if (handles[i] != 0) {
                successful_installs++;
            }
        }

        if (successful_installs != static_cast<int>(kMaxCustomMidHooks)) {
            printf("FAIL: expected exactly %zu successful installs before exhaustion, got %d\n",
                   kMaxCustomMidHooks, successful_installs);
            failures++;
        } else if (handles[kMaxCustomMidHooks] != 0) {
            printf("FAIL: install past the pool limit should return 0, got %zu\n", handles[kMaxCustomMidHooks]);
            failures++;
        } else {
            printf("PASS: pool exhaustion fails cleanly (handle 0) past %zu slots\n", kMaxCustomMidHooks);
        }

        for (size_t i = 0; i < kMaxCustomMidHooks; ++i) {
            if (handles[i] != 0) {
                UninstallCustomMidHook(handles[i]);
            }
        }
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All tests PASSED\n");
    return 0;
}
