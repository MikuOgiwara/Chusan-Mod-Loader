#include <windows.h>

#include <cstdio>
#include <cstdint>

#include "../src/guarded_invoke.h"

void WellBehavedCallback(int* out_value, void*) {
    *out_value = 42;
}

void CrashingCallback(int*, void*) {
    volatile int* null_ptr = nullptr;
    *null_ptr = 1; // guaranteed access violation
}

int main() {
    int failures = 0;

    // A callback that runs to completion must return true and actually
    // have run (side effect visible).
    {
        int value = 0;
        bool const ok = InvokeCallbackGuarded(&WellBehavedCallback, &value, static_cast<void*>(nullptr));
        if (!ok || value != 42) {
            printf("FAIL: well-behaved callback did not run correctly (ok=%d, value=%d)\n", ok, value);
            failures++;
        } else {
            printf("PASS: well-behaved callback ran and returned true\n");
        }
    }

    // A callback that raises a structured exception must be caught -
    // the test process itself must NOT crash, InvokeCallbackGuarded must
    // return false, and the exception code must be recorded.
    {
        int value = 0;
        bool const ok = InvokeCallbackGuarded(&CrashingCallback, &value, static_cast<void*>(nullptr));
        if (ok) {
            printf("FAIL: crashing callback was not caught (ok=%d)\n", ok);
            failures++;
        } else if (g_last_guarded_exception_code != EXCEPTION_ACCESS_VIOLATION) {
            printf("FAIL: wrong exception code recorded (got %#08lx, expected EXCEPTION_ACCESS_VIOLATION)\n",
                   g_last_guarded_exception_code);
            failures++;
        } else {
            printf("PASS: crashing callback was caught, exception code recorded correctly\n");
        }
    }

    // The process must still be alive and functional after the crash
    // above - prove it by successfully running another well-behaved
    // callback afterward.
    {
        int value = 0;
        bool const ok = InvokeCallbackGuarded(&WellBehavedCallback, &value, static_cast<void*>(nullptr));
        if (!ok || value != 42) {
            printf("FAIL: process did not recover after the caught crash\n");
            failures++;
        } else {
            printf("PASS: process recovered and continued normally after the caught crash\n");
        }
    }

    // A callback taking its argument by reference (the mid-hook shape,
    // RegisterContext&) must modify the caller's object, not a copy: the
    // mid-hook dispatcher writes the registers back from it.
    {
        struct Regs { std::uint32_t eax; };
        Regs regs{1};
        void (*tweak)(Regs&, void*) = [](Regs& r, void*) { r.eax = 0xABCD; };
        bool const ok = InvokeCallbackGuarded(tweak, regs, static_cast<void*>(nullptr));
        if (!ok || regs.eax != 0xABCD) {
            printf("FAIL: by-reference argument was copied, change lost (eax=%#x)\n", regs.eax);
            failures++;
        } else {
            printf("PASS: by-reference argument modified in place\n");
        }
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All tests PASSED\n");
    return 0;
}
