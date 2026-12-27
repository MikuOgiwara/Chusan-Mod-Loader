// Raw, absolute-address memory read/write, guarded only by Structured
// Exception Handling. Unlike apply_patch/install_mid_hook/
// install_inline_hook/scan_pattern (all validated against
// chusanApp.exe's own mapped image before touching anything), there is
// no way to validate an arbitrary pointer up front - `address` can be
// anything (a value read out of a RegisterContext field from a
// install_mid_hook callback, the result of a previous ReadMemory call
// for pointer-chasing, chusan_app + an offset, or genuinely invalid
// memory). The only safety net is that an invalid/unmapped access raises
// a structured exception, which both functions catch and turn into a
// `false` return rather than crashing the whole game.
//
// Neither function has any local C++ objects requiring stack unwinding
// (only trivial pointer/length parameters) - unlike the callback-
// invoking case guarded_invoke.h's InvokeCallbackGuarded exists for,
// these functions never call into mod code themselves (just memcpy), so
// __try/__except can be written directly in their own bodies without
// hitting MSVC's C2712 restriction.

#pragma once

#include <windows.h>

#include <cstdint>
#include <cstring>

inline bool ReadMemory(const void* address, void* out_buffer, std::uint32_t length) {
    __try {
        std::memcpy(out_buffer, address, length);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

inline bool WriteMemory(void* address, const std::uint8_t* data, std::uint32_t length) {
    __try {
        std::memcpy(address, data, length);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
