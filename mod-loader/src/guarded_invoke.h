// The only __try/__except in this codebase. MSVC rejects __try in a
// function with C++ objects requiring stack unwinding in the same
// function body (error C2712 under /EHsc, the default) - every call site
// in dllmain.cpp lives inside functions with std::string/std::lock_guard/
// etc. locals, so __try cannot be written directly at any of them. This
// function's only locals are `callback` and `args` themselves - trivial
// types (pointers, enums, integers) for every callback signature this
// loader has - so it has nothing requiring unwinding and compiles
// cleanly. Every call site goes through this instead of invoking a
// callback pointer directly.

#pragma once

#include <windows.h>

// Set by the __except filter below, immediately before returning false -
// the caller reads this right after a false return to log which
// exception killed the callback. Thread-local so concurrent dispatch
// (network hooks can run on more than one thread) doesn't clobber
// another thread's crash info before it's read.
inline thread_local DWORD g_last_guarded_exception_code = 0;

// Calls callback(args...) inside a Structured Exception Handling guard -
// returns true if it ran to completion, false if it raised a hardware/
// SEH exception (access violation, divide-by-zero, etc.), which
// EXCEPTION_EXECUTE_HANDLER means was caught and swallowed rather than
// left to propagate and crash the whole game process.
// Arguments are forwarded by reference: a callback taking `T&` (the mid-hook
// RegisterContext) must see and modify the caller's object, not a copy.
template <typename Fn, typename... Args>
bool InvokeCallbackGuarded(Fn callback, Args&&... args) {
    __try {
        callback(args...);
        return true;
    } __except ((g_last_guarded_exception_code = GetExceptionCode()), EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
