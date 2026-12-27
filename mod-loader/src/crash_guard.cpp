#include "crash_guard.h"

#include <dbghelp.h>
#include <intrin.h>

#include <atomic>
#include <cstdio>

#include "safetyhook.hpp"

namespace {

std::string g_folder;
void (*g_record)(EXCEPTION_POINTERS*, const char*) = nullptr;
std::atomic<bool> g_recorded{false};
SafetyHookInline g_unhandled, g_abort;

void WriteDump(EXCEPTION_POINTERS* info) {
    const HMODULE dbghelp = LoadLibraryA("dbghelp.dll");
    const auto write = dbghelp ? reinterpret_cast<decltype(&MiniDumpWriteDump)>(GetProcAddress(dbghelp, "MiniDumpWriteDump")) : nullptr;
    if (!write) return;
    SYSTEMTIME t;
    GetLocalTime(&t);
    char name[64];
    std::snprintf(name, sizeof(name), "crash-%04d%02d%02d-%02d%02d%02d.dmp", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    const HANDLE file = CreateFileA((g_folder + name).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    MINIDUMP_EXCEPTION_INFORMATION exception{GetCurrentThreadId(), info, FALSE};
    write(GetCurrentProcess(), GetCurrentProcessId(), file,
          static_cast<MINIDUMP_TYPE>(MiniDumpWithIndirectlyReferencedMemory | MiniDumpWithThreadInfo), &exception, nullptr, nullptr);
    CloseHandle(file);
}

void Record(EXCEPTION_POINTERS* info, const char* how) {
    if (g_recorded.exchange(true)) return;
    g_record(info, how);  // first: the dump may fail in a broken process
    WriteDump(info);
}

// What Windows calls before any filter, also when a debugger is attached (the
// launcher is one: SetUnhandledExceptionFilter is then never used).
LONG WINAPI UnhandledHook(EXCEPTION_POINTERS* info) {
    Record(info, "unhandled exception");
    return g_unhandled.stdcall<LONG>(info);
}

void __cdecl AbortHook() {
    CONTEXT context{};
    RtlCaptureContext(&context);
    EXCEPTION_RECORD record{};
    record.ExceptionCode = 0xE0000001;
    record.ExceptionAddress = _ReturnAddress();
    EXCEPTION_POINTERS info{&record, &context};
    Record(&info, "abort()");
    g_abort.ccall<void>();
}

}  // namespace

void InstallCrashGuard(const std::string& dump_folder, void (*record)(EXCEPTION_POINTERS*, const char*)) {
    g_folder = dump_folder;
    g_record = record;
    if (void* const fn = reinterpret_cast<void*>(GetProcAddress(GetModuleHandleA("kernelbase.dll"), "UnhandledExceptionFilter")))
        g_unhandled = safetyhook::create_inline(fn, &UnhandledHook);
    const HMODULE crt = GetModuleHandleA("ucrtbase.dll");
    if (void* const abort_fn = crt ? reinterpret_cast<void*>(GetProcAddress(crt, "abort")) : nullptr)
        g_abort = safetyhook::create_inline(abort_fn, &AbortHook);
}
