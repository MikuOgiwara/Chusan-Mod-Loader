// A child sets its own filter like the game does, then dies; the parent checks
// that the guard still recorded it, once, with a dump.
#include "../src/crash_guard.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>

LONG WINAPI GameFilter(EXCEPTION_POINTERS*) { TerminateProcess(GetCurrentProcess(), 7); return EXCEPTION_EXECUTE_HANDLER; }

int main(int argc, char** argv) {
    if (argc > 1) {
        InstallCrashGuard("", [](EXCEPTION_POINTERS* info, const char* how) {
            FILE* f = std::fopen("crash_guard_test.tmp", "a");
            std::fprintf(f, "%s %08lX\n", how, info->ExceptionRecord->ExceptionCode);
            std::fclose(f);
        });
        SetUnhandledExceptionFilter(&GameFilter);
        if (!std::strcmp(argv[1], "read")) *reinterpret_cast<volatile int*>(4) = 1;
        if (!std::strcmp(argv[1], "throw")) throw std::out_of_range("invalid vector<T> subscript");
        reinterpret_cast<void (*)()>(GetProcAddress(GetModuleHandleA("ucrtbase.dll"), "abort"))();
    }
    int failed = 0;
    const char* const cases[][2] = {{"read", "unhandled exception C0000005\n"}, {"throw", "unhandled exception E06D7363\n"}, {"abort", "abort() E0000001\n"}};
    for (int n = 0; n < 6; ++n) {
        const auto& c = cases[n / 2];
        const bool debugged = n % 2;
        std::remove("crash_guard_test.tmp");
        std::string command = std::string("\"") + argv[0] + "\" " + c[0];
        STARTUPINFOA start{sizeof(start)};
        PROCESS_INFORMATION child{};
        CreateProcessA(nullptr, command.data(), nullptr, nullptr, FALSE, debugged ? DEBUG_ONLY_THIS_PROCESS : 0, nullptr, nullptr, &start, &child);
        // like the launcher: passes everything, ends the process on a second chance
        for (DEBUG_EVENT e; debugged && WaitForDebugEvent(&e, 15000);) {
            const bool over = e.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
            const bool exception = e.dwDebugEventCode == EXCEPTION_DEBUG_EVENT;
            if (exception && !e.u.Exception.dwFirstChance) TerminateProcess(child.hProcess, 1);
            const bool breakpoint = exception && e.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT;
            ContinueDebugEvent(e.dwProcessId, e.dwThreadId, exception && !breakpoint ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE);
            if (over) break;
        }
        const bool ended = WaitForSingleObject(child.hProcess, 15000) == WAIT_OBJECT_0;
        if (!ended) TerminateProcess(child.hProcess, 1);
        char text[200] = {};
        if (FILE* f = std::fopen("crash_guard_test.tmp", "rb")) { std::fread(text, 1, sizeof(text) - 1, f); std::fclose(f); }
        for (char *in = text, *out = text;; ++in) { if (*in != '\r') *out++ = *in; if (!*in) break; }
        WIN32_FIND_DATAA found{};
        const HANDLE h = FindFirstFileA("crash-*.dmp", &found);
        const bool dump = h != INVALID_HANDLE_VALUE && found.nFileSizeLow > 1000;
        if (h != INVALID_HANDLE_VALUE) { FindClose(h); DeleteFileA(found.cFileName); }
        const bool ok = ended && dump && !std::strcmp(text, c[1]);
        std::printf("%s %s%s (dump %lu bytes) %s", ok ? "PASS" : "FAIL", c[0], debugged ? " debugged" : "", found.nFileSizeLow, text);
        failed += !ok;
    }
    std::remove("crash_guard_test.tmp");
    return failed;
}
