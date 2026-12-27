#pragma once

#include <windows.h>

#include <string>

// Calls `record` once when the process dies on an unhandled exception or on
// abort(), and writes <dump_folder>crash-<date>.dmp. The game sets its own
// exception filter and its launcher is a debugger: works with both.
// Not seen: a fail-fast (heap corruption) and TerminateProcess.
void InstallCrashGuard(const std::string& dump_folder, void (*record)(EXCEPTION_POINTERS* info, const char* how));
