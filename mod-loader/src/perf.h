// Performance log: always on, one file per game launch in mods\PerfLog\
// (perf_YYYY-MM-DD_HH-MM-SS.log, the newest kKeepLogs are kept). Meant to be
// collected from many players to find where a lag spike comes from.
// There is no switch to turn it off.
//
// Every frame (Present to Present, render thread) is measured. A frame much
// longer than the running average is written as a SPIKE with:
//   - a one-line cause (driver Present / a given mod or loader hook / render
//     thread waiting / starved by other programs / busy in game code);
//   - the time spent in each mod callback and loader hook (perf::Scope), and
//     in the driver's Present;
//   - the CPU time the render thread, the process and the whole machine used
//     (wall time high + thread CPU low = the thread was waiting);
//   - page faults, file reads / writes, and the files opened during the frame.
// Any single hook or callback call over kSlowMs is also written as a SLOW
// line, with its thread: that catches stalls on worker threads too.
// The header holds the machine (CPU, RAM, disk type, GPU, driver, display
// mode) and the loaded mods. A summary (frame time percentiles, CPU, free
// RAM, totals per mod) is written every 10 s. The file is buffered and only
// flushed with the summary (and on a crash), so logging does not itself
// stall the frame it measures. Detail lines stop at kDetailBytes so a stutter
// storm cannot fill the disk; summaries go on.

#pragma once

#include <windows.h>
#include <winioctl.h>
#include <psapi.h>

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <share.h>
#include <string>
#include <vector>

namespace perf {

inline bool enabled = false;
inline const char* screen = "?"; // last screen entered, set by the loader (string literal)

struct Row {
    char who[32];
    const char* what;
    long long ticks;
    long long max_ticks;
    unsigned calls;
};

struct Path {
    DWORD thread;
    char text[160];
};

constexpr int kRows = 48;
constexpr int kPaths = 8;
constexpr int kHist = 64;             // frame time histogram, 1 ms buckets, last one = 63 ms and over
constexpr int kKeepLogs = 30;
constexpr double kSlowMs = 8.0;       // one hook / callback call longer than this gets its own line
constexpr unsigned kSlowPerSummary = 50;
constexpr long long kDetailBytes = 6 << 20;
constexpr long long kTotalBytes = 12 << 20;

struct State {
    CRITICAL_SECTION lock;
    FILE* file;
    double ms_per_tick;
    double cycles_per_ms;             // thread cycle counter -> ms, 0 = unknown (falls back to GetThreadTimes)
    Row frame[kRows];
    Row total[kRows];
    Path paths[kPaths];
    unsigned path_count;
    unsigned frame_path_start;        // path_count when the current frame began
    long long bytes;
    bool capped;
    bool started;
    DWORD render_thread;

    long long last_frame;
    long long last_summary;
    double average_ms;
    unsigned warmup;

    FILETIME thread_kernel, thread_user, process_kernel, process_user;
    FILETIME system_idle, system_kernel, system_user;
    ULONG64 thread_cycles;
    DWORD page_faults;
    IO_COUNTERS io;

    // Baselines at the last summary.
    ULONGLONG sum_process_cpu, sum_system_idle, sum_system_total;

    unsigned frames, spikes, slow, slow_logged;
    double sum_ms, worst_ms;
    unsigned over_20, over_50, over_100;
    unsigned hist[kHist];
};

inline State g{};

inline long long Now() {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

inline ULONGLONG Ft(const FILETIME& f) {
    ULARGE_INTEGER a;
    a.LowPart = f.dwLowDateTime;
    a.HighPart = f.dwHighDateTime;
    return a.QuadPart;
}

inline double FiletimeMs(const FILETIME& now, const FILETIME& before) {
    return static_cast<double>(Ft(now) - Ft(before)) / 10000.0;
}

inline void Stamp(char* out, size_t size) {
    SYSTEMTIME t;
    GetLocalTime(&t);
    std::snprintf(out, size, "%02u:%02u:%02u.%03u", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
}

// Lock held.
inline void Out(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    const int n = std::vfprintf(g.file, fmt, args);
    va_end(args);
    if (n > 0) g.bytes += n;
}

// Lock held. Detail lines stop earlier than summaries.
inline bool Room(bool detail) {
    if (g.bytes < (detail ? kDetailBytes : kTotalBytes)) return true;
    if (detail && !g.capped) {
        g.capped = true;
        Out("-- size cap reached: spike / slow lines stop here, summaries continue --\n");
    }
    return false;
}

// Free-form line for the header (machine, game build, mods...). Any thread.
inline void Header(const char* fmt, ...) {
    if (!enabled) return;
    char line[512];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);
    EnterCriticalSection(&g.lock);
    Out("%s\n", line);
    LeaveCriticalSection(&g.lock);
}

inline void Flush() {
    if (enabled) std::fflush(g.file);
}

inline void AddTo(Row* rows, const char* who, const char* what, long long ticks) {
    Row* free_row = nullptr;
    for (int i = 0; i < kRows; ++i) {
        Row& r = rows[i];
        if (!r.what) {
            if (!free_row) free_row = &r;
            continue;
        }
        if (r.what == what && std::strncmp(r.who, who, sizeof(r.who) - 1) == 0) {
            r.ticks += ticks;
            if (ticks > r.max_ticks) r.max_ticks = ticks;
            ++r.calls;
            return;
        }
    }
    if (!free_row) return;
    std::strncpy(free_row->who, who, sizeof(free_row->who) - 1);
    free_row->who[sizeof(free_row->who) - 1] = '\0';
    free_row->what = what;
    free_row->ticks = free_row->max_ticks = ticks;
    free_row->calls = 1;
}

// Lock held.
inline void LogSlow(const char* who, const char* what, double ms) {
    ++g.slow;
    if (g.slow_logged >= kSlowPerSummary || !Room(true)) return;
    ++g.slow_logged;
    const DWORD thread = GetCurrentThreadId();
    const char* path = nullptr;
    const unsigned shown = g.path_count < kPaths ? g.path_count : kPaths;
    for (unsigned k = 0; k < shown && !path; ++k) {
        const Path& p = g.paths[(g.path_count - 1 - k) % kPaths];
        if (p.thread == thread) path = p.text;
    }
    char stamp[16];
    Stamp(stamp, sizeof(stamp));
    Out("%s SLOW %s / %s %.1f ms on %s thread %lu%s%s\n", stamp, who, what, ms,
        thread == g.render_thread ? "render" : "other", thread, path ? " | last opened there: " : "",
        path ? path : "");
}

inline void Add(const char* who, const char* what, long long ticks) {
    EnterCriticalSection(&g.lock);
    AddTo(g.frame, who, what, ticks);
    AddTo(g.total, who, what, ticks);
    const double ms = ticks * g.ms_per_tick;
    // The driver's Present blocks for vsync on every frame: not an event.
    if (ms >= kSlowMs && std::strcmp(who, "driver") != 0) LogSlow(who, what, ms);
    LeaveCriticalSection(&g.lock);
}

// `what` must be a string literal (compared by address).
struct Scope {
    const char* who;
    const char* what;
    long long start;
    Scope(const char* who_, const char* what_) : who(who_), what(what_), start(enabled ? Now() : 0) {}
    ~Scope() {
        if (start) Add(who, what, Now() - start);
    }
    Scope(const Scope&) = delete;
    Scope& operator=(const Scope&) = delete;
};

inline void NotePath(const char* path) {
    if (!enabled) return;
    EnterCriticalSection(&g.lock);
    Path& slot = g.paths[g.path_count % kPaths];
    slot.thread = GetCurrentThreadId();
    std::strncpy(slot.text, path, sizeof(slot.text) - 1);
    slot.text[sizeof(slot.text) - 1] = '\0';
    ++g.path_count;
    LeaveCriticalSection(&g.lock);
}

// Lock held.
inline void WriteRows(Row* rows, double min_ms) {
    for (int i = 0; i < kRows; ++i) {
        const Row& r = rows[i];
        if (!r.what) continue;
        const double ms = r.ticks * g.ms_per_tick;
        if (ms < min_ms) continue;
        Out("    %-20s %-26s %9.3f ms  x%-6u longest %.3f ms\n", r.who, r.what, ms, r.calls,
            r.max_ticks * g.ms_per_tick);
    }
}

// Keeps the newest kKeepLogs - 1 old logs (the new one makes kKeepLogs).
inline void Prune(const std::string& folder) {
    std::vector<std::string> names;
    WIN32_FIND_DATAA f;
    HANDLE find = FindFirstFileA((folder + "perf_*.log").c_str(), &f);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        names.push_back(f.cFileName);
    } while (FindNextFileA(find, &f));
    FindClose(find);
    std::sort(names.begin(), names.end()); // timestamped names: alphabetical = chronological
    for (size_t i = 0; i + (kKeepLogs - 1) < names.size(); ++i) {
        DeleteFileA((folder + names[i]).c_str());
    }
}

// `game_dir` ends with a backslash. Loader lock: file I/O only here, the
// machine description waits for the first frame (SystemInfo).
inline void Init(const std::string& game_dir) {
    const std::string folder = game_dir + "mods\\PerfLog\\";
    CreateDirectoryA(folder.c_str(), nullptr);
    Prune(folder);

    SYSTEMTIME t;
    GetLocalTime(&t);
    char name[48];
    std::snprintf(name, sizeof(name), "perf_%04u-%02u-%02u_%02u-%02u-%02u.log", t.wYear, t.wMonth, t.wDay,
                  t.wHour, t.wMinute, t.wSecond);
    g.file = _fsopen((folder + name).c_str(), "w", _SH_DENYNO);
    if (!g.file) return;
    std::setvbuf(g.file, nullptr, _IOFBF, 1 << 16);
    InitializeCriticalSection(&g.lock);
    LARGE_INTEGER frequency;
    QueryPerformanceFrequency(&frequency);
    g.ms_per_tick = 1000.0 / static_cast<double>(frequency.QuadPart);
    Out("perf log, session started %04u-%02u-%02u %02u:%02u:%02u\n"
        "A SPIKE is a frame at least twice the running average and 5 ms over it; its 'cause' line is a guess.\n"
        "  present     = time inside the graphics driver's Present\n"
        "  thread cpu  = CPU time the render thread used; far below the frame time = it was waiting\n"
        "  system cpu  = how busy the whole machine was during the frame (other programs, antivirus...)\n"
        "  rows        = time inside mod callbacks / loader hooks during that frame\n"
        "  SLOW        = one hook or callback call over %.0f ms, on any thread\n\n",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, kSlowMs);
    std::fflush(g.file);
    enabled = true;
}

inline const char* DriveKind(char letter) {
    char path[] = "\\\\.\\X:";
    path[4] = letter;
    HANDLE h = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "unknown";
    STORAGE_PROPERTY_QUERY query = {StorageDeviceSeekPenaltyProperty, PropertyStandardQuery};
    DEVICE_SEEK_PENALTY_DESCRIPTOR seek = {};
    DWORD got = 0;
    const bool ok =
        DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), &seek, sizeof(seek), &got, nullptr);
    CloseHandle(h);
    return !ok ? "unknown" : seek.IncursSeekPenalty ? "HDD" : "SSD";
}

// First frame, render thread, outside the loader lock.
inline void SystemInfo() {
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    OSVERSIONINFOW os = {sizeof(os)};
    if (auto const fn = reinterpret_cast<RtlGetVersionFn>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetVersion"))) {
        fn(&os);
    }

    char cpu[128] = {};
    DWORD mhz = 0;
    HKEY key;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ,
                      &key) == ERROR_SUCCESS) {
        DWORD size = sizeof(cpu) - 1;
        RegQueryValueExA(key, "ProcessorNameString", nullptr, nullptr, reinterpret_cast<LPBYTE>(cpu), &size);
        size = sizeof(mhz);
        RegQueryValueExA(key, "~MHz", nullptr, nullptr, reinterpret_cast<LPBYTE>(&mhz), &size);
        RegCloseKey(key);
    }
    g.cycles_per_ms = mhz * 1000.0;

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    MEMORYSTATUSEX memory = {sizeof(memory)};
    GlobalMemoryStatusEx(&memory);
    SYSTEM_POWER_STATUS power = {};
    GetSystemPowerStatus(&power);
    DEVMODEA mode = {};
    mode.dmSize = sizeof(mode);
    EnumDisplaySettingsA(nullptr, ENUM_CURRENT_SETTINGS, &mode);
    char exe[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, exe, MAX_PATH);
    const char root[4] = {exe[0], ':', '\\', '\0'};
    const UINT drive_type = GetDriveTypeA(root);

    Header("windows %lu.%lu build %lu | %s (%lu logical cores, %lu MHz) | RAM %llu MB (%llu MB free)",
           os.dwMajorVersion, os.dwMinorVersion, os.dwBuildNumber, cpu, si.dwNumberOfProcessors, mhz,
           memory.ullTotalPhys >> 20, memory.ullAvailPhys >> 20);
    Header("power: %s%s | desktop %lux%lu @ %lu Hz | process priority class %#lx | game on %s drive (%s)",
           power.ACLineStatus == 1 ? "AC" : power.ACLineStatus == 0 ? "BATTERY" : "unknown",
           (power.SystemStatusFlag & 1) ? " + battery saver" : "", mode.dmPelsWidth, mode.dmPelsHeight,
           mode.dmDisplayFrequency, GetPriorityClass(GetCurrentProcess()),
           drive_type == DRIVE_REMOTE ? "network" : drive_type == DRIVE_FIXED ? "local" : "other",
           DriveKind(exe[0]));
    Header("");
    Flush();
}

inline const char* Verdict(char* out, size_t size, double ms, double thread_cpu_ms, double system_busy) {
    double present = 0, worst = 0;
    const Row* worst_row = nullptr;
    for (const Row& r : g.frame) {
        if (!r.what) continue;
        const double t = r.ticks * g.ms_per_tick;
        if (std::strcmp(r.who, "driver") == 0) {
            present = t;
        } else if (t > worst) {
            worst = t;
            worst_row = &r;
        }
    }
    if (present >= ms * 0.5) {
        std::snprintf(out, size, "graphics driver Present took %.1f ms (GPU, vsync or window compositor)", present);
    } else if (worst >= ms * 0.5) {
        std::snprintf(out, size, "%s / %s took %.1f ms", worst_row->who, worst_row->what, worst);
    } else if (thread_cpu_ms < ms * 0.35) {
        if (system_busy >= 85) {
            std::snprintf(out, size, "render thread starved: whole machine %.0f%% busy (another program?)",
                          system_busy);
        } else {
            std::snprintf(out, size, "render thread waited outside Present and mods (disk, lock, other thread)");
        }
    } else {
        std::snprintf(out, size, "render thread busy in game code (%.1f of %.1f ms CPU)", thread_cpu_ms, ms);
    }
    return out;
}

inline double Percentile(double p) {
    const unsigned want = static_cast<unsigned>(std::ceil(g.frames * p));
    unsigned seen = 0;
    for (int i = 0; i < kHist; ++i) {
        seen += g.hist[i];
        if (seen >= want) return i;
    }
    return kHist - 1;
}

// Render thread, once per frame, before the mods' on_frame.
inline void FrameEnd() {
    if (!enabled) return;
    if (!g.started) {
        g.started = true;
        g.render_thread = GetCurrentThreadId();
        SystemInfo();
    }
    const long long now = Now();

    FILETIME created, exited, thread_kernel, thread_user, process_kernel, process_user;
    FILETIME system_idle, system_kernel, system_user;
    GetThreadTimes(GetCurrentThread(), &created, &exited, &thread_kernel, &thread_user);
    GetProcessTimes(GetCurrentProcess(), &created, &exited, &process_kernel, &process_user);
    GetSystemTimes(&system_idle, &system_kernel, &system_user);
    ULONG64 thread_cycles = 0;
    QueryThreadCycleTime(GetCurrentThread(), &thread_cycles);
    PROCESS_MEMORY_COUNTERS memory = {};
    memory.cb = sizeof(memory);
    GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory));
    IO_COUNTERS io = {};
    GetProcessIoCounters(GetCurrentProcess(), &io);

    EnterCriticalSection(&g.lock);
    if (g.last_frame != 0) {
        const double ms = (now - g.last_frame) * g.ms_per_tick;
        ++g.frames;
        g.sum_ms += ms;
        if (ms > g.worst_ms) g.worst_ms = ms;
        if (ms > 20) ++g.over_20;
        if (ms > 50) ++g.over_50;
        if (ms > 100) ++g.over_100;
        ++g.hist[ms < kHist - 1 ? static_cast<int>(ms) : kHist - 1];

        const bool spike = g.warmup >= 120 && ms > g.average_ms * 2 && ms - g.average_ms > 5;
        if (spike) {
            ++g.spikes;
            if (Room(true)) {
                // GetThreadTimes only ticks every ~15 ms: use the cycle counter when the clock speed is known.
                const double thread_cpu = g.cycles_per_ms > 0
                                              ? (thread_cycles - g.thread_cycles) / g.cycles_per_ms
                                              : FiletimeMs(thread_kernel, g.thread_kernel) +
                                                    FiletimeMs(thread_user, g.thread_user);
                const double system_total = static_cast<double>((Ft(system_kernel) - Ft(g.system_kernel)) +
                                                                (Ft(system_user) - Ft(g.system_user)));
                const double system_busy =
                    system_total > 0 ? 100.0 * (1.0 - (Ft(system_idle) - Ft(g.system_idle)) / system_total) : 0.0;
                char stamp[16], cause[160];
                Stamp(stamp, sizeof(stamp));
                Out("%s SPIKE %.1f ms (average %.1f) screen=%s | thread cpu %.1f ms | process cpu %.1f ms | "
                    "system cpu %.0f%% | page faults +%lu | read %llu ops %llu KB | write %llu ops %llu KB | "
                    "other io %llu ops\n",
                    stamp, ms, g.average_ms, screen, thread_cpu,
                    FiletimeMs(process_kernel, g.process_kernel) + FiletimeMs(process_user, g.process_user),
                    system_busy, memory.PageFaultCount - g.page_faults,
                    io.ReadOperationCount - g.io.ReadOperationCount,
                    (io.ReadTransferCount - g.io.ReadTransferCount) / 1024,
                    io.WriteOperationCount - g.io.WriteOperationCount,
                    (io.WriteTransferCount - g.io.WriteTransferCount) / 1024,
                    io.OtherOperationCount - g.io.OtherOperationCount);
                Out("    cause: %s\n", Verdict(cause, sizeof(cause), ms, thread_cpu, system_busy));
                WriteRows(g.frame, 0.05);
                const unsigned opened = g.path_count - g.frame_path_start;
                const unsigned shown = opened < kPaths ? opened : kPaths;
                for (unsigned k = 0; k < shown; ++k) {
                    Out("    opened: %s\n", g.paths[(g.path_count - 1 - k) % kPaths].text);
                }
            }
        } else {
            // Spikes stay out of the average they are compared to.
            g.average_ms = g.warmup == 0 ? ms : g.average_ms + (ms - g.average_ms) * 0.02;
            if (g.warmup < 120) ++g.warmup;
        }

        const double since_summary = (now - g.last_summary) * g.ms_per_tick;
        if (since_summary >= 10000.0) {
            const ULONGLONG process_cpu = Ft(process_kernel) + Ft(process_user);
            const ULONGLONG system_idle_now = Ft(system_idle);
            const ULONGLONG system_total_now = Ft(system_kernel) + Ft(system_user);
            const double system_total = static_cast<double>(system_total_now - g.sum_system_total);
            MEMORYSTATUSEX ram = {sizeof(ram)};
            GlobalMemoryStatusEx(&ram);
            char stamp[16];
            Stamp(stamp, sizeof(stamp));
            if (Room(false)) {
                Out("%s summary screen=%s: %u frames, average %.2f ms (p50 %.0f, p99 %.0f), worst %.1f, "
                    ">20ms %u, >50ms %u, >100ms %u, spikes %u, slow calls %u | game cpu %.0f%% of one core, "
                    "machine cpu %.0f%% | memory %lu MB, commit %lu MB, free RAM %llu MB\n",
                    stamp, screen, g.frames, g.frames ? g.sum_ms / g.frames : 0.0, Percentile(0.5),
                    Percentile(0.99), g.worst_ms, g.over_20, g.over_50, g.over_100, g.spikes, g.slow,
                    (process_cpu - g.sum_process_cpu) / 10000.0 / since_summary * 100.0,
                    system_total > 0 ? 100.0 * (1.0 - (system_idle_now - g.sum_system_idle) / system_total) : 0.0,
                    static_cast<unsigned long>(memory.WorkingSetSize >> 20),
                    static_cast<unsigned long>(memory.PagefileUsage >> 20), ram.ullAvailPhys >> 20);
                WriteRows(g.total, 0.0);
            }
            std::fflush(g.file);
            std::memset(g.total, 0, sizeof(g.total));
            std::memset(g.hist, 0, sizeof(g.hist));
            g.frames = g.spikes = g.slow = g.slow_logged = g.over_20 = g.over_50 = g.over_100 = 0;
            g.sum_ms = g.worst_ms = 0;
            g.sum_process_cpu = process_cpu;
            g.sum_system_idle = system_idle_now;
            g.sum_system_total = system_total_now;
            g.last_summary = now;
        }
    } else {
        g.last_summary = now;
        g.sum_process_cpu = Ft(process_kernel) + Ft(process_user);
        g.sum_system_idle = Ft(system_idle);
        g.sum_system_total = Ft(system_kernel) + Ft(system_user);
    }
    std::memset(g.frame, 0, sizeof(g.frame));
    g.frame_path_start = g.path_count;
    g.last_frame = now;
    g.thread_kernel = thread_kernel;
    g.thread_user = thread_user;
    g.process_kernel = process_kernel;
    g.process_user = process_user;
    g.system_idle = system_idle;
    g.system_kernel = system_kernel;
    g.system_user = system_user;
    g.thread_cycles = thread_cycles;
    g.page_faults = memory.PageFaultCount;
    g.io = io;
    LeaveCriticalSection(&g.lock);
}

}  // namespace perf
