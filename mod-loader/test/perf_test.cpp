// perf.h end to end in a scratch game dir: one log per launch in mods\PerfLog,
// old logs pruned, a stalled frame becomes a SPIKE with a cause, a slow call
// becomes a SLOW line.

#include <windows.h>

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

#include "../src/perf.h"

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); ++failures; } } while (0)

int main() {
    char temp[MAX_PATH];
    GetTempPathA(MAX_PATH, temp);
    const std::string dir = std::string(temp) + "perf_test_" + std::to_string(GetCurrentProcessId()) + "\\";
    CreateDirectoryA(dir.c_str(), nullptr);
    CreateDirectoryA((dir + "mods").c_str(), nullptr);
    CreateDirectoryA((dir + "mods\\PerfLog").c_str(), nullptr);
    for (int i = 0; i < 35; ++i) {
        char name[64];
        std::snprintf(name, sizeof(name), "mods\\PerfLog\\perf_2020-01-01_00-00-%02d.log", i);
        std::ofstream(dir + name) << "old";
    }

    perf::Init(dir);
    CHECK(perf::enabled);
    perf::Header("test header %d", 1);
    for (int i = 0; i < 200; ++i) {
        perf::FrameEnd();
        Sleep(2);
    }
    Sleep(80); // stalled render thread, nothing of ours running: "waited"
    perf::FrameEnd();
    { perf::Scope s("mod_x", "on_frame"); Sleep(30); } // slow call, inside the next frame
    Sleep(30);
    perf::FrameEnd();
    perf::Flush();

    WIN32_FIND_DATAA f;
    int logs = 0;
    std::string newest;
    HANDLE h = FindFirstFileA((dir + "mods\\PerfLog\\perf_*.log").c_str(), &f);
    do { ++logs; if (newest < f.cFileName) newest = f.cFileName; } while (FindNextFileA(h, &f));
    FindClose(h);
    CHECK(logs == perf::kKeepLogs);

    std::stringstream text;
    text << std::ifstream(dir + "mods\\PerfLog\\" + newest).rdbuf();
    const std::string log = text.str();
    std::printf("%s\n", log.c_str());
    CHECK(log.find("test header 1") != std::string::npos);
    CHECK(log.find("windows ") != std::string::npos);
    CHECK(log.find(" SPIKE ") != std::string::npos);
    CHECK(log.find("cause: ") != std::string::npos);
    CHECK(log.find(" SLOW mod_x / on_frame") != std::string::npos);

    std::printf(failures ? "FAILED\n" : "ok\n");
    return failures ? 1 : 0;
}
