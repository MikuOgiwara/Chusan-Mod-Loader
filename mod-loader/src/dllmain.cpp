// mod_loader.dll - the only DLL start.bat injects directly.
//
// On load, it:
//   1. Locates the running chusanApp.exe build's track-end hook: first by
//      exact TimeDateStamp/AddressOfEntryPoint match against versions.h's
//      table, then (if that fails) by an AOB signature scan - so a build
//      that's merely recompiled (not fundamentally changed) still works
//      without needing a new table entry.
//   2. Owns the single safetyhook mid-hook that fires when a track ends,
//      computes a finished TrackResult from it, and dispatches that to
//      every mod that registered via ModAPI::on_track_ended. Mods never
//      touch a raw offset or set their own hook for this.
//   3. Scans <game exe dir>\mods\*.dll and LoadLibrary()'s each one, then
//      calls "ModOnLoad" if the mod exports it.
//
// See docs/MAKING_MODS.md for how to write a mod against this loader.

#include <windows.h>
#include <intrin.h>
#include <psapi.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <share.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "mapped_image.h"
#include "safetyhook.hpp"
#include "ppp.h"
#include "zlib.h"

#include "apply_patch.h"
#include "calibration.h"
#include "crash_guard.h"
#include "custom_mid_hooks.h"
#include "d3d9_frame_hook.h"
#include "guarded_invoke.h"
#include "modapi.h"
#include "pattern_scan.h"
#include "perf.h"
#include "raw_memory_access.h"
#include "resolver.h"
#include "rtti.h"
#include "screen_events.h"
#include "spawn_3d_object.h"
#include "versions.h"

constexpr auto find_hook_end_of_track = &ppp::any<"o[E8] ?? ?? ?? ?? 3C 01 75 44 8B CF E8"_pattern>;

// Finds EVERY match of the hook_end_of_track byte pattern in the whole
// binary, not just the first - see calibration.h's comment on
// StartCalibration for why. Re-invokes the same any() scan on
// progressively smaller subspans, each one starting just past the
// previous match, until no more matches are found or
// kMaxCalibrationCandidates is reached.
std::vector<uintptr_t> FindAllHookEndOfTrackCandidates(std::span<char const> memory_span) {
    std::vector<uintptr_t> candidates;
    std::uint64_t base_offset = 0;
    auto remaining = memory_span;

    while (!remaining.empty() && candidates.size() < static_cast<size_t>(kMaxCalibrationCandidates)) {
        auto const match = find_hook_end_of_track(remaining, base_offset);
        if (!match) {
            break;
        }

        auto const match_offset = static_cast<std::uint64_t>(std::get<1>(*match));
        candidates.push_back(static_cast<uintptr_t>(match_offset));

        auto const local_index = static_cast<size_t>(match_offset - base_offset);
        auto const next_local = local_index + 1;
        if (next_local >= remaining.size()) {
            break;
        }
        remaining = remaining.subspan(next_local);
        base_offset += next_local;
    }

    return candidates;
}

auto static log_mutex = CRITICAL_SECTION{};
auto static log_path = std::string{};
auto static log_file = static_cast<FILE*>(nullptr);

// mods\modLoaderConfig.ini - loader-level settings, separate from any
// individual mod's own config file (patcher's patches.ini, etc.) since those are per-mod
// and this is loader-wide. Auto-generated with commented defaults the
// first time the loader runs and finds none - so there's always a real,
// readable file for someone to edit instead of undocumented defaults
// baked into the binary. Read with GetPrivateProfileIntA/StringA (same
// approach as patcher-mod's patches.ini) rather than a custom parser.
auto static debug_logging_enabled = true;
// [logging] latest_log=1: one mods\latest.log for the loader and every mod,
// recreated each session (no mod_loader.log / mod_loader.prev.log).
auto static single_latest_log = false;

void LoadOrCreateModLoaderConfig(const std::string& game_dir) {
    std::string const ini_path = game_dir + "mods\\modLoaderConfig.ini";
    if (GetFileAttributesA(ini_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        FILE* f = nullptr;
        fopen_s(&f, ini_path.c_str(), "w");
        if (f) {
            fprintf(f,
                "; mod_loader.dll configuration - loader-wide settings only,\n"
                "; not any individual mod's own config (patcher-mod has its own\n"
                "; patches.ini,\n"
                "; etc). This file is only ever auto-generated once, the first\n"
                "; time the loader doesn't find one - edit it freely, it won't\n"
                "; be overwritten as long as it still exists.\n"
                "\n"
                "[logging]\n"
                "\n"
                "; Whether mods\\mod_loader.log gets written at all. Every mod's\n"
                "; api->log() call, plus the loader's own hook/calibration/asset-\n"
                "; override messages, go through this - turning it off is a real\n"
                "; (if usually small) amount of file I/O saved per log line, at\n"
                "; the cost of losing all of that diagnostic output. Leave this\n"
                "; on unless you specifically need the extra performance and\n"
                "; aren't actively debugging a mod.\n"
                "mod_loader_log=1\n"
                "\n"
                "; 1 = write everything to a single mods\\latest.log instead,\n"
                "; recreated at each launch (no mod_loader.prev.log kept).\n"
                "latest_log=0\n");
            fclose(f);
        }
    }
    // GetPrivateProfileString/Int cache a file's parsed content keyed by
    // path, and don't reliably notice an external edit (this file is
    // meant to be hand-edited between runs, not written by this process)
    // - passing all-null to WritePrivateProfileString is the documented
    // way to force that cache to drop for a given file before reading it.
    WritePrivateProfileStringA(nullptr, nullptr, nullptr, ini_path.c_str());
    debug_logging_enabled = GetPrivateProfileIntA("logging", "mod_loader_log", 1, ini_path.c_str()) != 0;
    // Added after the template: written into existing files too.
    char latest[8] = {};
    GetPrivateProfileStringA("logging", "latest_log", "", latest, sizeof(latest), ini_path.c_str());
    if (latest[0] == '\0') WritePrivateProfileStringA("logging", "latest_log", "0", ini_path.c_str());
    single_latest_log = atoi(latest) != 0;
}

auto static chusan_app = PBYTE{};
auto static offsets = GameOffsets{};
auto static have_offsets = false;
auto static calibrating = false;
auto static offsets_mutex = std::mutex{};

auto static hook_end_of_track = SafetyHookMid{};
// V2 recipe-driven end-of-track source: mid-hook at the playlog serializer
// entry (recipe "playlog_serializer"). ecx = playlog struct; see
// BuildTrackResultFromPlaylog for the field map.
auto static hook_playlog_serializer = SafetyHookMid{};
// Populated only while calibrating (see LocateOffsets) - one mid-hook per
// hook_end_of_track AOB candidate, so whichever one actually fires in
// real play can be discovered empirically instead of assumed. See
// calibration.h's comment on StartCalibration for the full rationale.
auto static hook_end_of_track_candidates = std::array<SafetyHookMid, kMaxCalibrationCandidates>{};
auto static calibration_candidate_offsets = std::vector<uintptr_t>{};
auto static hook_screens = std::array<SafetyHookMid, 10>{};
auto static hook_entry_state_dispatcher = SafetyHookMid{};
auto static hook_winhttp_write = SafetyHookInline{};
auto static hook_fopen = SafetyHookInline{};
auto static hook_winhttp_read = SafetyHookInline{};
auto static hook_winhttp_send_request = SafetyHookInline{};
auto static hook_plaintext_request_body = SafetyHookMid{};
auto static hook_plaintext_response_body = SafetyHookMid{};

// See CreateFileWHook's comment below for why this exists alongside
// hook_fopen - CreateFileW, not fopen, is what actually reads rendered
// asset bytes (confirmed live via debug tracing).
auto static hook_createfilew = SafetyHookInline{};

// DIAGNOSTIC (2026-07-23): asset_trace_logging only ever showed a
// CreateFileW call once, at the moment a file is first opened - if the
// game keeps an archive/pack file open across many assets and reads
// each one via ReadFile at an offset instead of opening a fresh file
// per asset, that per-asset access would be invisible to the existing
// trace. This second trace layer follows ReadFile on any handle
// CreateFileWHook has seen, to catch that case. mod-loader itself
// doesn't use this for anything - it's purely to answer "does the 3D
// background load via reads on an already-open handle" for the
// 3d-render-hook investigation; safe to remove once that's answered.
auto static hook_readfile = SafetyHookInline{};
auto static path_by_handle_mutex = std::mutex{};
auto static path_by_handle = std::unordered_map<HANDLE, std::string>{};

// Captures each request's URL path (from WinHttpOpenRequest's
// pwszObjectName) so on_network_sent/on_network_received can hand mods
// the endpoint alongside the body, instead of forcing every mod to sniff
// JSON keys to figure out what kind of message it's looking at.
auto static hook_winhttp_open_request = SafetyHookInline{};
auto static endpoint_by_handle_mutex = std::mutex{};
auto static endpoint_by_handle = std::unordered_map<HINTERNET, std::string>{};

// hook_plaintext_request_body's mid-hook fires deep inside chusanApp.exe's
// own encrypt() function, which only has the plaintext std::string, not
// the HINTERNET the request will be sent on - confirmed live, encrypt()
// runs BEFORE WinHttpOpenRequest for that same call (not after, as
// originally assumed), so a simple "last endpoint opened on this thread"
// lookup was always one request behind. Instead, stash the plaintext
// body here and dispatch on_network_sent later, from
// WinHttpSendRequestHook - which does have the real HINTERNET and can
// look up its endpoint from endpoint_by_handle correctly.
thread_local std::vector<std::uint8_t> pending_sent_body;

// chusanApp.exe uses WinHTTP asynchronously - WinHttpReadData always
// returns immediately with bytes_read=0 (confirmed live), and the real
// response bytes are delivered later via the WINHTTP_STATUS_CALLBACK
// registered through WinHttpSetStatusCallback
// (WINHTTP_CALLBACK_STATUS_READ_COMPLETE). Those bytes turned out to be
// zlib-deflate compressed only (confirmed live: buffers start with the
// standard zlib header 0x78 0x9C) - not AES-encrypted at this layer, so
// there's no need to hook chusanApp.exe's own decrypt() at all. This
// wraps the callback per-HINTERNET (keyed by handle, not a single global -
// an earlier single-global version broke concurrent requests at boot),
// accumulates the raw chunks (large responses arrive as several
// READ_COMPLETE calls), and streams them through zlib's inflate() -
// dispatching to network_received_callbacks once a full deflate stream
// (Z_STREAM_END) has been decoded.
auto static hook_winhttp_set_status_callback = SafetyHookInline{};
auto static status_callbacks_mutex = std::mutex{};
auto static original_status_callbacks = std::unordered_map<HINTERNET, WINHTTP_STATUS_CALLBACK>{};

struct ResponseInflateState {
    z_stream stream{};
    std::vector<std::uint8_t> output;
    bool initialized = false;
};
auto static inflate_states_mutex = std::mutex{};
auto static inflate_states = std::unordered_map<HINTERNET, ResponseInflateState>{};

auto static callbacks_mutex = std::mutex{};
auto static callbacks = std::vector<std::tuple<std::string, TrackEndedCallback, void*>>{};

auto static started_callbacks_mutex = std::mutex{};
auto static started_callbacks = std::vector<std::tuple<std::string, TrackStartedCallback, void*>>{};

auto static screen_callbacks_mutex = std::mutex{};
auto static screen_callbacks = std::vector<std::tuple<std::string, ScreenEnteredCallback, void*>>{};

auto static network_callbacks_mutex = std::mutex{};
auto static network_sent_callbacks = std::vector<std::tuple<std::string, NetworkSentCallback, void*>>{};
auto static network_received_callbacks = std::vector<std::tuple<std::string, NetworkReceivedCallback, void*>>{};

auto static frame_callbacks_mutex = std::mutex{};
auto static frame_callbacks = std::vector<std::tuple<std::string, FrameCallback, void*>>{};

void LogLine(const char* mod_name, const char* message);
void LogLinef(const char* mod_name, const char* fmt, ...);
int GetConfigInt(const char* mod_name, const char* key, int default_value);
void GetConfigString(const char* mod_name, const char* key, const char* default_value,
                      char* out_value, std::uint32_t out_size);

// Set by LoadModsFrom right before calling a mod's ModOnLoad - every On*
// registration function below reads this (synchronously, same thread,
// while ModOnLoad is still running) to tag the callback it's registering
// with the mod that owns it. No ModAPI change needed: mods never see or
// pass this themselves.
//
// Only covers the synchronous, same-thread registration path (a mod
// calling On*() directly from ModOnLoad). A mod that spawns its own
// thread and registers a callback from there, or registers after
// ModOnLoad has already returned, gets tagged with this thread-local's
// default value ("") instead - such a callback still gets guarded and
// still gets disabled on crash, just grouped under the empty-string
// "mod name" rather than attributed to a specific DLL in the log.
thread_local std::string g_current_loading_mod_name;

auto static disabled_mods_mutex = std::mutex{};
auto static disabled_mods = std::unordered_set<std::string>{};

// Switched off live (set_mod_active), unlike
// disabled_mods (crashed) which never comes back.
auto static suspended_mods = std::unordered_set<std::string>{};

bool IsModDisabled(const std::string& mod_name) {
    std::lock_guard<std::mutex> lock(disabled_mods_mutex);
    return disabled_mods.contains(mod_name) || suspended_mods.contains(mod_name);
}

// File name of the mod a callback or hook belongs to: the mod being loaded,
// else the DLL holding the code address.
std::string OwnerOf(const void* code) {
    if (!g_current_loading_mod_name.empty()) {
        return g_current_loading_mod_name;
    }
    HMODULE module = nullptr;
    char path[MAX_PATH];
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            static_cast<LPCSTR>(code), &module) ||
        !GetModuleFileNameA(module, path, MAX_PATH)) {
        return {};
    }
    char const* slash = std::strrchr(path, '\\');
    return slash ? slash + 1 : path;
}

// Human-readable reason for the handful of SEH exception codes a crashing
// mod is realistically going to raise, so the log doesn't just leave a
// raw hex code for someone to go look up.
const char* ExceptionCodeReason(DWORD exception_code) {
    switch (exception_code) {
        case EXCEPTION_ACCESS_VIOLATION:
            return "tried to read or write memory it isn't allowed to (e.g. a null or otherwise invalid pointer)";
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
            return "indexed an array out of bounds";
        case EXCEPTION_DATATYPE_MISALIGNMENT:
            return "accessed memory at an address that isn't correctly aligned for the data type";
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:
            return "divided a floating-point value by zero";
        case EXCEPTION_INT_DIVIDE_BY_ZERO:
            return "divided an integer by zero";
        case EXCEPTION_STACK_OVERFLOW:
            return "overflowed its stack (likely infinite or too-deep recursion)";
        case EXCEPTION_ILLEGAL_INSTRUCTION:
            return "executed an invalid CPU instruction (likely a corrupted function pointer or code)";
        case EXCEPTION_PRIV_INSTRUCTION:
            return "executed a privileged CPU instruction it isn't allowed to run";
        default:
            return "raised an exception code not specifically recognized here - see "
                    "https://learn.microsoft.com/windows/win32/debug/getexceptioncode for this exact code";
    }
}

// Called the first (and only) time a given mod's callback raises a
// structured exception. Logs a hard-to-miss block (distinct from every
// other log line in mod_loader.log) and marks the mod so every dispatch
// loop skips it from now on - a crashing mod cannot repeatedly crash
// every subsequent event.
void DisableCrashedMod(const std::string& mod_name, const char* callback_kind, DWORD exception_code) {
    {
        std::lock_guard<std::mutex> lock(disabled_mods_mutex);
        disabled_mods.insert(mod_name);
    }
    LogLine("mod_loader", "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
    LogLinef("mod_loader", "!!! %s DOES NOT WORK - crashed in %s", mod_name.c_str(), callback_kind);
    LogLinef("mod_loader", "!!! Reason (exception code %#08lx): %s", exception_code, ExceptionCodeReason(exception_code));
    LogLine("mod_loader", "!!! This mod is now DISABLED for the rest of this session.");
    LogLine("mod_loader", "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
}

auto static last_result_mutex = std::mutex{};
auto static last_result = TrackResult{};
auto static have_last_result = false;

void LogLine(const char* mod_name, const char* message) {
    if (!debug_logging_enabled) {
        return;
    }
    SYSTEMTIME t;
    GetLocalTime(&t);
    perf::Scope perf_scope(mod_name, "log line");
    EnterCriticalSection(&log_mutex);
    // Kept open: opening and closing the file for every line stalls the game
    // thread when a mod logs a lot (reported as lag spikes). Flushed per line,
    // so a crash loses nothing; shared, so the log can be read while it runs.
    if (!log_file) {
        log_file = _fsopen(log_path.c_str(), "a", _SH_DENYNO);
    }
    if (log_file) {
        fprintf(log_file, "%02u:%02u:%02u.%03u [%s] %s\n", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds,
                mod_name, message);
        fflush(log_file);
    }
    LeaveCriticalSection(&log_mutex);
}

void LogLinef(const char* mod_name, const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    LogLine(mod_name, buf);
}

Difficulty ToDifficulty(int raw) {
    switch (raw & 0xFFFF) {
        case 0: return Difficulty::Basic;
        case 1: return Difficulty::Advanced;
        case 2: return Difficulty::Expert;
        case 3: return Difficulty::Master;
        case 4: return Difficulty::Ultima;
        default: return Difficulty::Unknown;
    }
}

TrackResult BuildTrackResult(int track_state_ptr) {
    auto const base = static_cast<uintptr_t>(track_state_ptr);
    auto const read = [&](std::uintptr_t off) { return *reinterpret_cast<int*>(base + off); };

    TrackResult result{};
    result.struct_version = sizeof(TrackResult);
    result.music_id = read(offsets.music_id);
    result.difficulty = ToDifficulty(read(offsets.difficulty));
    result.total_notes = read(offsets.total_notes);
    result.miss = read(offsets.miss);
    result.attack = read(offsets.attack);
    result.justice = read(offsets.justice);
    result.justice_critical = result.total_notes - result.justice - result.attack - result.miss;
    result.max_combo = read(offsets.max_combo);
    return result;
}

// Field map of the game's playlog struct (taken from the UpsertUserAll
// serializer itself, live-validated 2026-09-19):
//   +0x54 musicId   +0x58 level    +0xd0 score    +0xd8 maxCombo
//   +0xe0..+0xf0 rate tap/hold/slide/air/flick (hundredths of a percent)
//   +0xf4 judgeGuilty(miss)  +0xf8 judgeAttack  +0xfc judgeJustice
//   +0x100 judgeCritical     +0x104 judgeHeaven
//   +0x110 isNewRecord +0x111 isFullCombo +0x114 isAllJustice +0x126 isClear
// The server-visible "Justice Critical" is judgeCritical + judgeHeaven, and
// total_notes is the sum of all judgment buckets (both verified live).
TrackResult BuildTrackResultFromPlaylog(std::uintptr_t playlog) {
    auto const read32 = [&](std::uintptr_t off) {
        return *reinterpret_cast<int*>(playlog + off);
    };
    auto const read8 = [&](std::uintptr_t off) {
        return *reinterpret_cast<unsigned char*>(playlog + off);
    };

    TrackResult result{};
    result.struct_version = sizeof(TrackResult);
    result.music_id = read32(0x54);
    result.difficulty = ToDifficulty(read32(0x58));
    result.miss = read32(0xf4);
    result.attack = read32(0xf8);
    result.justice = read32(0xfc);
    result.justice_critical = read32(0x100) + read32(0x104);
    result.total_notes = result.justice_critical + result.justice + result.attack + result.miss;
    result.max_combo = read32(0xd8);
    result.score = read32(0xd0);
    result.rate_tap = read32(0xe0);
    result.rate_hold = read32(0xe4);
    result.rate_slide = read32(0xe8);
    result.rate_air = read32(0xec);
    result.rate_flick = read32(0xf0);
    result.flags = (read8(0x111) ? 0x1 : 0) | (read8(0x114) ? 0x2 : 0) |
                   (read8(0x126) ? 0x4 : 0) | (read8(0x110) ? 0x8 : 0) |
                   (read8(0x115) ? 0x10 : 0) | (read8(0x116) ? 0x20 : 0);
    result.track = *reinterpret_cast<unsigned short*>(playlog + 0xcc);
    result.rank = read32(0xd4);
    result.max_chain = read32(0xdc);
    result.player_rating = read32(0x10c);
    result.event_id = read32(0x108);
    result.character_id = read32(0x118);
    result.skill_id = read32(0x120);
    result.play_kind = read32(0x124);
    result.full_chain_kind = read8(0x112);
    return result;
}

bool OnTrackEnded(TrackEndedCallback callback, void* user_data) {
    // Register unconditionally: even if we're still calibrating when a mod
    // calls this, the hook/poll mechanism is already installed and will
    // start delivering results once calibration converges. Only refuse
    // when there's truly no anchor at all for this build (AOB scan found
    // no code hook AND no poll-pointer was ever calibrated - see
    // LocateOffsets).
    if (!offsets.hook_end_of_track && !offsets.poll_track_state_pointer_rva &&
        !hook_playlog_serializer) {
        return false;
    }
    std::lock_guard<std::mutex> lock(callbacks_mutex);
    callbacks.emplace_back(OwnerOf(reinterpret_cast<const void*>(callback)), callback, user_data);
    return true;
}

void DispatchTrackResult(const TrackResult& result) {
    {
        std::lock_guard<std::mutex> lock(last_result_mutex);
        last_result = result;
        have_last_result = true;
    }

    LogLinef("mod_loader", "on_track_ended: music=%d diff=%d score=%d "
              "jc=%d j=%d a=%d m=%d combo=%d flags=%#x",
              result.music_id, static_cast<int>(result.difficulty), result.score,
              result.justice_critical, result.justice, result.attack,
              result.miss, result.max_combo, result.flags);

    std::lock_guard<std::mutex> lock(callbacks_mutex);
    for (auto& [mod_name, callback, user_data] : callbacks) {
        if (IsModDisabled(mod_name)) {
            continue;
        }
        perf::Scope perf_scope(mod_name.c_str(), "on_track_ended");
        if (!InvokeCallbackGuarded(callback, &result, user_data)) {
            DisableCrashedMod(mod_name, "on_track_ended", g_last_guarded_exception_code);
        }
    }
}

// Alternative to a hook_end_of_track code hook, for builds where no
// reliable AOB match could be found at all (see calibration.cpp's live
// memory-scan calibration mode) - polls the track-state struct through a
// statically-discovered pointer instead of relying on any code event
// firing. Since there's no code event telling us exactly when a track
// ends, "track just ended" is inferred heuristically: the struct's
// reported fields update continuously (many times a second) while a
// track is actually being played, then hold perfectly still once the
// result screen is showing - a few consecutive identical polls after a
// period of change is a reliable enough signal in practice, at the cost
// of a small (sub-second) delay compared to a real hook.
DWORD WINAPI PollTrackStateThread(LPVOID) {
    constexpr int kPollIntervalMs = 250;
    constexpr int kStableThreshold = 3; // consecutive identical polls before treating a track as ended

    bool have_last_seen = false;
    TrackResult last_seen{};
    int stable_count = 0;
    bool have_last_reported = false;
    TrackResult last_reported{};

    while (true) {
        Sleep(kPollIntervalMs);

        std::uintptr_t poll_rva = 0;
        {
            std::lock_guard<std::mutex> lock(offsets_mutex);
            poll_rva = offsets.poll_track_state_pointer_rva;
        }
        if (!poll_rva) {
            return 0; // calibration hasn't produced a poll pointer (yet, or ever) - nothing to do
        }

        auto const struct_ptr = *reinterpret_cast<int*>(chusan_app + poll_rva);
        if (struct_ptr == 0) {
            have_last_seen = false;
            stable_count = 0;
            continue;
        }

        TrackResult const current = BuildTrackResult(struct_ptr);
        bool const same_as_last_seen = have_last_seen
            && current.total_notes == last_seen.total_notes
            && current.miss == last_seen.miss
            && current.attack == last_seen.attack
            && current.justice == last_seen.justice
            && current.max_combo == last_seen.max_combo;

        stable_count = same_as_last_seen ? (stable_count + 1) : 0;
        last_seen = current;
        have_last_seen = true;

        bool const differs_from_last_reported = !have_last_reported
            || current.total_notes != last_reported.total_notes
            || current.miss != last_reported.miss
            || current.attack != last_reported.attack
            || current.justice != last_reported.justice
            || current.max_combo != last_reported.max_combo;

        if (stable_count == kStableThreshold && current.total_notes > 0 && differs_from_last_reported) {
            DispatchTrackResult(current);
            last_reported = current;
            have_last_reported = true;
        }
    }
}

bool GetLastTrackResult(TrackResult* out) {
    std::lock_guard<std::mutex> lock(last_result_mutex);
    if (!have_last_result) {
        return false;
    }
    *out = last_result;
    return true;
}

// Screens come from the game's state machines (screen_events.h); the address
// table is only used when they cannot be followed. Never both: double events.
auto static screen_events = false;

bool OnTrackStarted(TrackStartedCallback callback, void* user_data) {
    // Fired from DispatchScreen when Screen::Loading enters.
    if (!screen_events && !offsets.hook_screens[static_cast<int>(Screen::Loading)]) {
        LogLinef("mod_loader", "WARNING: on_track_started refused to %s: screens cannot be followed on this build",
                 OwnerOf(reinterpret_cast<const void*>(callback)).c_str());
        return false;
    }
    std::lock_guard<std::mutex> lock(started_callbacks_mutex);
    started_callbacks.emplace_back(OwnerOf(reinterpret_cast<const void*>(callback)), callback, user_data);
    return true;
}

constexpr const char* kScreenNames[10] = {
    "Attract", "Login", "SongSelect", "MapSelect", "TicketSelect",
    "GameStartOptions", "Loading", "InGame", "ResultScreen", "EndCredit",
};

auto static last_logged_screen = Screen::Unknown;

void DispatchScreen(Screen screen) {
    if (screen != last_logged_screen) {
        last_logged_screen = screen;
        auto idx = static_cast<int>(screen);
        perf::screen = (idx >= 0 && idx < 10) ? kScreenNames[idx] : "?";
        LogLinef("mod_loader", "screen entered: %s", perf::screen);
    }
    {
        std::lock_guard<std::mutex> lock(screen_callbacks_mutex);
        for (auto& [mod_name, callback, user_data] : screen_callbacks) {
            if (IsModDisabled(mod_name)) {
                continue;
            }
            perf::Scope perf_scope(mod_name.c_str(), "on_screen_entered");
            if (!InvokeCallbackGuarded(callback, screen, user_data)) {
                DisableCrashedMod(mod_name, "on_screen_entered", g_last_guarded_exception_code);
            }
        }
    }

    // Screen::InGame is synthesized right after Loading rather than
    // hooked directly. The previous approach (hooking the song-select
    // "confirm entry" handler) turned out to be a coincidental proxy - a
    // generic vector-copy helper (FUN_009dfbd0/thunk_FUN_0059fc50-style,
    // confirmed via Ghidra decompile) that happened to also run during
    // song confirm, but stopped firing reliably for real song starts
    // (confirmed live: only fired once, for the unrelated "play with
    // this card?" dialog right after Login, never for the actual song).
    // Loading (EntryLoadObject's StateMachine vfunction5) is a real,
    // reliably-firing hook - it enters right as the chart/assets load,
    // immediately before the song actually starts, so treating it as the
    // "track started" signal trades a small amount of timing precision
    // (fires slightly before notes actually start falling, not exactly
    // on the first note) for a signal that's actually accurate.
    if (screen == Screen::Loading) {
        std::lock_guard<std::mutex> lock(started_callbacks_mutex);
        for (auto& [mod_name, callback, user_data] : started_callbacks) {
            if (IsModDisabled(mod_name)) {
                continue;
            }
            perf::Scope perf_scope(mod_name.c_str(), "on_track_started");
            if (!InvokeCallbackGuarded(callback, user_data)) {
                DisableCrashedMod(mod_name, "on_track_started", g_last_guarded_exception_code);
            }
        }
        DispatchScreen(Screen::InGame);
    }
}

// safetyhook mid-hooks need a plain function pointer, not a capturing
// lambda - one non-capturing trampoline per Screen value, indexed to
// match hook_screens[i]/GameOffsets::hook_screens[i].
template <int N> void ScreenHookTrampoline(safetyhook::Context&) {
    DispatchScreen(static_cast<Screen>(N));
}
using ScreenHookFn = void (*)(safetyhook::Context&);
constexpr ScreenHookFn kScreenHookTrampolines[10] = {
    &ScreenHookTrampoline<0>, &ScreenHookTrampoline<1>, &ScreenHookTrampoline<2>,
    &ScreenHookTrampoline<3>, &ScreenHookTrampoline<4>, &ScreenHookTrampoline<5>,
    &ScreenHookTrampoline<6>, &ScreenHookTrampoline<7>, &ScreenHookTrampoline<8>,
    &ScreenHookTrampoline<9>,
};

// Same non-capturing-trampoline-per-index technique as ScreenHookTrampoline
// above, for the (possibly several) hook_end_of_track AOB candidates hooked
// simultaneously while calibrating - see calibration.h's comment on
// StartCalibration for why there can be more than one candidate.
template <int N> void CalibrationHookTrampoline(safetyhook::Context& ctx) {
    const auto track_state_ptr = *reinterpret_cast<int*>(ctx.ecx + 4);
    std::lock_guard<std::mutex> lock(offsets_mutex);
    if (calibrating) {
        OnCalibrationTrackEnd(N, track_state_ptr);
    }
}
constexpr std::array<ScreenHookFn, kMaxCalibrationCandidates> kCalibrationHookTrampolines = {
    &CalibrationHookTrampoline<0>, &CalibrationHookTrampoline<1>, &CalibrationHookTrampoline<2>,
    &CalibrationHookTrampoline<3>, &CalibrationHookTrampoline<4>, &CalibrationHookTrampoline<5>,
    &CalibrationHookTrampoline<6>, &CalibrationHookTrampoline<7>,
};
static_assert(kMaxCalibrationCandidates == 8,
              "kCalibrationHookTrampolines must have exactly kMaxCalibrationCandidates entries - "
              "add/remove a &CalibrationHookTrampoline<N> line above to match if this changes");

bool OnScreenEntered(ScreenEnteredCallback callback, void* user_data) {
    if (!screen_events && std::all_of(std::begin(offsets.hook_screens), std::end(offsets.hook_screens), [](auto o) { return !o; })) {
        LogLinef("mod_loader", "WARNING: on_screen_entered refused to %s: screens cannot be followed on this build",
                 OwnerOf(reinterpret_cast<const void*>(callback)).c_str());
        return false;
    }
    std::lock_guard<std::mutex> lock(screen_callbacks_mutex);
    screen_callbacks.emplace_back(OwnerOf(reinterpret_cast<const void*>(callback)), callback, user_data);
    return true;
}

bool OnFrame(FrameCallback callback, void* user_data) {
    // The hook installs on a deferred thread after DllMain returns, so
    // during ModOnLoad it's still pending - register optimistically and
    // only refuse once installation is known to have failed (the log has
    // the "d3d9 frame hook" lines explaining why).
    if (D3D9FrameHookFailed()) {
        LogLine("mod_loader", "on_frame: registration refused - d3d9 frame hook failed to install "
                "(see the WARNING lines above)");
        return false;
    }
    std::lock_guard<std::mutex> lock(frame_callbacks_mutex);
    frame_callbacks.emplace_back(OwnerOf(reinterpret_cast<const void*>(callback)), callback, user_data);
    return true;
}

// Called from d3d9_frame_hook.cpp's Present hook, once per frame on the
// game's render thread. External linkage (not static) for that call site.
void DispatchFrame(void* d3d9_device) {
    perf::FrameEnd();
    std::lock_guard<std::mutex> lock(frame_callbacks_mutex);
    for (auto& [mod_name, callback, user_data] : frame_callbacks) {
        if (IsModDisabled(mod_name)) {
            continue;
        }
        perf::Scope perf_scope(mod_name.c_str(), "on_frame");
        if (!InvokeCallbackGuarded(callback, d3d9_device, user_data)) {
            DisableCrashedMod(mod_name, "on_frame", g_last_guarded_exception_code);
        }
    }
}

// chusanApp.exe talks to the game server over plain WinHTTP (confirmed via
// list_imports - WinHttpWriteData/WinHttpReadData are both imported) -
// hooking those two exports directly gives plaintext request/response
// bodies with zero game-version-specific offsets, no need for a
// version table entry or a second injected process. This replaced an
// earlier, much more complicated approach (hooking SEGA's own HTTP client
// library inside amdaemon.exe, bridged across processes via a named pipe)
// once list_imports revealed chusanApp.exe uses WinHTTP directly after
// all.
using WinHttpWriteDataFn = BOOL(WINAPI*)(HINTERNET, LPCVOID, DWORD, LPDWORD);
using WinHttpReadDataFn = BOOL(WINAPI*)(HINTERNET, LPVOID, DWORD, LPDWORD);
using WinHttpSendRequestFn = BOOL(WINAPI*)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
using WinHttpOpenRequestFn = HINTERNET(WINAPI*)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);

std::string NarrowFromWide(LPCWSTR wide) {
    if (!wide) {
        return {};
    }
    int const length = WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (length <= 0) {
        return {};
    }
    std::string result(static_cast<size_t>(length) - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, result.data(), length, nullptr, nullptr);
    return result;
}

// Captures the URL path (pwszObjectName) for every outgoing request,
// keyed by the returned HINTERNET - lets on_network_sent/received hand
// mods the endpoint alongside the body.
HINTERNET WINAPI WinHttpOpenRequestHook(HINTERNET connect, LPCWSTR verb, LPCWSTR object_name,
                                         LPCWSTR version, LPCWSTR referrer, LPCWSTR* accept_types,
                                         DWORD flags) {
    HINTERNET const request = hook_winhttp_open_request.stdcall<HINTERNET>(
        connect, verb, object_name, version, referrer, accept_types, flags);
    if (request) {
        std::lock_guard<std::mutex> lock(endpoint_by_handle_mutex);
        endpoint_by_handle[request] = NarrowFromWide(object_name);
    }
    return request;
}

std::string GameDir();

auto static asset_resolvers_mutex = std::mutex{};
auto static asset_resolvers = std::vector<std::tuple<std::string, AssetResolverFn, void*>>{};

bool RegisterAssetResolver(AssetResolverFn callback, void* user_data) {
    std::lock_guard<std::mutex> lock(asset_resolvers_mutex);
    asset_resolvers.emplace_back(OwnerOf(reinterpret_cast<const void*>(callback)), callback, user_data);
    return true;
}

// See SetAssetTraceLoggingFn's comment in modapi.h - off by default,
// meant to be toggled on temporarily by a mod while it's still figuring
// out which real_path a given asset actually resolves to.
auto static asset_trace_logging = std::atomic<bool>{false};

void SetAssetTraceLogging(bool enabled) {
    asset_trace_logging = enabled;
}

// Shared by FopenHook and CreateFileWHook - tries every mod-registered
// resolver in order, guarded the same way as every other ModAPI callback
// (a crashing resolver disables that mod, doesn't take the game down).
// Returns the first non-empty out_path a resolver writes, or an empty
// string if none of them want this open.
std::string TryResolveViaMods(const std::string& real_path) {
    if (asset_trace_logging) {
        LogLinef("mod_loader", "asset trace: %s", real_path.c_str());
    }

    std::lock_guard<std::mutex> lock(asset_resolvers_mutex);
    for (auto& [mod_name, callback, user_data] : asset_resolvers) {
        if (IsModDisabled(mod_name)) {
            continue;
        }
        char out_path[MAX_PATH * 2] = {};
        perf::Scope perf_scope(mod_name.c_str(), "asset resolver");
        if (!InvokeCallbackGuarded(callback, real_path.c_str(), out_path,
                                    static_cast<std::uint32_t>(sizeof(out_path)), user_data)) {
            DisableCrashedMod(mod_name, "asset resolver", g_last_guarded_exception_code);
            continue;
        }
        if (out_path[0] != '\0') {
            return std::string(out_path);
        }
    }
    return {};
}

std::wstring WideFromNarrow(const std::string& narrow) {
    if (narrow.empty()) {
        return {};
    }
    int const length = MultiByteToWideChar(CP_UTF8, 0, narrow.c_str(), -1, nullptr, 0);
    if (length <= 0) {
        return {};
    }
    std::wstring result(static_cast<size_t>(length) - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, narrow.c_str(), -1, result.data(), length);
    return result;
}

// Reads through hook_createfilew's TRAMPOLINE (the real, unhooked
// CreateFileW - see safetyhook's .stdcall<>() convention, same as
// CreateFileWHook's own fallback call below), never CreateFileWHook
// itself. This is deliberate and load-bearing, not a style choice: a
// mod's AssetResolverFn calling fopen/CreateFileW itself to peek at a
// file's real content would re-enter the loader's own global hook for
// that same path, dispatching to every resolver (including the calling
// one) again - unbounded recursion, confirmed live, and NOT dodged by
// calling CreateFileA instead (on modern Windows CreateFileA is a thin
// wrapper that itself calls the same hooked CreateFileW internally).
// get_real_file_size/read_real_file exist specifically so a resolver
// never needs to touch fopen/CreateFileW/CreateFileA at all.
// `out_buffer`/`buffer_size` null/0 means "size-only query, read
// nothing" (get_real_file_size); non-null means "read up to
// buffer_size bytes" (read_real_file). `*out_size` receives the file's
// real total size for a size-only query, or the number of bytes
// actually read otherwise.
bool ReadRealFileToBuffer(const std::string& path, std::uint8_t* out_buffer, std::uint32_t buffer_size,
                           std::uint32_t* out_size) {
    std::wstring const wide_path = WideFromNarrow(path);
    HANDLE const file = hook_createfilew.stdcall<HANDLE>(
        wide_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 || size.QuadPart > 0xFFFFFFFFLL) {
        CloseHandle(file);
        return false;
    }
    std::uint32_t const file_size = static_cast<std::uint32_t>(size.QuadPart);

    if (!out_buffer) {
        CloseHandle(file);
        if (out_size) {
            *out_size = file_size;
        }
        return true;
    }

    std::uint32_t const to_read = buffer_size < file_size ? buffer_size : file_size;
    DWORD bytes_read = 0;
    BOOL const ok = to_read == 0 || ReadFile(file, out_buffer, to_read, &bytes_read, nullptr);
    CloseHandle(file);
    if (!ok) {
        return false;
    }
    if (out_size) {
        *out_size = bytes_read;
    }
    return true;
}

std::uint32_t GetRealFileSize(const char* path) {
    std::uint32_t size = 0;
    return ReadRealFileToBuffer(path, nullptr, 0, &size) ? size : 0;
}

std::uint32_t ReadRealFile(const char* path, std::uint8_t* out_buffer, std::uint32_t buffer_size) {
    if (!out_buffer || buffer_size == 0) {
        return 0;
    }
    std::uint32_t bytes_read = 0;
    return ReadRealFileToBuffer(path, out_buffer, buffer_size, &bytes_read) ? bytes_read : 0;
}

// Confirmed live:
// individual per-asset reads (jacket textures scrolling into view on
// SongSelect, etc.) go straight to CreateFileW on the already-resolved
// real path - never through fopen. fopen only ever sees a fire-and-forget
// existence probe (FUN_005fab10, immediate fopen+fclose, no read) used at
// boot to figure out which file extension/frame-count exists per asset.
// hook_fopen above is therefore not sufficient on its own to redirect a
// real, rendered texture - this hook is the one that actually does that.
// Restricted to plain read-only opens (no GENERIC_WRITE, disposition
// OPEN_EXISTING) - the only shape the game's own asset reads take, so
// this can't interfere with its saves/config/log writes.
//
// Delegates the actual redirect decision to mod-registered resolvers
// (see ModAPI::register_asset_resolver) - the loader itself has no
// built-in override-folder convention.
HANDLE WINAPI CreateFileWHook(LPCWSTR path, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sec,
                               DWORD disposition, DWORD flags, HANDLE template_file) {
    perf::Scope perf_scope("mod_loader", "CreateFileW (whole call)");
    if (path && !(access & GENERIC_WRITE) && disposition == OPEN_EXISTING) {
        std::string const narrow_path = NarrowFromWide(path);
        perf::NotePath(narrow_path.c_str());
        std::string const override_path = TryResolveViaMods(narrow_path);
        if (!override_path.empty()) {
            std::wstring const wide_override_path = WideFromNarrow(override_path);
            HANDLE const override_handle = hook_createfilew.stdcall<HANDLE>(
                wide_override_path.c_str(), access, share, sec, disposition, flags, template_file);
            if (override_handle != INVALID_HANDLE_VALUE) {
                LogLinef("mod_loader", "asset override: %s -> %s", narrow_path.c_str(), override_path.c_str());
                if (asset_trace_logging) {
                    std::lock_guard<std::mutex> lock(path_by_handle_mutex);
                    path_by_handle[override_handle] = narrow_path;
                }
                return override_handle;
            }
        }

        HANDLE const handle = hook_createfilew.stdcall<HANDLE>(path, access, share, sec, disposition, flags, template_file);
        if (asset_trace_logging && handle != INVALID_HANDLE_VALUE) {
            std::lock_guard<std::mutex> lock(path_by_handle_mutex);
            path_by_handle[handle] = narrow_path;
        }
        return handle;
    }
    return hook_createfilew.stdcall<HANDLE>(path, access, share, sec, disposition, flags, template_file);
}

// DIAGNOSTIC (2026-07-23): see hook_readfile's comment above - traces
// reads on any handle CreateFileWHook has seen, to catch assets read via
// ReadFile-at-offset on an already-open archive/pack file rather than a
// fresh CreateFileW call per asset.
BOOL WINAPI ReadFileHook(HANDLE file, LPVOID buffer, DWORD bytes_to_read, LPDWORD bytes_read,
                          LPOVERLAPPED overlapped) {
    perf::Scope perf_scope("mod_loader", "ReadFile (whole call)");
    BOOL const result = hook_readfile.stdcall<BOOL>(file, buffer, bytes_to_read, bytes_read, overlapped);
    if (asset_trace_logging && result) {
        // Skip small reads (streaming audio/small buffers poll ReadFile
        // hundreds of times/sec - logging every one would flood the log
        // with noise unrelated to what this diagnostic is looking for:
        // occasional large block reads, the kind a 3D asset load looks
        // like). Only log reads of at least 64KB.
        DWORD const actually_read = bytes_read ? *bytes_read : 0;
        if (actually_read >= 64 * 1024) {
            std::string path;
            {
                std::lock_guard<std::mutex> lock(path_by_handle_mutex);
                auto it = path_by_handle.find(file);
                if (it != path_by_handle.end()) {
                    path = it->second;
                }
            }
            if (!path.empty()) {
                LogLinef("mod_loader", "asset trace read: %s (%lu bytes)", path.c_str(), actually_read);
            }
        }
    }
    return result;
}

// See CreateFileWHook above - same mod-resolver delegation, for the
// existence-probe call path that still goes through fopen.
FILE* FopenHook(const char* path, const char* mode) {
    perf::Scope perf_scope("mod_loader", "fopen (whole call)");
    if (path) perf::NotePath(path);
    if (mode && mode[0] == 'r') {
        std::string const override_path = TryResolveViaMods(path);
        if (!override_path.empty()) {
            FILE* file = nullptr;
            fopen_s(&file, override_path.c_str(), mode);
            if (file) {
                LogLinef("mod_loader", "asset override: %s -> %s", path, override_path.c_str());
                return file;
            }
        }
    }
    return hook_fopen.ccall<FILE*>(path, mode);
}

// Doesn't dispatch to network_sent_callbacks - chusanApp.exe encrypts +
// deflates its own request bodies before ever calling this, so this only
// ever sees ciphertext (confirmed live) and would just produce a
// duplicate, unreadable copy of what hook_plaintext_request_body already
// delivers in the clear. Kept hooked (with the trampoline installed) in
// case a future build's traffic isn't encrypted, or for other mods that
// might want the raw wire bytes specifically - just not wired to the
// same callback list by default.
BOOL WINAPI WinHttpWriteDataHook(HINTERNET request, LPCVOID buffer, DWORD bytes_to_write, LPDWORD bytes_written) {
    return hook_winhttp_write.stdcall<BOOL>(request, buffer, bytes_to_write, bytes_written);
}

// This is where on_network_sent actually dispatches (not
// hook_plaintext_request_body itself - see pending_sent_body above):
// by the time WinHttpSendRequest runs, chusanApp.exe has already opened
// the request (WinHttpOpenRequestHook recorded its endpoint) and
// encrypted the body (hook_plaintext_request_body stashed the plaintext
// in pending_sent_body) - this is the first point where both the real
// HINTERNET and the plaintext body are simultaneously available.
BOOL WINAPI WinHttpSendRequestHook(HINTERNET request, LPCWSTR headers, DWORD headers_length,
                                    LPVOID optional, DWORD optional_length, DWORD total_length,
                                    DWORD_PTR context) {
    if (!pending_sent_body.empty()) {
        std::string endpoint;
        {
            std::lock_guard<std::mutex> lock(endpoint_by_handle_mutex);
            auto it = endpoint_by_handle.find(request);
            if (it != endpoint_by_handle.end()) {
                endpoint = it->second;
            }
        }
        std::lock_guard<std::mutex> lock(network_callbacks_mutex);
        for (auto& [mod_name, callback, user_data] : network_sent_callbacks) {
            if (IsModDisabled(mod_name)) {
                continue;
            }
            perf::Scope perf_scope(mod_name.c_str(), "on_network_sent");
            if (!InvokeCallbackGuarded(callback, pending_sent_body.data(),
                                        static_cast<std::uint32_t>(pending_sent_body.size()),
                                        endpoint.c_str(), user_data)) {
                DisableCrashedMod(mod_name, "on_network_sent", g_last_guarded_exception_code);
            }
        }
        pending_sent_body.clear();
    }
    return hook_winhttp_send_request.stdcall<BOOL>(
        request, headers, headers_length, optional, optional_length, total_length, context);
}

// Same story as the two hooks above but for the response side - doesn't
// dispatch to network_received_callbacks, since this only ever sees
// still-encrypted bytes (hook_plaintext_response_body delivers the
// decrypted content instead).
BOOL WINAPI WinHttpReadDataHook(HINTERNET request, LPVOID buffer, DWORD bytes_to_read, LPDWORD bytes_read) {
    BOOL const result = hook_winhttp_read.stdcall<BOOL>(request, buffer, bytes_to_read, bytes_read);
    // TEMP DEBUG: confirm whether responses are read at all and how many
    // bytes, independent of whether decrypt() ever runs on them.
    LogLinef("mod_loader", "DEBUG WinHttpReadData result=%d bytes_read=%lu", result,
              bytes_read ? *bytes_read : 0);
    return result;
}

// Feeds one chunk of a response into the per-handle inflate stream. When
// the stream reaches Z_STREAM_END (the deflate data is complete),
// dispatches the accumulated plaintext to network_received_callbacks and
// resets the state so the next response on this handle starts clean.
void FeedResponseChunk(HINTERNET internet, const std::uint8_t* data, DWORD length) {
    std::lock_guard<std::mutex> lock(inflate_states_mutex);
    auto& state = inflate_states[internet];

    if (!state.initialized) {
        inflateEnd(&state.stream); // no-op if never initialized, safe on re-entry
        state.stream = z_stream{};
        if (inflateInit(&state.stream) != Z_OK) {
            inflate_states.erase(internet);
            return;
        }
        state.output.clear();
        state.initialized = true;
    }

    state.stream.next_in = const_cast<Bytef*>(data);
    state.stream.avail_in = length;

    std::uint8_t chunk[8192];
    int ret = Z_OK;
    do {
        state.stream.next_out = chunk;
        state.stream.avail_out = sizeof(chunk);
        ret = inflate(&state.stream, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END && ret != Z_BUF_ERROR) {
            inflateEnd(&state.stream);
            inflate_states.erase(internet);
            return;
        }
        size_t produced = sizeof(chunk) - state.stream.avail_out;
        if (produced > 0) {
            state.output.insert(state.output.end(), chunk, chunk + produced);
        }
    } while (state.stream.avail_out == 0 && ret != Z_STREAM_END);

    if (ret == Z_STREAM_END) {
        if (!state.output.empty()) {
            std::string endpoint;
            {
                std::lock_guard<std::mutex> lock(endpoint_by_handle_mutex);
                auto it = endpoint_by_handle.find(internet);
                if (it != endpoint_by_handle.end()) {
                    endpoint = it->second;
                }
            }
            std::lock_guard<std::mutex> cb_lock(network_callbacks_mutex);
            for (auto& [mod_name, callback, user_data] : network_received_callbacks) {
                if (IsModDisabled(mod_name)) {
                    continue;
                }
                perf::Scope perf_scope(mod_name.c_str(), "on_network_received");
                if (!InvokeCallbackGuarded(callback, state.output.data(),
                                            static_cast<std::uint32_t>(state.output.size()),
                                            endpoint.c_str(), user_data)) {
                    DisableCrashedMod(mod_name, "on_network_received", g_last_guarded_exception_code);
                }
            }
        }
        inflateEnd(&state.stream);
        inflate_states.erase(internet);
    }
}

void CALLBACK WrappedStatusCallback(HINTERNET internet, DWORD_PTR context, DWORD status,
                                     LPVOID info, DWORD info_length) {
    if (status == WINHTTP_CALLBACK_STATUS_READ_COMPLETE) {
        if (info && info_length > 0) {
            FeedResponseChunk(internet, reinterpret_cast<const std::uint8_t*>(info), info_length);
        }
    }
    WINHTTP_STATUS_CALLBACK original = nullptr;
    {
        std::lock_guard<std::mutex> lock(status_callbacks_mutex);
        auto it = original_status_callbacks.find(internet);
        if (it != original_status_callbacks.end()) {
            original = it->second;
        }
    }
    if (original) {
        original(internet, context, status, info, info_length);
    }
}

WINHTTP_STATUS_CALLBACK WINAPI WinHttpSetStatusCallbackHook(HINTERNET internet, WINHTTP_STATUS_CALLBACK callback,
                                                              DWORD flags, DWORD_PTR reserved) {
    {
        std::lock_guard<std::mutex> lock(status_callbacks_mutex);
        if (callback) {
            original_status_callbacks[internet] = callback;
        } else {
            original_status_callbacks.erase(internet);
        }
    }
    return hook_winhttp_set_status_callback.stdcall<WINHTTP_STATUS_CALLBACK>(
        internet, callback ? &WrappedStatusCallback : nullptr, flags, reserved);
}

bool OnNetworkSent(NetworkSentCallback callback, void* user_data) {
    if (!offsets.hook_plaintext_request_body) {
        LogLinef("mod_loader", "WARNING: on_network_sent refused to %s: requests cannot be read on this build",
                 OwnerOf(reinterpret_cast<const void*>(callback)).c_str());
        return false;
    }
    std::lock_guard<std::mutex> lock(network_callbacks_mutex);
    network_sent_callbacks.emplace_back(OwnerOf(reinterpret_cast<const void*>(callback)), callback, user_data);
    return true;
}

bool OnNetworkReceived(NetworkReceivedCallback callback, void* user_data) {
    std::lock_guard<std::mutex> lock(network_callbacks_mutex);
    network_received_callbacks.emplace_back(OwnerOf(reinterpret_cast<const void*>(callback)), callback, user_data);
    return true;
}

struct ModPatch {
    std::string owner;
    std::uint8_t* at;
    std::vector<std::uint8_t> original, patched;
};
auto static mod_patches_mutex = std::mutex{};
auto static mod_patches = std::vector<ModPatch>{};

bool ApplyPatch(const char* mod_name, const char* patch_name, std::uintptr_t offset,
                 const std::uint8_t* original_bytes, const std::uint8_t* patched_bytes,
                 std::uint32_t length) {
    std::string const owner = OwnerOf(_ReturnAddress());
    // `offset` is a raw file offset (the position in the .exe on
    // disk), not an RVA - resolve it against this
    // build's own section table before verifying/writing. See
    // ResolveFileOffsetToRva's comment in apply_patch.h for why.
    std::uintptr_t const base = reinterpret_cast<std::uintptr_t>(chusan_app);
    std::uintptr_t const rva = ResolveFileOffsetToRva(base, offset);

    std::string log_message;
    bool const ok = ApplyBytePatch(base, rva, original_bytes, patched_bytes, length, log_message);
    LogLinef(mod_name, "patch '%s': %s", patch_name, log_message.c_str());
    if (ok) {
        std::lock_guard<std::mutex> lock(mod_patches_mutex);
        mod_patches.push_back({owner, reinterpret_cast<std::uint8_t*>(base + rva),
                               {original_bytes, original_bytes + length}, {patched_bytes, patched_bytes + length}});
    }
    return ok;
}

struct MidHookModBinding {
    std::string mod_name;
    std::string owner;
    MidHookCallback callback = nullptr;
    void* user_data = nullptr;
};
auto static mid_hook_bindings_mutex = std::mutex{};
auto static mid_hook_bindings = std::unordered_map<size_t, MidHookModBinding*>{};

void DispatchCustomMidHook(safetyhook::Context& ctx, void* user_data) {
    auto* binding = static_cast<MidHookModBinding*>(user_data);

    if (IsModDisabled(binding->mod_name) || IsModDisabled(binding->owner)) {
        return;
    }

    RegisterContext reg_ctx{
        static_cast<std::uint32_t>(ctx.eax), static_cast<std::uint32_t>(ctx.ebx),
        static_cast<std::uint32_t>(ctx.ecx), static_cast<std::uint32_t>(ctx.edx),
        static_cast<std::uint32_t>(ctx.esi), static_cast<std::uint32_t>(ctx.edi),
        static_cast<std::uint32_t>(ctx.ebp), static_cast<std::uint32_t>(ctx.esp),
        static_cast<std::uint32_t>(ctx.eflags),
    };

    perf::Scope perf_scope(binding->mod_name.c_str(), "custom mid-hook");
    if (!InvokeCallbackGuarded(binding->callback, reg_ctx, binding->user_data)) {
        DisableCrashedMod(binding->mod_name, "custom mid-hook", g_last_guarded_exception_code);
        return;
    }

    ctx.eax = reg_ctx.eax;
    ctx.ebx = reg_ctx.ebx;
    ctx.ecx = reg_ctx.ecx;
    ctx.edx = reg_ctx.edx;
    ctx.esi = reg_ctx.esi;
    ctx.edi = reg_ctx.edi;
    ctx.ebp = reg_ctx.ebp;
    ctx.eflags = reg_ctx.eflags;
    // ctx.esp is read-only in safetyhook - never written back.
}

void* InstallMidHook(const char* mod_name, std::uintptr_t offset, MidHookCallback callback, void* user_data) {
    MODULEINFO modinfo{};
    if (!GetModuleInformation(GetCurrentProcess(), GetModuleHandleA(nullptr), &modinfo, sizeof(modinfo))) {
        LogLinef(mod_name, "install_mid_hook: GetModuleInformation failed (error %lu)", GetLastError());
        return nullptr;
    }
    if (offset >= modinfo.SizeOfImage) {
        LogLinef(mod_name, "install_mid_hook: offset %#zx is outside the module (size %#lx)",
                  offset, modinfo.SizeOfImage);
        return nullptr;
    }

    auto* binding = new MidHookModBinding{mod_name, OwnerOf(reinterpret_cast<const void*>(callback)), callback, user_data};

    size_t const handle = InstallCustomMidHook(chusan_app + offset, &DispatchCustomMidHook, binding);
    if (handle == 0) {
        delete binding;
        LogLinef(mod_name, "install_mid_hook: failed at offset %#zx (no free slots, or safetyhook itself failed)",
                  offset);
        return nullptr;
    }

    {
        std::lock_guard<std::mutex> lock(mid_hook_bindings_mutex);
        mid_hook_bindings[handle] = binding;
    }

    LogLinef(mod_name, "install_mid_hook: installed at offset %#zx (handle %zu)", offset, handle);
    return reinterpret_cast<void*>(handle);
}

auto static inline_hooks_mutex = std::mutex{};
struct ModInlineHook {
    SafetyHookInline hook;
    std::string owner;
    std::uintptr_t target = 0;
};
auto static inline_hooks = std::unordered_map<std::uintptr_t, ModInlineHook>{};
auto static next_inline_hook_handle = std::uintptr_t{kMaxCustomMidHooks + 1};

InlineHookResult InstallInlineHook(const char* mod_name, std::uintptr_t offset, void* replacement_fn) {
    MODULEINFO modinfo{};
    if (!GetModuleInformation(GetCurrentProcess(), GetModuleHandleA(nullptr), &modinfo, sizeof(modinfo))) {
        LogLinef(mod_name, "install_inline_hook: GetModuleInformation failed (error %lu)", GetLastError());
        return {nullptr, nullptr};
    }
    if (offset >= modinfo.SizeOfImage) {
        LogLinef(mod_name, "install_inline_hook: offset %#zx is outside the module (size %#lx)",
                  offset, modinfo.SizeOfImage);
        return {nullptr, nullptr};
    }

    auto hook = safetyhook::create_inline(chusan_app + offset, replacement_fn);
    if (!hook) {
        LogLinef(mod_name, "install_inline_hook: safetyhook::create_inline failed at offset %#zx", offset);
        return {nullptr, nullptr};
    }

    void* original = hook.original<void*>();
    std::uintptr_t handle;
    {
        std::lock_guard<std::mutex> lock(inline_hooks_mutex);
        handle = next_inline_hook_handle++;
        inline_hooks[handle] = {std::move(hook), OwnerOf(replacement_fn), offset};
    }

    LogLinef(mod_name, "install_inline_hook: installed at offset %#zx (handle %zu)", offset, handle);
    return {original, reinterpret_cast<void*>(handle)};
}

void UninstallHook(void* hook_handle) {
    auto const handle = reinterpret_cast<std::uintptr_t>(hook_handle);
    if (handle == 0) {
        return;
    }

    if (handle <= kMaxCustomMidHooks) {
        std::lock_guard<std::mutex> lock(mid_hook_bindings_mutex);

        // Order matters here: uninstall the underlying hook BEFORE freeing
        // the MidHookModBinding, not after. UninstallCustomMidHook() sets
        // the slot's in_use flag to false and tears down the
        // SafetyHookMid/trampoline, so once it returns, CustomMidHookTrampoline<N>
        // will see in_use == false on any subsequent call and bail out
        // before ever touching slot.user_data (the binding pointer). If we
        // instead deleted/erased the binding first and called
        // UninstallCustomMidHook() second, there would be a window where
        // the hook is still live (in_use == true) but the binding it points
        // to has already been freed - another thread executing the hooked
        // address in that window would dereference a dangling
        // MidHookModBinding* in DispatchCustomMidHook. Do not "simplify"
        // this back to delete-then-uninstall.
        UninstallCustomMidHook(handle);

        auto it = mid_hook_bindings.find(handle);
        if (it != mid_hook_bindings.end()) {
            delete it->second;
            mid_hook_bindings.erase(it);
        }
        return;
    }

    std::lock_guard<std::mutex> lock(inline_hooks_mutex);
    inline_hooks.erase(handle);
}

std::uintptr_t ScanPatternForMod(const char* mod_name, const char* pattern, std::uintptr_t start_offset) {
    MODULEINFO modinfo{};
    if (!GetModuleInformation(GetCurrentProcess(), GetModuleHandleA(nullptr), &modinfo, sizeof(modinfo))) {
        LogLinef(mod_name, "scan_pattern: GetModuleInformation failed (error %lu)", GetLastError());
        return 0;
    }

    auto const memory = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(modinfo.lpBaseOfDll), MappedImageSize(modinfo.lpBaseOfDll, modinfo.SizeOfImage));

    size_t const result = ScanPattern(memory, pattern, static_cast<size_t>(start_offset));
    if (result == SIZE_MAX) {
        LogLinef(mod_name, "scan_pattern: no match for \"%s\" starting at offset %#zx", pattern, start_offset);
        return 0;
    }

    LogLinef(mod_name, "scan_pattern: found \"%s\" at offset %#zx", pattern, result);
    return static_cast<std::uintptr_t>(result);
}

// ---- live on/off ----------------------------------------------------------
struct LoadedMod {
    HMODULE module = nullptr;
    std::string restart_reason; // why it cannot be switched live, empty if it can
};
auto static loaded_mods_mutex = std::mutex{};
auto static loaded_mods = std::unordered_map<std::string, LoadedMod>{};

std::string ToLower(std::string text) {
    for (auto& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

// What the loader cannot undo: an explicit opt-out, or Win32 calls that
// change the game outside the API.
std::string RestartReason(HMODULE module) {
    if (GetProcAddress(module, "ModRestartToToggle")) {
        return "restart to apply";
    }
    auto const base = reinterpret_cast<std::uint8_t*>(module);
    auto const* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    auto const& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) {
        return {};
    }
    for (auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress); desc->Name; ++desc) {
        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                                                                              : desc->FirstThunk));
        for (; thunk->u1.AddressOfData; ++thunk) {
            if (IMAGE_SNAP_BY_ORDINAL(thunk->u1.Ordinal)) continue;
            auto const* name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + thunk->u1.AddressOfData)->Name;
            if (!std::strcmp(name, "VirtualProtect") || !std::strcmp(name, "WriteProcessMemory")) {
                return "patches the game itself";
            }
            if (!std::strcmp(name, "CreateThread")) {
                return "runs its own thread";
            }
            if (!std::strncmp(name, "LoadLibrary", 11)) {
                return "loads other DLLs";
            }
        }
    }
    return {};
}

// Another mod hooks the same function: disabling ours would unhook theirs.
std::string SharedHookWith(const std::string& file) {
    std::lock_guard<std::mutex> lock(inline_hooks_mutex);
    for (auto& [h, mine] : inline_hooks) {
        if (ToLower(mine.owner) != file) continue;
        for (auto& [h2, other] : inline_hooks) {
            if (other.target == mine.target && ToLower(other.owner) != file) return other.owner;
        }
    }
    return {};
}

std::uint32_t GetModState(const char* file, char* reason, std::uint32_t reason_size) {
    std::string why;
    std::uint32_t state = 0;
    std::string const key = ToLower(file ? file : "");
    {
        std::lock_guard<std::mutex> lock(loaded_mods_mutex);
        auto it = loaded_mods.find(key);
        if (it == loaded_mods.end()) {
            why = "not loaded this session";
        } else {
            state |= ModLoaded;
            why = it->second.restart_reason;
        }
    }
    if (state & ModLoaded) {
        std::lock_guard<std::mutex> lock(disabled_mods_mutex);
        bool crashed = false, suspended = false;
        for (auto& m : disabled_mods) crashed |= ToLower(m) == key;
        for (auto& m : suspended_mods) suspended |= ToLower(m) == key;
        if (crashed) {
            state |= ModCrashed;
            why = "crashed, off until restart";
        } else if (!suspended) {
            state |= ModActive;
        }
    }
    if ((state & ModLoaded) && why.empty()) {
        auto const other = SharedHookWith(key);
        if (!other.empty()) why = "shares a hook with " + other;
    }
    if ((state & ModLoaded) && why.empty()) {
        state |= ModLiveToggle;
    }
    if (reason && reason_size) {
        strncpy_s(reason, reason_size, why.c_str(), _TRUNCATE);
    }
    return state;
}

// Puts `from` back to `to` where the bytes still read `from`.
bool SwapPatch(std::uint8_t* at, const std::vector<std::uint8_t>& from, const std::vector<std::uint8_t>& to) {
    std::string ignored;
    return ApplyBytePatch(reinterpret_cast<std::uintptr_t>(at), 0, from.data(), to.data(),
                          static_cast<std::uint32_t>(to.size()), ignored);
}

bool SetModActive(const char* file, bool active) {
    char reason[128];
    std::uint32_t const state = GetModState(file, reason, sizeof(reason));
    if (!(state & ModLiveToggle)) {
        LogLinef("mod_loader", "%s cannot be switched live: %s", file ? file : "?", reason);
        return false;
    }
    if (((state & ModActive) != 0) == active) {
        return true;
    }
    std::string const key = ToLower(file);
    auto set_suspended = [&](bool on) {
        std::lock_guard<std::mutex> lock(disabled_mods_mutex);
        // Callbacks are tagged with the file name as found on disk; match any case.
        std::erase_if(suspended_mods, [&](const std::string& m) { return ToLower(m) == key; });
        if (on) {
            suspended_mods.insert(file);
            suspended_mods.insert(key);
        }
    };
    int hooks = 0, patches = 0;
    if (!active) set_suspended(true);
    {
        std::lock_guard<std::mutex> lock(inline_hooks_mutex);
        for (auto& [h, m] : inline_hooks) {
            if (ToLower(m.owner) != key) continue;
            if (active ? m.hook.enable().has_value() : m.hook.disable().has_value()) ++hooks;
        }
    }
    {
        std::lock_guard<std::mutex> lock(mod_patches_mutex);
        for (auto& p : mod_patches) {
            if (ToLower(p.owner) != key) continue;
            if (active ? SwapPatch(p.at, p.original, p.patched) : SwapPatch(p.at, p.patched, p.original)) ++patches;
        }
    }
    if (active) set_suspended(false);
    LogLinef("mod_loader", "%s switched %s live (%d inline hooks, %d patches)", file, active ? "ON" : "OFF", hooks,
             patches);
    return true;
}

std::uintptr_t ResolveRecipeForMod(const char* recipe_name) {
    if (!recipe_name) {
        return 0;
    }
    auto const addr = ResolvedAddress(recipe_name);
    if (!addr) {
        LogLinef("mod_loader", "resolve_recipe: unknown or unresolved recipe \"%s\"", recipe_name);
        return 0;
    }
    return *addr;
}

auto static api = ModAPI{
    sizeof(ModAPI),
    &LogLine,
    &OnTrackEnded,
    &GetLastTrackResult,
    &OnTrackStarted,
    &OnScreenEntered,
    &OnNetworkSent,
    &OnNetworkReceived,
    &ApplyPatch,
    &InstallMidHook,
    &InstallInlineHook,
    &UninstallHook,
    &ScanPatternForMod,
    &ReadMemory,
    &WriteMemory,
    &RegisterAssetResolver,
    &SetAssetTraceLogging,
    &GetRealFileSize,
    &ReadRealFile,
    &GetConfigInt,
    &GetConfigString,
    &SpawnGameObject,
    &OnFrame,
    &ResolveClassVtable,
    &GetGameModuleBase,
    &ResolveRecipeForMod,
    &GetModState,
    &SetModActive,
};

std::string GameDir() {
    char path[MAX_PATH];
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    std::string dir(path);
    auto const pos = dir.find_last_of("\\/");
    return pos == std::string::npos ? "" : dir.substr(0, pos + 1);
}

// Lets ANY mod store settings in the same shared mods\modLoaderConfig.ini
// this file already auto-generates for its own [logging] section,
// instead of every mod having to invent its own config file. Entirely
// optional - patcher's own patches.ini keeps working exactly as before; a mod can use
// either approach, or both, as it prefers.
//
// A mod's own section is named after whatever `mod_name` it passes in
// (matching the same `mod_name` convention already used for
// api->log()) - e.g. GetConfigString("my_cool_mod", "greeting", "hi",
// ...) reads/writes an `[my_cool_mod]` section. The section AND key are
// auto-created (with the caller's default) the first time that
// particular key is requested and found missing - so a mod never has to
// hand-roll its own ini-writing/parsing just to get one configurable
// setting with a sensible, discoverable default in the file.
//
// Detecting "missing" (as opposed to "present and genuinely equal to
// the default") needs a sentinel default passed to
// GetPrivateProfileStringA, since that API can't otherwise distinguish
// the two cases - matches the same WritePrivateProfileStringA
// cache-flush technique LoadOrCreateModLoaderConfig already uses for
// exactly this reason (a hand-edited ini file, not one this process
// wrote itself, needs that flush before every read to avoid a stale
// cached copy).
void GetConfigString(const char* mod_name, const char* key, const char* default_value,
                      char* out_value, std::uint32_t out_size) {
    std::string const ini_path = GameDir() + "mods\\modLoaderConfig.ini";
    WritePrivateProfileStringA(nullptr, nullptr, nullptr, ini_path.c_str());
    constexpr char kSentinel[] = "\x01__CONFIG_KEY_MISSING__\x01";
    char buf[256];
    GetPrivateProfileStringA(mod_name, key, kSentinel, buf, sizeof(buf), ini_path.c_str());
    if (strcmp(buf, kSentinel) == 0) {
        WritePrivateProfileStringA(mod_name, key, default_value, ini_path.c_str());
        strncpy_s(out_value, out_size, default_value, _TRUNCATE);
    } else {
        strncpy_s(out_value, out_size, buf, _TRUNCATE);
    }
}

int GetConfigInt(const char* mod_name, const char* key, int default_value) {
    char default_str[32];
    snprintf(default_str, sizeof(default_str), "%d", default_value);
    char buf[64];
    GetConfigString(mod_name, key, default_str, buf, sizeof(buf));
    return atoi(buf);
}

// Process-wide crash log, in the same file as everything else: unhandled
// exceptions only (faults caught on purpose - read_memory on a bad address,
// guarded mod callbacks - never reach it) and abort(). See crash_guard.h.

void LogCrash(EXCEPTION_POINTERS* info, const char* how) {
    DWORD const code = info->ExceptionRecord->ExceptionCode;
    void* const at = info->ExceptionRecord->ExceptionAddress;
    HMODULE module = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCSTR>(at), &module);
    char name[MAX_PATH] = "<unknown>";
    if (module) GetModuleFileNameA(module, name, sizeof(name));
    CONTEXT const& c = *info->ContextRecord;
    LogLinef("CRASH", "%s %#08lx (%s) in '%s'+%#zx (addr %p)", how, code, ExceptionCodeReason(code), name,
             reinterpret_cast<std::uintptr_t>(at) - reinterpret_cast<std::uintptr_t>(module), at);
    LogLinef("CRASH", "EAX=%08lX EBX=%08lX ECX=%08lX EDX=%08lX ESI=%08lX EDI=%08lX EBP=%08lX ESP=%08lX EIP=%08lX",
             c.Eax, c.Ebx, c.Ecx, c.Edx, c.Esi, c.Edi, c.Ebp, c.Esp, c.Eip);
    if (code == EXCEPTION_ACCESS_VIOLATION && info->ExceptionRecord->NumberParameters >= 2) {
        LogLinef("CRASH", "access violation %s %p",
                 info->ExceptionRecord->ExceptionInformation[0] ? "writing to" : "reading from",
                 reinterpret_cast<void*>(info->ExceptionRecord->ExceptionInformation[1]));
    }
    char stack[400] = {};
    std::size_t used = 0;
    __try {
        auto const* words = reinterpret_cast<std::uint32_t const*>(static_cast<std::uintptr_t>(c.Esp));
        for (int i = 0; i < 32 && used + 10 < sizeof(stack); ++i) {
            used += snprintf(stack + used, sizeof(stack) - used, " %08lX", static_cast<unsigned long>(words[i]));
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        snprintf(stack + used, sizeof(stack) - used, " <unreadable>");
    }
    LogLinef("CRASH", "stack:%s", stack);
    perf::Header("CRASH exception %#08lx - see latest.log", code);
    perf::Flush();
}

// First lines of every session: enough to tell which game build and which
// loader build a bug report comes from.
void LogSessionHeader() {
    SYSTEMTIME now;
    GetLocalTime(&now);
    auto const dos = reinterpret_cast<PIMAGE_DOS_HEADER>(chusan_app);
    auto const nt = reinterpret_cast<PIMAGE_NT_HEADERS>(chusan_app + dos->e_lfanew);
    char exe[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, exe, MAX_PATH);
    LogLinef("mod_loader", "==== session %04u-%02u-%02u %02u:%02u:%02u ====", now.wYear, now.wMonth, now.wDay,
             now.wHour, now.wMinute, now.wSecond);
    LogLinef("mod_loader", "mod_loader built %s %s", __DATE__, __TIME__);
    LogLinef("mod_loader", "game %s (TimeDateStamp=%#08lx, AddressOfEntryPoint=%#08lx)", exe,
             nt->FileHeader.TimeDateStamp, nt->OptionalHeader.AddressOfEntryPoint);
    perf::Header("mod_loader built %s %s | game %s (TimeDateStamp=%#08lx)", __DATE__, __TIME__, exe,
                 nt->FileHeader.TimeDateStamp);
}

void LoadModsFrom(const std::string& mods_dir) {
    std::string pattern = mods_dir + "*.dll";
    WIN32_FIND_DATAA find_data;
    HANDLE find = FindFirstFileA(pattern.c_str(), &find_data);
    if (find == INVALID_HANDLE_VALUE) {
        LogLinef("mod_loader", "no mods found in %s", mods_dir.c_str());
        return;
    }

    do {
        // Defense in depth: mod_loader.dll itself must live in the game's
        // own bin dir (next to chusanApp.exe), not mods\ - start.bat's
        // injector loads it directly by that path. A stray COPY sitting
        // in mods\ too would get caught by this same *.dll scan and
        // LoadLibrary'd a SECOND time under a different path, which
        // Windows treats as a wholly separate module instance with its
        // own independent copy of every global (including this file's
        // debug_logging_enabled) - confirmed live: this exact accidental
        // duplicate is what made a logging on/off config setting appear
        // to do nothing, because the real injected copy was reading a
        // stale config value from before the duplicate ever silently
        // took over. Skip it here so a future accidental copy can't
        // reintroduce that same confusing bug.
        if (_stricmp(find_data.cFileName, "mod_loader.dll") == 0) {
            continue;
        }

        // [mods] <file>.dll=0 in modLoaderConfig.ini skips the mod (written by
        // the test-menu mod; absent key = enabled).
        if (GetPrivateProfileIntA("mods", find_data.cFileName, 1, (mods_dir + "modLoaderConfig.ini").c_str()) == 0) {
            LogLinef("mod_loader", "skipping %s ([mods] %s=0)", find_data.cFileName, find_data.cFileName);
            continue;
        }

        std::string mod_path = mods_dir + find_data.cFileName;
        // Size + file date identify which build of a mod a bug report is about.
        SYSTEMTIME written{};
        FILETIME local{};
        FileTimeToLocalFileTime(&find_data.ftLastWriteTime, &local);
        FileTimeToSystemTime(&local, &written);
        LogLinef("mod_loader", "loading %s (%lu bytes, built %04u-%02u-%02u %02u:%02u)", find_data.cFileName,
                 find_data.nFileSizeLow, written.wYear, written.wMonth, written.wDay, written.wHour, written.wMinute);
        perf::Header("mod %s (%lu bytes, built %04u-%02u-%02u %02u:%02u)", find_data.cFileName,
                     find_data.nFileSizeLow, written.wYear, written.wMonth, written.wDay, written.wHour,
                     written.wMinute);

        HMODULE mod = LoadLibraryA(mod_path.c_str());
        if (!mod) {
            LogLinef("mod_loader", "failed to load %s (error %lu)", find_data.cFileName, GetLastError());
            continue;
        }

        {
            std::lock_guard<std::mutex> lock(loaded_mods_mutex);
            loaded_mods[ToLower(find_data.cFileName)] = {mod, RestartReason(mod)};
        }

        auto const on_load = reinterpret_cast<ModOnLoadFn>(GetProcAddress(mod, "ModOnLoad"));
        if (on_load) {
            g_current_loading_mod_name = find_data.cFileName;
            perf::Scope perf_scope(find_data.cFileName, "ModOnLoad");
            if (!InvokeCallbackGuarded(on_load, &api)) {
                DisableCrashedMod(find_data.cFileName, "ModOnLoad", g_last_guarded_exception_code);
            }
            g_current_loading_mod_name.clear();
        }
    } while (FindNextFileA(find, &find_data));

    FindClose(find);
}

void OnCalibrationDone(const GameOffsets& calibrated) {
    {
        std::lock_guard<std::mutex> lock(offsets_mutex);
        offsets = calibrated;
        calibrating = false;
        have_offsets = true;
    }
    LogLine("mod_loader", "calibration converged - offsets saved to mods\\discovered_offsets.ini");

    if (calibrated.poll_track_state_pointer_rva) {
        // Live memory-scan calibration (calibration.cpp) found a static
        // pointer to poll instead of a code hook - start consuming it now
        // rather than waiting for the next launch.
        HANDLE poll_thread = CreateThread(nullptr, 0, &PollTrackStateThread, nullptr, 0, nullptr);
        if (poll_thread != nullptr) {
            CloseHandle(poll_thread);
        }
    }
}

// Returns true if `offsets` is fully usable after this call. If it returns
// false but leaves `calibrating` set, the caller should still install the
// hook - it'll route to the calibration flow instead of building results
// until OnCalibrationDone fires.
bool LocateOffsets(bool skip_calibration) {
    auto const dos = reinterpret_cast<PIMAGE_DOS_HEADER>(chusan_app);
    auto const nt = reinterpret_cast<PIMAGE_NT_HEADERS>(chusan_app + dos->e_lfanew);
    auto const time_date_stamp = nt->FileHeader.TimeDateStamp;
    auto const entry_point = nt->OptionalHeader.AddressOfEntryPoint;

    for (const auto& version : kKnownVersions) {
        if (version.time_date_stamp == time_date_stamp && version.address_of_entry_point == entry_point) {
            offsets = version.offsets;
            LogLinef("mod_loader", "matched known version table entry (TimeDateStamp=%#08lx)", time_date_stamp);
            return true;
        }
    }

    if (auto persisted = LoadPersistedOffsets(time_date_stamp, entry_point)) {
        offsets = *persisted;
        LogLinef("mod_loader", "loaded previously-calibrated offsets from mods\\discovered_offsets.ini "
                  "(TimeDateStamp=%#08lx)", time_date_stamp);
        return true;
    }

    LogLinef("mod_loader", "unknown build (TimeDateStamp=%#08lx, AddressOfEntryPoint=%#08lx), "
              "trying AOB signature scan for hook_end_of_track...",
              time_date_stamp, entry_point);

    if (skip_calibration) {
        // A V2 recipe (playlog_serializer) resolved for this build and
        // covers on_track_ended - no interactive calibration needed.
        LogLine("mod_loader", "recipe resolution covers this build - "
                 "V1 calibration skipped, using playlog_serializer hook");
        return false;
    }

    MODULEINFO modinfo{};
    if (!GetModuleInformation(GetCurrentProcess(), GetModuleHandleA(nullptr), &modinfo, sizeof(modinfo))) {
        LogLinef("mod_loader", "GetModuleInformation failed (error %lu)", GetLastError());
        return false;
    }

    auto const memory_span = std::span<char const>(
        reinterpret_cast<char*>(modinfo.lpBaseOfDll), MappedImageSize(modinfo.lpBaseOfDll, modinfo.SizeOfImage));

    calibration_candidate_offsets = FindAllHookEndOfTrackCandidates(memory_span);
    if (calibration_candidate_offsets.empty()) {
        LogLine("mod_loader", "AOB scan failed to find hook_end_of_track - track events will not fire. "
                 "This game build needs a new versions.h entry (or the signature needs updating).");
        return false;
    }

    // offsets.hook_end_of_track is set to the first candidate purely so any
    // code that logs/reads it before calibration finishes has SOMETHING
    // sensible to show - the real winner (see calibration.h) is decided
    // empirically once a candidate actually fires live, and only that
    // winner's offset ever gets persisted to discovered_offsets.ini.
    offsets.hook_end_of_track = calibration_candidate_offsets[0];
    LogLinef("mod_loader", "AOB scan found %zu hook_end_of_track candidate(s) (first at offset %#08lx) - "
              "struct-field offsets aren't AOB-scannable either way, so starting interactive calibration "
              "(see mods\\mod_loader.log and http://127.0.0.1:28599/ once a track ends). If more than one "
              "candidate was found, whichever one actually fires live will be used automatically - see the "
              "calibration page for live candidate status.",
              calibration_candidate_offsets.size(), offsets.hook_end_of_track);

    calibrating = true;
    StartCalibration(time_date_stamp, entry_point, calibration_candidate_offsets, &OnCalibrationDone);
    return false;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_DETACH) {
        perf::Flush();
        hook_end_of_track.reset();
        hook_playlog_serializer.reset();
        for (auto& hook : hook_end_of_track_candidates) {
            hook.reset();
        }
        hook_entry_state_dispatcher.reset();
        hook_winhttp_write.reset();
        hook_fopen.reset();
        hook_winhttp_read.reset();
        hook_winhttp_send_request.reset();
        hook_plaintext_request_body.reset();
        hook_plaintext_response_body.reset();
        hook_winhttp_set_status_callback.reset();
        hook_winhttp_open_request.reset();
        hook_createfilew.reset();
        ShutdownD3D9FrameHook();
        for (auto& hook : hook_screens) {
            hook.reset();
        }
        return TRUE;
    }

    if (fdwReason != DLL_PROCESS_ATTACH) {
        return TRUE;
    }

    InitializeCriticalSection(&log_mutex);

    std::string game_dir = GameDir();
    LoadOrCreateModLoaderConfig(game_dir);
    perf::Init(game_dir);
    if (single_latest_log) {
        log_path = game_dir + "mods\\latest.log";
        DeleteFileA(log_path.c_str());
    } else {
        // Each session starts a fresh log; the previous one is kept as
        // mod_loader.prev.log so a crash log survives the relaunch that
        // usually follows it.
        log_path = game_dir + "mods\\mod_loader.log";
        MoveFileExA(log_path.c_str(), (game_dir + "mods\\mod_loader.prev.log").c_str(), MOVEFILE_REPLACE_EXISTING);
    }

    chusan_app = reinterpret_cast<PBYTE>(GetModuleHandleA(nullptr));
    if (!chusan_app) {
        return FALSE;
    }
    LogSessionHeader();
    InstallCrashGuard(game_dir + "mods\\", &LogCrash);

    // Recipe-based address resolution (V2): embedded recipes + cached
    // results. Fully synchronous and loader-lock safe: the cache key comes
    // from the in-memory PE header (no BCrypt, no content hash), and the
    // one-time PE scan on cache miss is plain file I/O + computation - the
    // same class of work V1's AOB fallback already does here. Never wait on
    // a worker thread from DllMain: threads created here can't start until
    // the loader lock is released, so joining one deadlocks the game boot
    // (learned the hard way).
    ResolveEmbeddedRecipes(game_dir + "mods\\", [](const std::string& msg) {
        LogLine("mod_loader", msg.c_str());
    });

    // V2 data source for on_track_ended: the recipe-resolved playlog
    // serializer hook wins whenever it resolves - even on builds present in
    // the V1 version table. The recipe is anchor-validated against each
    // exact binary, while the V1 table offset is a frozen snapshot that
    // proved unreliable even on the build it was captured from (2.47:
    // hook_end_of_track installed fine but never fired during a full
    // credit). The version table still drives everything else (screens,
    // plaintext network hooks, ...).
    const auto playlog_va = ResolvedAddress("playlog_serializer");

    have_offsets = LocateOffsets(playlog_va.has_value());

    if (playlog_va) {
        hook_playlog_serializer = safetyhook::create_mid(
            reinterpret_cast<void*>(*playlog_va),
            [](safetyhook::Context& ctx) {
                DispatchTrackResult(
                    BuildTrackResultFromPlaylog(static_cast<uintptr_t>(ctx.ecx)));
            });
        LogLinef("mod_loader", "playlog_serializer hook %s (on_track_ended source for this build)",
                 hook_playlog_serializer ? "installed" : "FAILED to install");
    }

    if (!hook_playlog_serializer && have_offsets && offsets.hook_end_of_track) {
        hook_end_of_track = safetyhook::create_mid(
            chusan_app + offsets.hook_end_of_track,
            [](safetyhook::Context& ctx) {
                const auto track_state_ptr = *reinterpret_cast<int*>(ctx.ecx + 4);
                DispatchTrackResult(BuildTrackResult(track_state_ptr));
            });
    } else if (calibrating) {
        // One mid-hook per AOB candidate (see FindAllHookEndOfTrackCandidates
        // and calibration.h's comment on StartCalibration) - whichever
        // candidate actually fires live wins, discovered empirically rather
        // than assumed from the byte-pattern match alone.
        for (size_t i = 0; i < calibration_candidate_offsets.size() && i < kCalibrationHookTrampolines.size(); ++i) {
            hook_end_of_track_candidates[i] = safetyhook::create_mid(
                chusan_app + calibration_candidate_offsets[i], kCalibrationHookTrampolines[i]);
        }
    }

    if (offsets.poll_track_state_pointer_rva) {
        HANDLE poll_thread = CreateThread(nullptr, 0, &PollTrackStateThread, nullptr, 0, nullptr);
        if (poll_thread != nullptr) {
            CloseHandle(poll_thread);
        }
    }

    screen_events = ScreenEventsAvailable(&api);

    // hook_track_started/Screen::InGame are no longer driven by a
    // dedicated mid-hook - see the comment in DispatchScreen for why
    // (the old hook_track_started address turned out to be a
    // coincidental, unreliable proxy). Both are now synthesized from the
    // Loading screen hook installed below via hook_screens.

    for (size_t i = 0; i < hook_screens.size(); ++i) {
        if (screen_events || offsets.hook_screens[i] == 0) {
            continue;
        }
        hook_screens[i] = safetyhook::create_mid(
            chusan_app + offsets.hook_screens[i], kScreenHookTrampolines[i]);
    }

    if (!screen_events && offsets.hook_entry_state_dispatcher) {
        hook_entry_state_dispatcher = safetyhook::create_mid(
            chusan_app + offsets.hook_entry_state_dispatcher,
            [](safetyhook::Context& ctx) {
                int state_id = *reinterpret_cast<int*>(ctx.ecx + 0x10);
                for (size_t i = 0; i < 10; ++i) {
                    if (offsets.entry_state_for_screen[i] == state_id) {
                        DispatchScreen(static_cast<Screen>(static_cast<int>(i)));
                        break;
                    }
                }
            });
    }

    HMODULE winhttp = GetModuleHandleA("winhttp.dll");
    if (!winhttp) {
        winhttp = LoadLibraryA("winhttp.dll"); // belt-and-suspenders; chusanApp.exe imports it directly, should already be loaded
    }
    if (winhttp) {
        if (void* write_addr = GetProcAddress(winhttp, "WinHttpWriteData")) {
            hook_winhttp_write = safetyhook::create_inline(write_addr, &WinHttpWriteDataHook);
        }
        if (void* read_addr = GetProcAddress(winhttp, "WinHttpReadData")) {
            hook_winhttp_read = safetyhook::create_inline(read_addr, &WinHttpReadDataHook);
        }
        if (void* send_addr = GetProcAddress(winhttp, "WinHttpSendRequest")) {
            hook_winhttp_send_request = safetyhook::create_inline(send_addr, &WinHttpSendRequestHook);
        }
        if (void* status_addr = GetProcAddress(winhttp, "WinHttpSetStatusCallback")) {
            hook_winhttp_set_status_callback = safetyhook::create_inline(status_addr, &WinHttpSetStatusCallbackHook);
        }
        if (void* open_request_addr = GetProcAddress(winhttp, "WinHttpOpenRequest")) {
            hook_winhttp_open_request = safetyhook::create_inline(open_request_addr, &WinHttpOpenRequestHook);
        }
        LogLinef("mod_loader", "DEBUG status callback hook installed: %d",
                  static_cast<bool>(hook_winhttp_set_status_callback));
        LogLinef("mod_loader", "network hooks installed (WinHttpWriteData=%d, WinHttpReadData=%d, WinHttpSendRequest=%d, WinHttpOpenRequest=%d)",
                  static_cast<bool>(hook_winhttp_write), static_cast<bool>(hook_winhttp_read),
                  static_cast<bool>(hook_winhttp_send_request), static_cast<bool>(hook_winhttp_open_request));
    } else {
        LogLine("mod_loader", "winhttp.dll not loaded yet - network hooks not installed");
    }

    HMODULE ucrtbase = GetModuleHandleA("ucrtbase.dll");
    if (ucrtbase) {
        if (void* fopen_addr = GetProcAddress(ucrtbase, "fopen")) {
            hook_fopen = safetyhook::create_inline(fopen_addr, &FopenHook);
            LogLinef("mod_loader", "asset override hook installed: %d", static_cast<bool>(hook_fopen));
        } else {
            LogLine("mod_loader", "fopen not found in ucrtbase.dll - asset override disabled");
        }
    } else {
        LogLine("mod_loader", "ucrtbase.dll not loaded - asset override disabled");
    }

    // See CreateFileWHook's comment for why this is needed alongside the
    // fopen hook above - this is what actually redirects rendered asset
    // bytes (textures, etc.), not just an existence-probe call site.
    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    if (kernel32) {
        if (void* create_file_w_addr = GetProcAddress(kernel32, "CreateFileW")) {
            hook_createfilew = safetyhook::create_inline(create_file_w_addr, &CreateFileWHook);
            LogLinef("mod_loader", "asset override CreateFileW hook installed: %d", static_cast<bool>(hook_createfilew));
        }
        // DIAGNOSTIC (2026-07-23) - see hook_readfile's comment above.
        if (void* read_file_addr = GetProcAddress(kernel32, "ReadFile")) {
            hook_readfile = safetyhook::create_inline(read_file_addr, &ReadFileHook);
            LogLinef("mod_loader", "DIAG ReadFile trace hook installed: %d", static_cast<bool>(hook_readfile));
        }
    }

    if (offsets.hook_plaintext_request_body) {
        hook_plaintext_request_body = safetyhook::create_mid(
            chusan_app + offsets.hook_plaintext_request_body,
            [](safetyhook::Context& ctx) {
                // ESI is an MSVC std::string here: length at +0x10, capacity
                // at +0x14, data is *esi if capacity > 15 (heap) else esi
                // itself (SSO, inline buffer) - see versions.h.
                auto const str = reinterpret_cast<std::uint32_t*>(ctx.esi);
                std::uint32_t length = str[4];
                std::uint32_t capacity = str[5];
                auto const data = reinterpret_cast<const std::uint8_t*>(
                    capacity > 15 ? *reinterpret_cast<std::uint32_t*>(ctx.esi) : ctx.esi);

                if (length > 0) {
                    // Stashed, not dispatched here - WinHttpSendRequestHook
                    // dispatches on_network_sent once it has the real
                    // HINTERNET to look up the endpoint. See comments there
                    // and on pending_sent_body's declaration.
                    pending_sent_body.assign(data, data + length);
                }
            });
        LogLinef("mod_loader", "plaintext request body hook installed: %d",
                  static_cast<bool>(hook_plaintext_request_body));
    }

    if (offsets.hook_plaintext_response_body) {
        hook_plaintext_response_body = safetyhook::create_mid(
            chusan_app + offsets.hook_plaintext_response_body,
            [](safetyhook::Context& ctx) {
                // Raw buffer here, not a std::string - (this+0) is the
                // decrypted data pointer, *(this-0x10) its length. See
                // versions.h.
                auto const data = reinterpret_cast<const std::uint8_t*>(ctx.ebp);
                std::uint32_t length = *reinterpret_cast<std::uint32_t*>(ctx.ebp - 0x10);

                if (length > 0) {
                    // No endpoint correlation on this fallback path (dead
                    // in practice - see comment above on hook_winhttp_set_
                    // status_callback for why responses arrive async
                    // instead) - pass an empty endpoint rather than
                    // building handle-tracking for a path that never runs.
                    std::lock_guard<std::mutex> lock(network_callbacks_mutex);
                    for (auto& [mod_name, callback, user_data] : network_received_callbacks) {
                        if (IsModDisabled(mod_name)) {
                            continue;
                        }
                        perf::Scope perf_scope(mod_name.c_str(), "on_network_received");
                        if (!InvokeCallbackGuarded(callback, data, length, "", user_data)) {
                            DisableCrashedMod(mod_name, "on_network_received", g_last_guarded_exception_code);
                        }
                    }
                }
            });
        LogLinef("mod_loader", "plaintext response body hook installed: %d",
                  static_cast<bool>(hook_plaintext_response_body));
    }

    // Deferred: spawns a thread that hooks d3d9.dll's Direct3DCreate9/Ex
    // after the loader lock is released (see d3d9_frame_hook.cpp).
    InstallD3D9FrameHookDeferred();

    LoadModsFrom(game_dir + "mods\\");

    if (screen_events && !StartScreenEvents(&api, [](int screen) { DispatchScreen(static_cast<Screen>(screen)); })) {
        LogLine("mod_loader", "WARNING: the hooks that follow the screens failed, on_screen_entered will stay silent");
        screen_events = false;
    }
    LogLinef("mod_loader", "status: %zu addresses found, %zu missing | screens: %s | track results: %s | requests: %s",
             ResolvedCount(), UnresolvedCount(), screen_events ? "ok" : "NOT AVAILABLE",
             hook_playlog_serializer ? "ok" : "NOT AVAILABLE",
             hook_plaintext_request_body ? "ok" : "not readable on this build");

    return TRUE;
}
