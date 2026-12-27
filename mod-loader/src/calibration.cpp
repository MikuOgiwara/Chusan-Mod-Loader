#include "calibration.h"

#include <winsock2.h>
#include <windows.h>
#include <psapi.h>

#include "mapped_image.h"

#include <cstdio>
#include <cstring>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

// Declared (not defined) here - both are defined with external linkage in
// dllmain.cpp. No header exposes them outside dllmain.cpp today, so
// they're redeclared here with matching signatures rather than adding a
// new shared header just for this.
extern void LogLine(const char* mod_name, const char* message);
extern void LogLinef(const char* mod_name, const char* fmt, ...);

namespace {

constexpr size_t kSnapshotSize = 0x3000; // covers every known field with margin
constexpr size_t kMaxCandidates = 200000; // sane upper bound before we consider a field ambiguous

constexpr auto kIniPath = "mods\\discovered_offsets.ini";

struct Observation {
    std::vector<uint8_t> snapshot;
    int total_notes; // derived: user's reported justice_critical + justice + attack + miss
    int miss;
    int attack;
    int justice;
    int max_combo;
};

struct FieldCandidates {
    std::optional<std::vector<size_t>> offsets; // nullopt = not yet initialized
};

auto static state_mutex = std::mutex{};
auto static observations = std::vector<Observation>{};
auto static pending_snapshot = std::vector<uint8_t>{};
auto static has_pending_snapshot = false;

auto static cand_total_notes = FieldCandidates{};
auto static cand_miss = FieldCandidates{};
auto static cand_attack = FieldCandidates{};
auto static cand_justice = FieldCandidates{};
auto static cand_max_combo = FieldCandidates{};

auto static g_time_date_stamp = uint32_t{0};
auto static g_entry_point = uint32_t{0};
auto static g_hook_offset = uintptr_t{0};
void (*g_on_done)(const GameOffsets&) = nullptr;
auto static g_done = false;

// One or more hook_end_of_track byte-pattern matches - see calibration.h's
// comment on StartCalibration for why there can be more than one, and how
// the winner is picked empirically (whichever fires first in real play)
// rather than assumed from the AOB scan alone.
auto static g_hook_candidates = std::vector<uintptr_t>{};
auto static g_hook_candidate_fire_counts = std::vector<uint32_t>{};
auto static g_winning_candidate = int{-1}; // -1 = no candidate has fired yet

// ---------------------------------------------------------------------
// Live memory-scan calibration - a fallback for when NO hook_end_of_track
// AOB candidate ever fires live (see chusan-re/ research docs: a fixed
// byte pattern matching a specific instruction sequence is fragile across
// recompiles - it can coincidentally match unrelated code in a new build,
// or simply fail to match the real call site at all). This mode needs no
// code pattern whatsoever: it finds the track-state fields purely by
// correlating raw HUD numbers the user reports against actual live
// process memory content (the same idea as a Cheat-Engine "unknown
// initial value" scan), then locates a stable pointer to that same struct
// in the game's own static data so it can be found again on future
// launches without repeating the scan.
struct LiveScanField {
    std::vector<uintptr_t> candidates; // absolute addresses, not yet narrowed if empty AND !started
    bool started = false;
};

auto static live_scan_active = false;
auto static live_scan_observation_count = int{0};
auto static live_scan_total_notes = LiveScanField{};
auto static live_scan_miss = LiveScanField{};
auto static live_scan_attack = LiveScanField{};
auto static live_scan_justice = LiveScanField{};
auto static live_scan_max_combo = LiveScanField{};

// Every MEM_COMMIT/MEM_PRIVATE/PAGE_READWRITE region below a sane size cap
// - typical heap allocations, where a live game object's fields actually
// live. Read directly (in-process pointer dereference, not
// ReadProcessMemory - we ARE the target process) since these are our own
// committed, readable pages.
std::vector<std::pair<uintptr_t, size_t>> EnumerateScannableRegions() {
    std::vector<std::pair<uintptr_t, size_t>> regions;
    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t address = 0;
    constexpr size_t kMaxRegionSize = 64 * 1024 * 1024;

    while (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        auto const region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        auto const region_size = static_cast<size_t>(mbi.RegionSize);

        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE
            && (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_EXECUTE_READWRITE)
            && region_size > 0 && region_size <= kMaxRegionSize) {
            regions.emplace_back(region_base, region_size);
        }

        auto const next = region_base + region_size;
        if (next <= address) {
            break; // overflow/end of address space
        }
        address = next;
    }

    return regions;
}

// First call for a field (started == false): full scan of every
// candidate region for the target value. Later calls: much cheaper -
// just re-read each surviving candidate address directly and keep the
// ones that still match, exactly like Cheat Engine's "next scan".
void ApplyLiveScanObservation(LiveScanField& field, int target_value) {
    if (!field.started) {
        field.started = true;
        for (auto const& [base, size] : EnumerateScannableRegions()) {
            auto const* data = reinterpret_cast<const uint8_t*>(base);
            for (size_t off = 0; off + 4 <= size; off += 4) {
                int value;
                std::memcpy(&value, data + off, 4);
                if (value == target_value) {
                    field.candidates.push_back(base + off);
                }
            }
            if (field.candidates.size() > kMaxCandidates) {
                break; // this field isn't narrowing usefully yet - too common a value
            }
        }
        return;
    }

    std::vector<uintptr_t> filtered;
    for (auto address : field.candidates) {
        int value;
        std::memcpy(&value, reinterpret_cast<const void*>(address), 4);
        if (value == target_value) {
            filtered.push_back(address);
        }
    }
    field.candidates = std::move(filtered);
}

bool LiveScanFieldConverged(const LiveScanField& field) {
    return field.started && field.candidates.size() == 1;
}

bool LiveScanAllConverged() {
    return LiveScanFieldConverged(live_scan_total_notes) && LiveScanFieldConverged(live_scan_miss)
        && LiveScanFieldConverged(live_scan_attack) && LiveScanFieldConverged(live_scan_justice)
        && LiveScanFieldConverged(live_scan_max_combo);
}

// Once every field has narrowed to exactly one absolute address, find a
// STATIC location (inside chusanApp.exe's own loaded image - a fixed RVA,
// unlike any heap address) that currently holds a pointer value P such
// that field_address - P is a small, sane offset - i.e. P is presumably
// the track-state struct's base address, and this field lives at that
// small offset from it. Scans the WHOLE loaded image (simpler and safe -
// only its mapped part, all readable) rather
// than trying to isolate .data/.bss specifically.
std::optional<std::pair<uintptr_t, size_t>> FindStaticPointerNear(uintptr_t field_address) {
    MODULEINFO modinfo{};
    if (!GetModuleInformation(GetCurrentProcess(), GetModuleHandleA(nullptr), &modinfo, sizeof(modinfo))) {
        return std::nullopt;
    }

    auto* base = reinterpret_cast<uint8_t*>(modinfo.lpBaseOfDll);
    auto const size = MappedImageSize(modinfo.lpBaseOfDll, modinfo.SizeOfImage);
    constexpr uintptr_t kMaxStructSize = 0x2000; // generous margin for the track-state struct

    std::optional<std::pair<uintptr_t, size_t>> found;
    int match_count = 0;
    for (size_t off = 0; off + 4 <= size; off += 4) {
        uint32_t value;
        std::memcpy(&value, base + off, 4);
        if (value != 0 && field_address >= value && (field_address - value) < kMaxStructSize) {
            found = std::make_pair(static_cast<uintptr_t>(off), static_cast<size_t>(field_address - value));
            match_count++;
        }
    }

    // Ambiguous (more than one static slot happens to look like a valid
    // pointer near this field) - safer to report nothing than to silently
    // pick a possibly-wrong one; the calibration page surfaces this so
    // the user can try more (differing!) observations to hopefully make
    // the resolved field address itself more distinctive, or the offset
    // math below can be re-tried once other fields also narrow.
    if (match_count != 1) {
        return std::nullopt;
    }
    return found;
}

void ApplyObservation(FieldCandidates& field, const std::vector<uint8_t>& snapshot, int target_value) {
    if (!field.offsets.has_value()) {
        std::vector<size_t> initial;
        for (size_t off = 0; off + 4 <= snapshot.size(); off += 4) {
            int value;
            std::memcpy(&value, snapshot.data() + off, 4);
            if (value == target_value) {
                initial.push_back(off);
            }
        }
        field.offsets = std::move(initial);
        return;
    }

    std::vector<size_t> filtered;
    for (size_t off : *field.offsets) {
        int value;
        std::memcpy(&value, snapshot.data() + off, 4);
        if (value == target_value) {
            filtered.push_back(off);
        }
    }
    field.offsets = std::move(filtered);
}

void RunConvergence() {
    for (const auto& obs : observations) {
        ApplyObservation(cand_total_notes, obs.snapshot, obs.total_notes);
        ApplyObservation(cand_miss, obs.snapshot, obs.miss);
        ApplyObservation(cand_attack, obs.snapshot, obs.attack);
        ApplyObservation(cand_justice, obs.snapshot, obs.justice);
        ApplyObservation(cand_max_combo, obs.snapshot, obs.max_combo);
    }
}

bool AllConverged() {
    auto converged = [](const FieldCandidates& f) {
        return f.offsets.has_value() && f.offsets->size() == 1;
    };
    return converged(cand_total_notes) && converged(cand_miss) && converged(cand_attack)
        && converged(cand_justice) && converged(cand_max_combo);
}

std::string SectionName(uint32_t time_date_stamp, uint32_t entry_point) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%08X_%08X", time_date_stamp, entry_point);
    return buf;
}

void PersistOffsets(uint32_t time_date_stamp, uint32_t entry_point, const GameOffsets& offsets) {
    std::string section = SectionName(time_date_stamp, entry_point);
    char buf[32];

    auto write = [&](const char* key, std::uintptr_t value) {
        snprintf(buf, sizeof(buf), "0x%zX", static_cast<size_t>(value));
        WritePrivateProfileStringA(section.c_str(), key, buf, kIniPath);
    };

    write("hook_end_of_track", offsets.hook_end_of_track);
    write("music_id", offsets.music_id);
    write("difficulty", offsets.difficulty);
    write("total_notes", offsets.total_notes);
    write("miss", offsets.miss);
    write("attack", offsets.attack);
    write("justice", offsets.justice);
    write("max_combo", offsets.max_combo);
    write("hook_track_started", offsets.hook_track_started);
    write("poll_track_state_pointer_rva", offsets.poll_track_state_pointer_rva);
}

// Once every live-scan field has narrowed to one address, resolves a
// static pointer near total_notes (usually the most distinctive/least
// common value, so the least likely to hit an ambiguous static-pointer
// match) and derives every other field's offset from that same struct
// base - producing a normal GameOffsets exactly like the hook-based path
// would, just discovered without any code hook at all.
bool TryFinishLiveScan() {
    if (!LiveScanAllConverged()) {
        return false;
    }

    auto const anchor_field_address = live_scan_total_notes.candidates[0];
    auto const found = FindStaticPointerNear(anchor_field_address);
    if (!found) {
        return false; // ambiguous or not found yet - more (differing!) observations may help
    }
    auto const [static_rva, total_notes_offset] = *found;

    auto const struct_base = anchor_field_address - total_notes_offset;
    auto const relative_offset = [&](uintptr_t field_address) {
        return static_cast<std::uintptr_t>(field_address - struct_base);
    };

    GameOffsets offsets{};
    offsets.hook_end_of_track = 0; // not applicable - this build is polled, not hooked
    offsets.poll_track_state_pointer_rva = static_rva;
    offsets.total_notes = relative_offset(anchor_field_address);
    offsets.miss = relative_offset(live_scan_miss.candidates[0]);
    offsets.attack = relative_offset(live_scan_attack.candidates[0]);
    offsets.justice = relative_offset(live_scan_justice.candidates[0]);
    offsets.max_combo = relative_offset(live_scan_max_combo.candidates[0]);
    offsets.music_id = 0;    // not calibrated by this mode (same limitation as the hook-based path)
    offsets.difficulty = 0;
    offsets.hook_track_started = 0;

    PersistOffsets(g_time_date_stamp, g_entry_point, offsets);
    g_done = true;
    if (g_on_done) {
        g_on_done(offsets);
    }
    return true;
}

std::string RenderPage() {
    std::lock_guard<std::mutex> lock(state_mutex);

    std::ostringstream html;
    html << "<html><body style='font-family:sans-serif'>"
         << "<h2>CHUNITHM mod loader - offset calibration</h2>";

    if (g_done) {
        html << "<p><b>Calibration complete!</b> Offsets saved to mods\\discovered_offsets.ini. "
             << "You can close this page and keep playing normally.</p>";
        return html.str();
    }

    html << "<p>This game build isn't recognized yet. Play a track to the end, "
         << "then read the four numbers off the result HUD (Justice Critical, Justice, "
         << "Attack, Miss) and submit them below. Repeat for a few different tracks "
         << "(3-5 usually) until every field below says \"converged\".</p>";

    html << "<p><b>Hook candidates</b> (" << g_hook_candidates.size()
         << " place(s) in the binary matched the byte pattern used to find track-end events - "
         << "whichever one actually fires first in real play is used; a candidate stuck at 0 "
         << "fires is a dead/false-positive match and can be ignored):</p><ul>";
    for (size_t i = 0; i < g_hook_candidates.size(); ++i) {
        html << "<li>#" << i << " (offset 0x" << std::hex << g_hook_candidates[i] << std::dec << "): "
             << g_hook_candidate_fire_counts[i] << " fire(s)";
        if (static_cast<int>(i) == g_winning_candidate) {
            html << " <b>[ACTIVE]</b>";
        } else if (g_hook_candidate_fire_counts[i] > 0) {
            html << " [fired, but a different candidate already won - ignored]";
        }
        html << "</li>";
    }
    html << "</ul>";

    html << "<p>Observations so far: " << observations.size() << "</p>"
         << "<ul>"
         << "<li>Total Notes: " << (cand_total_notes.offsets ? std::to_string(cand_total_notes.offsets->size()) + " candidate(s)" : "no data yet") << "</li>"
         << "<li>Miss: " << (cand_miss.offsets ? std::to_string(cand_miss.offsets->size()) + " candidate(s)" : "no data yet") << "</li>"
         << "<li>Attack: " << (cand_attack.offsets ? std::to_string(cand_attack.offsets->size()) + " candidate(s)" : "no data yet") << "</li>"
         << "<li>Justice: " << (cand_justice.offsets ? std::to_string(cand_justice.offsets->size()) + " candidate(s)" : "no data yet") << "</li>"
         << "<li>Max Combo: " << (cand_max_combo.offsets ? std::to_string(cand_max_combo.offsets->size()) + " candidate(s)" : "no data yet") << "</li>"
         << "</ul>";

    if (!has_pending_snapshot) {
        html << "<p><i>Waiting for a track to end...</i></p>";
    } else {
        html << "<form action=\"/submit\" method=\"get\">"
             << "Justice Critical: <input name=\"jcrit\" type=\"number\" required><br>"
             << "Justice: <input name=\"justice\" type=\"number\" required><br>"
             << "Attack: <input name=\"attack\" type=\"number\" required><br>"
             << "Miss: <input name=\"miss\" type=\"number\" required><br>"
             << "Max Combo: <input name=\"maxcombo\" type=\"number\" required><br>"
             << "<input type=\"submit\" value=\"Submit\"></form>";
    }

    html << "<hr><p>If no hook candidate above ever reaches more than 0 fires after several "
         << "tracks, the byte pattern probably didn't match anything real for this build. Try "
         << "<a href=\"/livescan\">the live memory scan</a> instead - it needs no code pattern "
         << "at all, just the same HUD numbers.</p>";

    html << "</body></html>";
    return html.str();
}

std::string RenderLiveScanPage() {
    std::lock_guard<std::mutex> lock(state_mutex);

    std::ostringstream html;
    html << "<html><body style='font-family:sans-serif'>"
         << "<h2>CHUNITHM mod loader - live memory scan calibration</h2>";

    if (g_done) {
        html << "<p><b>Calibration complete!</b> Offsets saved to mods\\discovered_offsets.ini. "
             << "You can close this page and keep playing normally.</p></body></html>";
        return html.str();
    }

    html << "<p>This mode needs no code pattern at all - it finds the track-result fields purely "
         << "from live memory content, correlated against the numbers you report. Play a track to "
         << "the end (as Guest, to avoid touching real save data), read the four numbers off the "
         << "result HUD, and submit them <b>immediately, before leaving the result screen</b> "
         << "(the fields may reset or move once you navigate away). <b>Important:</b> the values "
         << "must actually differ between submissions to narrow anything down - playing the exact "
         << "same song and deliberately getting the exact same miss count every time gives the "
         << "scan nothing to distinguish the right address from a coincidental match. Vary at "
         << "least one number each time (a different song, or a different deliberate miss count) "
         << "- repeat for 3-5 differing observations until every field below says "
         << "\"1 candidate\".</p>";

    html << "<p>Observations so far: " << live_scan_observation_count << "</p><ul>"
         << "<li>Total Notes: " << (live_scan_total_notes.started ? std::to_string(live_scan_total_notes.candidates.size()) + " candidate(s)" : "no data yet") << "</li>"
         << "<li>Miss: " << (live_scan_miss.started ? std::to_string(live_scan_miss.candidates.size()) + " candidate(s)" : "no data yet") << "</li>"
         << "<li>Attack: " << (live_scan_attack.started ? std::to_string(live_scan_attack.candidates.size()) + " candidate(s)" : "no data yet") << "</li>"
         << "<li>Justice: " << (live_scan_justice.started ? std::to_string(live_scan_justice.candidates.size()) + " candidate(s)" : "no data yet") << "</li>"
         << "<li>Max Combo: " << (live_scan_max_combo.started ? std::to_string(live_scan_max_combo.candidates.size()) + " candidate(s)" : "no data yet") << "</li>"
         << "</ul>";

    if (LiveScanAllConverged()) {
        html << "<p>Every field has narrowed to exactly one candidate, but a stable static pointer "
             << "to the struct hasn't been found yet (or was ambiguous) - submit one more "
             << "(differing) observation to try again.</p>";
    }

    html << "<form action=\"/livescan/submit\" method=\"get\">"
         << "Justice Critical: <input name=\"jcrit\" type=\"number\" required><br>"
         << "Justice: <input name=\"justice\" type=\"number\" required><br>"
         << "Attack: <input name=\"attack\" type=\"number\" required><br>"
         << "Miss: <input name=\"miss\" type=\"number\" required><br>"
         << "Max Combo: <input name=\"maxcombo\" type=\"number\" required><br>"
         << "<input type=\"submit\" value=\"Submit\"></form>";

    html << "</body></html>";
    return html.str();
}

int QueryInt(const std::string& query, const std::string& key) {
    auto pos = query.find(key + "=");
    if (pos == std::string::npos) {
        return 0;
    }
    return std::atoi(query.c_str() + pos + key.size() + 1);
}

void HandleSubmit(const std::string& query) {
    std::lock_guard<std::mutex> lock(state_mutex);
    if (!has_pending_snapshot || g_done) {
        return;
    }

    int jcrit = QueryInt(query, "jcrit");
    int justice = QueryInt(query, "justice");
    int attack = QueryInt(query, "attack");
    int miss = QueryInt(query, "miss");
    int max_combo = QueryInt(query, "maxcombo");

    Observation obs;
    obs.snapshot = pending_snapshot;
    obs.total_notes = jcrit + justice + attack + miss;
    obs.miss = miss;
    obs.attack = attack;
    obs.justice = justice;
    obs.max_combo = max_combo;
    observations.push_back(std::move(obs));
    has_pending_snapshot = false;

    RunConvergence();

    if (AllConverged() && g_on_done) {
        GameOffsets offsets{};
        offsets.hook_end_of_track = g_hook_offset;
        offsets.music_id = 0; // not calibrated in v1 - see calibration.h
        offsets.difficulty = 0;
        offsets.hook_track_started = 0; // not calibrated - see versions.h
        offsets.total_notes = (*cand_total_notes.offsets)[0];
        offsets.miss = (*cand_miss.offsets)[0];
        offsets.attack = (*cand_attack.offsets)[0];
        offsets.justice = (*cand_justice.offsets)[0];
        offsets.max_combo = (*cand_max_combo.offsets)[0];

        PersistOffsets(g_time_date_stamp, g_entry_point, offsets);
        g_done = true;
        g_on_done(offsets);
    }
}

void HandleLiveScanSubmit(const std::string& query) {
    std::lock_guard<std::mutex> lock(state_mutex);
    if (g_done) {
        return;
    }

    int jcrit = QueryInt(query, "jcrit");
    int justice = QueryInt(query, "justice");
    int attack = QueryInt(query, "attack");
    int miss = QueryInt(query, "miss");
    int max_combo = QueryInt(query, "maxcombo");
    int total_notes = jcrit + justice + attack + miss;

    LogLinef("mod_loader",
             "livescan: submission #%d received - jcrit=%d justice=%d attack=%d miss=%d maxcombo=%d "
             "(derived total_notes=%d)",
             live_scan_observation_count + 1, jcrit, justice, attack, miss, max_combo, total_notes);

    ApplyLiveScanObservation(live_scan_total_notes, total_notes);
    ApplyLiveScanObservation(live_scan_miss, miss);
    ApplyLiveScanObservation(live_scan_attack, attack);
    ApplyLiveScanObservation(live_scan_justice, justice);
    ApplyLiveScanObservation(live_scan_max_combo, max_combo);
    live_scan_observation_count++;

    LogLinef("mod_loader",
             "livescan: after submission #%d - total_notes=%zu miss=%zu attack=%zu justice=%zu max_combo=%zu "
             "candidate(s)",
             live_scan_observation_count, live_scan_total_notes.candidates.size(), live_scan_miss.candidates.size(),
             live_scan_attack.candidates.size(), live_scan_justice.candidates.size(),
             live_scan_max_combo.candidates.size());

    TryFinishLiveScan();
}

void SendHttpResponse(SOCKET client, const std::string& body) {
    std::ostringstream oss;
    oss << "HTTP/1.1 200 OK\r\n"
        << "Content-Type: text/html\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    const std::string response = oss.str();
    send(client, response.data(), static_cast<int>(response.size()), 0);
}

void HandleClient(SOCKET client) {
    char buffer[2048]{};
    int received = recv(client, buffer, sizeof(buffer) - 1, 0);
    if (received > 0) {
        std::string request(buffer, static_cast<size_t>(received));
        if (request.starts_with("GET /livescan/submit")) {
            HandleLiveScanSubmit(request);
            SendHttpResponse(client, RenderLiveScanPage());
        } else if (request.starts_with("GET /livescan")) {
            SendHttpResponse(client, RenderLiveScanPage());
        } else {
            if (request.starts_with("GET /submit")) {
                HandleSubmit(request);
            }
            SendHttpResponse(client, RenderPage());
        }
    }
    shutdown(client, SD_BOTH);
    closesocket(client);
}

void ServerLoop(uint16_t port) {
    WSADATA wsa_data{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        return;
    }

    SOCKET listen_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_socket == INVALID_SOCKET) {
        WSACleanup();
        return;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons(port);

    if (bind(listen_socket, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR
        || listen(listen_socket, SOMAXCONN) == SOCKET_ERROR) {
        closesocket(listen_socket);
        WSACleanup();
        return;
    }

    while (true) {
        SOCKET client = accept(listen_socket, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            break;
        }
        HandleClient(client);
    }

    closesocket(listen_socket);
    WSACleanup();
}

} // namespace

std::optional<GameOffsets> LoadPersistedOffsets(uint32_t time_date_stamp, uint32_t address_of_entry_point) {
    std::string section = SectionName(time_date_stamp, address_of_entry_point);

    auto read = [&](const char* key) -> std::uintptr_t {
        char buf[32]{};
        GetPrivateProfileStringA(section.c_str(), key, "", buf, sizeof(buf), kIniPath);
        if (buf[0] == '\0') {
            return 0;
        }
        return static_cast<std::uintptr_t>(strtoul(buf, nullptr, 0));
    };

    auto hook = read("hook_end_of_track");
    auto poll_rva = read("poll_track_state_pointer_rva");
    if (hook == 0 && poll_rva == 0) {
        return std::nullopt; // no persisted entry for this build
    }

    GameOffsets offsets{};
    offsets.hook_end_of_track = hook;
    offsets.poll_track_state_pointer_rva = poll_rva;
    offsets.music_id = read("music_id");
    offsets.difficulty = read("difficulty");
    offsets.total_notes = read("total_notes");
    offsets.miss = read("miss");
    offsets.attack = read("attack");
    offsets.justice = read("justice");
    offsets.max_combo = read("max_combo");
    offsets.hook_track_started = read("hook_track_started"); // 0 if absent, fine
    return offsets;
}

void StartCalibration(
        uint32_t time_date_stamp,
        uint32_t address_of_entry_point,
        const std::vector<uintptr_t>& candidates,
        void (*on_done)(const GameOffsets&)) {
    g_time_date_stamp = time_date_stamp;
    g_entry_point = address_of_entry_point;
    g_hook_candidates = candidates;
    g_hook_candidate_fire_counts.assign(candidates.size(), 0);
    g_winning_candidate = -1;
    g_on_done = on_done;

    uint16_t port = static_cast<uint16_t>(GetPrivateProfileIntW(
        L"mod_loader", L"calibration_port", 28599, L".\\segatools.ini"));

    std::thread(ServerLoop, port).detach();
}

void OnCalibrationTrackEnd(int candidate_index, int track_state_ptr) {
    std::lock_guard<std::mutex> lock(state_mutex);
    if (g_done) {
        return;
    }

    if (candidate_index >= 0 && static_cast<size_t>(candidate_index) < g_hook_candidate_fire_counts.size()) {
        g_hook_candidate_fire_counts[static_cast<size_t>(candidate_index)]++;
    }

    if (g_winning_candidate == -1) {
        g_winning_candidate = candidate_index;
        g_hook_offset = g_hook_candidates[static_cast<size_t>(candidate_index)];
    } else if (candidate_index != g_winning_candidate) {
        // A different candidate also fires live - keep counting it (shown
        // on the calibration page) but don't let its data mix with the
        // winner's observation set.
        return;
    }

    pending_snapshot.assign(
        reinterpret_cast<uint8_t*>(track_state_ptr),
        reinterpret_cast<uint8_t*>(track_state_ptr) + kSnapshotSize);
    has_pending_snapshot = true;
}
