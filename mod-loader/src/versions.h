// Known game builds and their confirmed offsets. Add a new entry here
// whenever offset-discovery is repeated for a new chusanApp.exe build.
//
// hook_end_of_track is only used as a fast-path when the exact build is
// already known; if TimeDateStamp/AddressOfEntryPoint don't match any
// entry below, dllmain.cpp falls back to an AOB signature scan for it
// (see find_hook_end_of_track in dllmain.cpp) - the signature is
// version-independent because it targets a fixed, unusually-shaped
// instruction sequence around the call, not a raw address.
//
// The struct-field offsets (music_id, difficulty, ...) are NOT
// AOB-scannable - they're plain data layout, not code, so there's no byte
// pattern to search for. A genuinely new game build with a different
// struct layout needs these re-discovered by hand and a new entry added
// here; there's no way around that for a closed-source native binary.

#pragma once

#include <cstdint>

struct GameOffsets {
    std::uintptr_t hook_end_of_track;
    std::uintptr_t music_id;
    std::uintptr_t difficulty;
    std::uintptr_t total_notes;
    std::uintptr_t miss;
    std::uintptr_t attack;
    std::uintptr_t justice;
    std::uintptr_t max_combo;

    // NO LONGER USED FOR HOOKING (kept only for calibration.ini
    // persistence compatibility) - dllmain.cpp now synthesizes
    // on_track_started/Screen::InGame from the Screen::Loading hook
    // instead (see DispatchScreen in dllmain.cpp). History, for anyone
    // tempted to revive this field:
    //
    // The address below (0x009DFCB0) is inside FUN_009dfbd0, a *generic*
    // STL-style vector-copy helper (confirmed via Ghidra decompile - it
    // just copy-constructs 0x160-byte elements in a loop, nothing
    // song-specific). It happened to also run during song confirm, which
    // is why hooking it worked at all, but it's coincidental, not
    // causal - confirmed live: in one full play session it only fired
    // for the unrelated "play with this card?" dialog right after Login,
    // never for the actual song start.
    //
    // A more targeted fix was attempted: FUN_00DDFCB0 (the real
    // song-select "confirm entry" handler) has two mutually-exclusive
    // branches writing this[5] to 5 (real confirm) or 6 (other case) -
    // hooking right after the "=5" write (0x00DDFD7B) looked like a
    // clean fix from decompile+disassembly alone. Live testing (with
    // install+reached debug logging) proved it installs fine but is
    // NEVER reached during solo play - FUN_00DDFCB0 is provably not on
    // the real song-confirm call path in this build/mode, despite
    // looking correct statically. Do not retry either address without
    // live verification (a debugger attach was attempted this session
    // but blocked - see project history).
    //
    // 0 means "not known for this build" (calibration doesn't discover
    // this one yet - see calibration.cpp).
    std::uintptr_t hook_track_started;

    // Function entry points for each Screen value in modapi.h's Screen
    // enum, indexed by that enum's integer value (Attract=0, Login=1,
    // ...). 0 means "not known for this build" - dllmain.cpp simply
    // doesn't install a hook for that slot, and on_screen_entered never
    // fires that Screen value. 
    std::uintptr_t hook_screens[10];

    // projGame::Entry (the pre-game flow controller: login, name entry,
    // loading, etc.) uses one shared "initFunc" dispatcher for all ~189
    // of its internal states rather than a separate function per state
    // like the other screens - this is that dispatcher's address (0 =
    // not known for this build). The state ID for the state being
    // entered is always at (this + 0x10) when this fires.
    std::uintptr_t hook_entry_state_dispatcher;

    // Maps a subset of projGame::Entry's internal state IDs to Screen
    // enum values, indexed by Screen's integer value - e.g.
    // entry_state_for_screen[(int)Screen::Login] is the state ID that
    // means "player is on the Login screen". -1 = not known / this
    // Screen value isn't covered by projGame::Entry.
    int entry_state_for_screen[10];

    // Instruction address inside FUN_0099fa00 (the "decrypt()" function -
    // mirrors hook_plaintext_request_body's FUN_009A0650 "encrypt()"),
    // right where the decrypted-and-verified plaintext response buffer
    // and its length are both already computed but not yet copied into
    // the caller's output std::string - unlike the request side, this is
    // a *raw* buffer (not an MSVC std::string), so no SSO-layout dance
    // needed: at this exact address, (this + 0) is the plaintext data
    // pointer and *(this - 0x10) is its length. 0 = not known for this
    // build (on_network_received still works via the WinHTTP hooks
    // alone, just returns encrypted bytes on this build).
    std::uintptr_t hook_plaintext_response_body;

    // Instruction address inside FUN_009970c0 (the network-request
    // submission function - reached from UpsertUserAll and friends via
    // FUN_00995350 -> thunk_FUN_009970c0, see the 2026-07-10 network
    // investigation doc), right after its `param_3` (the plaintext,
    // pre-compression, pre-encryption request body) is loaded into ESI
    // but before either happens to it. At this exact address, ESI is an
    // MSVC-layout std::string: length at ESI+0x10, capacity at ESI+0x14,
    // data pointer is *ESI if capacity > 15 else ESI itself (SSO).
    //
    // Found because chusanApp.exe encrypts (AES-256-CBC) *and* deflates
    // its own request bodies before ever handing them to WinHTTP, on top
    // of the transport-level TLS WinHTTP itself provides - so hooking
    // WinHttpSendRequest/WinHttpWriteData (which on_network_sent also
    // does, see dllmain.cpp) only ever sees encrypted, unreadable bytes.
    // This hook is what actually makes on_network_sent's data
    // human-readable. 0 = not known for this build (on_network_sent
    // still works via the WinHTTP hooks alone, just returns encrypted
    // bytes on this build).
    std::uintptr_t hook_plaintext_request_body;

    // ALTERNATIVE anchor mechanism to hook_end_of_track, for builds where
    // no code hook could be found at all (byte-pattern AOB scans are
    // fragile across recompiles - see calibration.cpp's live memory-scan
    // fallback for why). This is an RVA (offset from the module base,
    // same convention as every other field here) of a STATIC location
    // that holds a POINTER to the live track-state struct - found by
    // scanning the image's own writable data sections for a value
    // matching a struct address discovered via live memory value-scan
    // calibration (Cheat-Engine-style: correlate raw HUD numbers the user
    // reports against actual live memory content, no code analysis
    // needed at all). 0 = not known for this build / use hook_end_of_track
    // instead. When non-zero, dllmain.cpp polls
    // *(module_base + poll_track_state_pointer_rva) periodically instead
    // of relying on any code hook firing - see PollTrackStateThread in
    // dllmain.cpp.
    std::uintptr_t poll_track_state_pointer_rva;
};

struct VersionEntry {
    std::uint32_t time_date_stamp;
    std::uint32_t address_of_entry_point;
    GameOffsets offsets;
};

inline constexpr VersionEntry kKnownVersions[] = {
    // SDHD 2.47
    {
        0x699FF437,
        0x00A0AA7C,
        {
            0x009C49B5, // hook_end_of_track
            0x1400,     // music_id
            0x1404,     // difficulty
            0x1A28,     // total_notes
            0x1AC8,     // miss
            0x1ACC,     // attack
            0x1AD0,     // justice
            0x1ADC,     // max_combo
            0x009DFCB0, // hook_track_started (function entry - see comment above re: known false positive).
                        // CONFIRMED LIVE (with install+reached debug logging): 0x00DDFD7B installs fine
                        // but its DEBUG line never fires during solo play - that address is provably not
                        // on the real song-confirm call path despite looking correct from decompile alone
                        // (its only caller is a StateMachine state-handler slot at a late state index,
                        // which may belong to a different mode like NetBattle/Duel - unconfirmed). Do not
                        // retry this exact address without first tracing which mode actually reaches it.
            {
                0x009B5210, // Attract - confirmed, no false positives
                0,          // Login - covered via hook_entry_state_dispatcher instead, see below
                0x00068e8a, // SongSelect - earth::StateMachine<PlaySelectMusicObject::Impl>::vfunction5
                            // (the song-list widget itself, not the EntryObject container -
                            // should fire only while the list is actually shown, unlike
                            // EntryObject's own dispatcher which stayed at a constant state
                            // and fired for its Map/Ticket/GameStart children too)
                0x00023015, // MapSelect - earth::StateMachine<PlayMapSelectObject::Impl>::vfunction5
                0x00046f8d, // TicketSelect - earth::StateMachine<PlayTicketSelectObject::Impl>::vfunction5
                0x0005244b, // GameStartOptions - earth::StateMachine<PlaySelectGameStartObject::Impl>::vfunction5
                0x0003923e, // Loading - earth::StateMachine<EntryLoadObject::Impl>::vfunction5
                0,          // InGame - not covered here (hook_end_of_track covers track *end*)
                0x0004ebcf, // ResultScreen - earth::StateMachine<PlayMusicResultScoreObject::Impl>::vfunction5
                0x00031cd2, // EndCredit - earth::StateMachine<PlayTotalResultObject::Impl>::vfunction5
            },
            0x009C0AC0, // hook_entry_state_dispatcher (projGame::Entry::initFunc dispatcher)
            {
                -1, // Attract
                0,  // Login = State_First - always fires entering the login flow,
                    // even when a card is tapped immediately and State_WaitAimeInLoop
                    // (2) gets skipped entirely (confirmed: direct-tap sequence goes
                    // straight 0 -> 4, never visiting 1 or 2)
                -1, // SongSelect
                -1, // MapSelect
                -1, // TicketSelect
                -1, // GameStartOptions
                -1, // Loading
                -1, // InGame
                -1, // ResultScreen
                -1, // EndCredit
            },
            0x0059FCD9, // hook_plaintext_response_body
            0x005970FA, // hook_plaintext_request_body
        },
    },
};
