// Auto-calibration: when the running chusanApp.exe build isn't in
// versions.h's table (and the AOB scan for hook_end_of_track succeeds but
// gives no struct-field offsets - those aren't AOB-scannable, see
// dllmain.cpp), this asks the user to play a few tracks and report what
// they saw on the HUD (Justice Critical/Justice/Attack/Miss - all plain
// visible numbers), then automates the same value-scan/rescan convergence
// technique one would use by hand in a memory scanner
// to find the field offsets itself, and persists them so this only has to
// happen once per new game build.

#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "versions.h"

// Maximum number of hook_end_of_track AOB candidates that can be
// simultaneously hooked during calibration - see the comment on
// StartCalibration below for why there can be more than one. A single
// byte pattern matching more than this many places in the whole binary
// would be unusual enough to warrant re-checking the pattern itself
// rather than raising this further.
inline constexpr int kMaxCalibrationCandidates = 8;

// Attempts to load a previously-calibrated (or manually-added) entry for
// this exact build from mods/discovered_offsets.ini.
std::optional<GameOffsets> LoadPersistedOffsets(uint32_t time_date_stamp, uint32_t address_of_entry_point);

// Starts the calibration HTTP server (default port 28599, configurable via
// segatools.ini [mod_loader] calibration_port) and begins capturing a
// memory snapshot of track_state_ptr every time hook_end_of_track fires,
// until the user has submitted enough observations (via the calibration
// web page) to converge on unique offsets for every field. Once converged,
// persists the result to mods/discovered_offsets.ini and calls on_done
// with the discovered offsets (from the calibration server's background
// thread - on_done must be thread-safe).
//
// `candidates` is every offset the AOB scan for hook_end_of_track's byte
// pattern matched in the whole binary, not just the first - a single fixed
// byte pattern can coincidentally match more than one location (only one
// of which, if any, is actually reached during real play; a previous
// single-candidate version of this system silently picked whichever match
// came first and had no way to detect a wrong pick other than the
// calibration page staying stuck forever with zero live data).
// dllmain.cpp installs one mid-hook per candidate; whichever one actually
// fires first in live play is the one calibration proceeds with - this
// makes the whole mechanism self-validating against a NEW, totally
// unrecognized game build without needing Ghidra or any other static
// analysis to hand-pick the right candidate.
void StartCalibration(
    uint32_t time_date_stamp,
    uint32_t address_of_entry_point,
    const std::vector<uintptr_t>& candidates,
    void (*on_done)(const GameOffsets& offsets));

// Called from a candidate's hook_end_of_track mid-hook while calibration
// is active; `candidate_index` identifies which of StartCalibration's
// `candidates` fired (indexes into that same vector). The first candidate
// to ever fire becomes the winner - its snapshots are used for the usual
// convergence process; fires from any other candidate are counted (shown
// on the calibration page) but otherwise ignored, since mixing snapshots
// from two different (and only one truly correct) call sites would
// corrupt the observation set.
void OnCalibrationTrackEnd(int candidate_index, int track_state_ptr);
