// Runtime AOB (array-of-bytes) pattern scanner. Deliberately pure and
// Windows-API-free so it's unit-testable against synthetic byte buffers
// (mod-loader/test/pattern_scan_test.cpp) without chusanApp.exe or the
// game running - dllmain.cpp's ModAPI-facing scan_pattern wrapper
// resolves the real module memory span and calls this.
//
// Pattern syntax: space-separated two-hex-digit bytes or ??/? wildcards,
// e.g. "48 8B ?? ?? E8" - deliberately simpler than the vendored ppp.h's
// compile-time-template DSL (no capture groups, no position markers),
// since ppp.h's pattern is a non-type template parameter and can't be
// supplied as a runtime string across ModAPI's C-style function-pointer
// boundary.

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

// Searches `memory` for the first match of `pattern` at or after
// `start_offset`. Returns the matching offset (an index into `memory`),
// or SIZE_MAX if no match was found, or if `pattern` contains a token
// that isn't a valid two-hex-digit byte or a ?/?? wildcard.
size_t ScanPattern(std::span<const std::uint8_t> memory, const char* pattern, size_t start_offset);
