#include "pattern_scan.h"

#include <cctype>
#include <optional>
#include <vector>

namespace {

std::optional<int> HexDigit(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return std::nullopt;
}

// A parsed pattern element - either an exact byte to match, or a
// wildcard that matches anything.
struct PatternByte {
    bool is_wildcard = false;
    std::uint8_t value = 0;
};

// Parses a whitespace-separated pattern string into PatternByte
// elements. Returns std::nullopt if any token is malformed (not exactly
// "?", "??", or two hex digits).
std::optional<std::vector<PatternByte>> ParsePattern(const char* pattern) {
    std::vector<PatternByte> result;
    const char* p = pattern;

    while (*p) {
        while (*p == ' ') {
            ++p;
        }
        if (!*p) {
            break;
        }

        if (p[0] == '?') {
            result.push_back({true, 0});
            ++p;
            if (p[0] == '?') {
                ++p;
            }
            continue;
        }

        auto const high = HexDigit(p[0]);
        if (!high) {
            return std::nullopt;
        }
        auto const low = p[1] ? HexDigit(p[1]) : std::nullopt;
        if (!low) {
            return std::nullopt;
        }
        result.push_back({false, static_cast<std::uint8_t>((*high << 4) | *low)});
        p += 2;
    }

    return result;
}

} // namespace

size_t ScanPattern(std::span<const std::uint8_t> memory, const char* pattern, size_t start_offset) {
    auto const parsed = ParsePattern(pattern);
    if (!parsed || parsed->empty()) {
        return SIZE_MAX;
    }

    size_t const pattern_size = parsed->size();
    if (start_offset >= memory.size() || pattern_size > memory.size()) {
        return SIZE_MAX;
    }

    for (size_t base = start_offset; base <= memory.size() - pattern_size; ++base) {
        bool matched = true;
        for (size_t i = 0; i < pattern_size; ++i) {
            const PatternByte& pb = (*parsed)[i];
            if (!pb.is_wildcard && memory[base + i] != pb.value) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return base;
        }
    }

    return SIZE_MAX;
}
