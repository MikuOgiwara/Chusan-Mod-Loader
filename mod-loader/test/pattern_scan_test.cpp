#include <cstdio>
#include <cstdint>
#include <vector>

#include "../../recipe-engine/pattern_scan.h"
#include "../src/mapped_image.h"

int main() {
    int failures = 0;

    std::vector<std::uint8_t> const memory = {
        0x11, 0x22, 0x33, 0x48, 0x8B, 0x05, 0xAA, 0xE8, 0x44, 0x55,
        0x48, 0x8B, 0x0D, 0xBB, 0xE8, 0x66,
    };

    // Exact-byte match with no wildcards, found at the very start.
    {
        size_t const result = ScanPattern(memory, "11 22 33", 0);
        if (result != 0) {
            printf("FAIL: exact match at start expected offset 0, got %zu\n", result);
            failures++;
        } else {
            printf("PASS: exact-byte pattern matches at the start of memory\n");
        }
    }

    // Wildcard bytes (??) match any byte value - "48 8B ?? ?? E8" should
    // match the first occurrence at offset 3 (48 8B 05 AA E8).
    {
        size_t const result = ScanPattern(memory, "48 8B ?? ?? E8", 0);
        if (result != 3) {
            printf("FAIL: wildcard pattern expected offset 3, got %zu\n", result);
            failures++;
        } else {
            printf("PASS: wildcard bytes (??) match any byte value\n");
        }
    }

    // A single "?" (not "??") is also accepted as a full-byte wildcard.
    {
        size_t const result = ScanPattern(memory, "48 8B ? ? E8", 0);
        if (result != 3) {
            printf("FAIL: single-? wildcard expected offset 3, got %zu\n", result);
            failures++;
        } else {
            printf("PASS: single \"?\" is accepted as a full-byte wildcard\n");
        }
    }

    // Searching from start_offset past the first match must find the
    // SECOND occurrence instead (offset 10: 48 8B 0D BB E8).
    {
        size_t const result = ScanPattern(memory, "48 8B ?? ?? E8", 4);
        if (result != 10) {
            printf("FAIL: second-match search expected offset 10, got %zu\n", result);
            failures++;
        } else {
            printf("PASS: start_offset skips past the first match to find the next one\n");
        }
    }

    // A pattern that doesn't exist anywhere in memory returns SIZE_MAX.
    {
        size_t const result = ScanPattern(memory, "FF FF FF FF", 0);
        if (result != SIZE_MAX) {
            printf("FAIL: non-existent pattern expected SIZE_MAX, got %zu\n", result);
            failures++;
        } else {
            printf("PASS: a pattern with no match returns SIZE_MAX\n");
        }
    }

    // A malformed pattern token (not 2 hex digits, not ?/??) also
    // returns SIZE_MAX rather than crashing or matching garbage.
    {
        size_t const result = ScanPattern(memory, "48 ZZ 33", 0);
        if (result != SIZE_MAX) {
            printf("FAIL: malformed pattern expected SIZE_MAX, got %zu\n", result);
            failures++;
        } else {
            printf("PASS: a malformed pattern token returns SIZE_MAX\n");
        }
    }

    // An image whose end is reserved but not mapped (2.55): only the mapped
    // part counts, with several protections in it.
    {
        auto* const image = static_cast<std::uint8_t*>(VirtualAlloc(nullptr, 0x4000, MEM_RESERVE, PAGE_NOACCESS));
        VirtualAlloc(image, 0x1000, MEM_COMMIT, PAGE_READONLY);
        VirtualAlloc(image + 0x1000, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        if (MappedImageSize(image, 0x4000) != 0x2000 || MappedImageSize(image, 0x1800) != 0x1800) {
            printf("FAIL: MappedImageSize does not stop at the unmapped part\n");
            failures++;
        } else {
            printf("PASS: MappedImageSize stops at the unmapped part\n");
        }
        VirtualFree(image, 0, MEM_RELEASE);
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All tests PASSED\n");
    return 0;
}
