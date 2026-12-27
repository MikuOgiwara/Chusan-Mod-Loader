#include <windows.h>

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>

#include "../src/apply_patch.h"

static std::uint8_t g_buffer[4] = {0x01, 0x02, 0x03, 0x04};

int main() {
    int failures = 0;

    // Success case: bytes at the target address match `original`, so the
    // patch must be written and the function must return true.
    {
        std::uint8_t const original[4] = {0x01, 0x02, 0x03, 0x04};
        std::uint8_t const patched[4] = {0xAA, 0xBB, 0xCC, 0xDD};
        std::string log;
        bool const ok = ApplyBytePatch(reinterpret_cast<std::uintptr_t>(g_buffer), 0,
                                        original, patched, 4, log);
        if (!ok || std::memcmp(g_buffer, patched, 4) != 0) {
            printf("FAIL: success case did not apply the patch (ok=%d, log=%s)\n", ok, log.c_str());
            failures++;
        } else {
            printf("PASS: success case applied the patch (%s)\n", log.c_str());
        }
    }

    // Reset the buffer, then verify a mismatched `original` is rejected and
    // the buffer is left untouched - never write blind.
    std::memcpy(g_buffer, "\x01\x02\x03\x04", 4);
    {
        std::uint8_t const wrong_original[4] = {0xFF, 0xFF, 0xFF, 0xFF};
        std::uint8_t const patched[4] = {0xAA, 0xBB, 0xCC, 0xDD};
        std::string log;
        bool const ok = ApplyBytePatch(reinterpret_cast<std::uintptr_t>(g_buffer), 0,
                                        wrong_original, patched, 4, log);
        if (ok || std::memcmp(g_buffer, "\x01\x02\x03\x04", 4) != 0) {
            printf("FAIL: mismatch case wrongly applied the patch (ok=%d, log=%s)\n", ok, log.c_str());
            failures++;
        } else {
            printf("PASS: mismatch case correctly rejected (%s)\n", log.c_str());
        }
    }

    // ResolveFileOffsetToRva: patches are given as
    // raw file offsets (as seen in a hex editor / CFF Explorer on
    // the .exe on disk), not RVAs - PE section alignment means these
    // diverge past the first section (FileAlignment vs SectionAlignment).
    // Use this process's own module (a real, loaded PE image) to verify
    // the conversion against an independently-computed expected RVA,
    // without needing chusanApp.exe at test time.
    {
        auto* base = reinterpret_cast<std::uint8_t*>(GetModuleHandleA(nullptr));
        auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
        auto* section = IMAGE_FIRST_SECTION(nt);

        // Pick an offset 4 bytes into the first section's raw data - its
        // expected RVA is 4 bytes into that section's virtual address,
        // computed here independently of ResolveFileOffsetToRva's own logic.
        std::uintptr_t const file_offset = section->PointerToRawData + 4;
        std::uintptr_t const expected_rva = section->VirtualAddress + 4;

        std::uintptr_t const rva = ResolveFileOffsetToRva(
                reinterpret_cast<std::uintptr_t>(base), file_offset);

        if (rva != expected_rva) {
            printf("FAIL: ResolveFileOffsetToRva(file_offset=%#zx) = %#zx, expected %#zx\n",
                   file_offset, rva, expected_rva);
            failures++;
        } else {
            printf("PASS: ResolveFileOffsetToRva correctly maps a file offset to its RVA\n");
        }
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All tests PASSED\n");
    return 0;
}
