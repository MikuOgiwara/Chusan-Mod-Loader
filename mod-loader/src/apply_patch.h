// Verify-then-write byte patch primitive. Deliberately knows nothing about
// patch names, ini files, or which game build it's running on - just "do
// these bytes match, and if so, overwrite them". Header-only so it can be
// unit-tested (mod-loader/test/apply_patch_test.cpp) without loading the
// real mod_loader.dll or needing chusanApp.exe running.

#pragma once

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>

// Patches are given as raw
// file offsets - the byte position you'd see patching the .exe directly
// in a hex editor - not RVAs (offsets from the module's base once loaded
// into memory). These diverge past the first section: FileAlignment
// (512 typically) and SectionAlignment (4096 typically) pad sections
// differently on disk vs in memory. Confirmed live against chusanApp.exe
// build 0x699FF437: .text is VA=0x1000/RawPtr=0x400, a 0xC00 constant
// shift for anything in .text/.rdata - applying a file offset
// directly as an RVA silently patches the wrong bytes (or, thanks to
// ApplyBytePatch's verify-before-write, just fails every single byte
// comparison instead of corrupting anything - this is how the bug was
// actually caught: fine-grained patches that should work were instead
// uniformly reported as "byte mismatch").
//
// Finds which section a file offset falls in and returns the equivalent
// RVA (still relative to module_base, not an absolute address) via that
// section's own VirtualAddress/PointerToRawData. Offsets before the
// first section (inside the PE headers themselves) are identity-mapped
// in both layouts, so they're returned unchanged.
inline std::uintptr_t ResolveFileOffsetToRva(std::uintptr_t module_base, std::uintptr_t file_offset) {
    auto* base = reinterpret_cast<std::uint8_t*>(module_base);
    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
    auto* section = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        auto const raw_start = static_cast<std::uintptr_t>(section->PointerToRawData);
        auto const raw_size = static_cast<std::uintptr_t>(section->SizeOfRawData);
        if (file_offset >= raw_start && file_offset < raw_start + raw_size) {
            return static_cast<std::uintptr_t>(section->VirtualAddress) + (file_offset - raw_start);
        }
    }

    return file_offset;
}

inline bool ApplyBytePatch(
        std::uintptr_t base,
        std::uintptr_t offset,
        const std::uint8_t* original,
        const std::uint8_t* patched,
        std::uint32_t length,
        std::string& out_log) {
    auto* target = reinterpret_cast<std::uint8_t*>(base + offset);

    if (std::memcmp(target, original, length) != 0) {
        out_log = "skipped (byte mismatch)";
        return false;
    }

    DWORD old_protect = 0;
    if (!VirtualProtect(target, length, PAGE_EXECUTE_READWRITE, &old_protect)) {
        out_log = "skipped (VirtualProtect failed)";
        return false;
    }

    std::memcpy(target, patched, length);

    DWORD ignored = 0;
    VirtualProtect(target, length, old_protect, &ignored);

    out_log = "applied";
    return true;
}
