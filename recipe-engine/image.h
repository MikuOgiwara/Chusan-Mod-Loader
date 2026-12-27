// A PE32 file materialized as a virtual memory image: sections copied to
// their VAs, so byte lookup by VA is identical for an on-disk binary
// (sigcheck) and, later, for the live process module (phase b - the
// loader will capture the same shape from chusanApp.exe's mapped image).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct Section {
    std::string name;
    std::uint64_t va;      // absolute VA (image base + RVA)
    std::uint64_t va_end;
    std::size_t offset;    // into Image::bytes
    bool executable;
};

struct Image {
    std::uint64_t base = 0;
    std::vector<std::uint8_t> bytes;  // bytes[va - base], sized SizeOfImage
    std::vector<Section> sections;

    bool va_to_offset(std::uint64_t va, std::size_t& out) const {
        if (va < base || va - base >= bytes.size()) return false;
        out = static_cast<std::size_t>(va - base);
        return true;
    }
};

// Throws std::runtime_error on any malformed/truncated input.
Image LoadPeImageFromFile(const std::string& path);

// Captures an already-loaded in-memory module (sections mapped at their
// VAs) into the same Image shape LoadPeImageFromFile produces - VAs are
// the module's actual runtime addresses, not its preferred ImageBase.
Image CaptureImageFromMemory(const void* base, std::size_t size_of_image);
