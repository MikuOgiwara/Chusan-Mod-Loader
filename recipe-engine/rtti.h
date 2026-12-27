// MSVC x86 RTTI scanner: indexes every named class a PE32 image carries
// (type descriptors, complete object locators and vtables, all in .rdata)
// so a class's vtable can be resolved by plain C++ name ("a::b::C") with no
// hardcoded offsets. Works on any Image - an on-disk exe mapped at its
// preferred ImageBase (rtti-scan/sigcheck) or the live in-memory module
// (mod-loader, via CaptureImageFromMemory).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "image.h"

struct RttiClassEntry {
    std::string plain_name;    // "projView::PlayMusicResultScoreObject"
    std::string mangled_name;  // ".?AVPlayMusicResultScoreObject@projView@@"
    std::uint64_t type_descriptor_va;
    std::uint64_t vtable_va;   // first slot = first virtual function
    std::vector<std::uint32_t> vtable_slots; // function RVAs (VA - ImageBase)
    std::vector<std::string> bases;          // direct + indirect base classes
};

struct RttiIndex {
    std::vector<RttiClassEntry> classes;             // sorted by plain_name
    std::unordered_map<std::string, std::size_t> by_name; // plain AND mangled

    // Accepts a plain ("a::b::C") or raw mangled (".?AVC@b@a@@") name.
    // Returns 0 when the name is unknown to this image.
    std::uint64_t find_vtable(const std::string& name) const {
        auto it = by_name.find(name);
        return it == by_name.end() ? 0 : classes[it->second].vtable_va;
    }
    std::size_t class_count() const { return classes.size(); }
};

RttiIndex BuildRttiIndex(const Image& img);

// Exposed for tools/tests: demangle one MSVC RTTI type-descriptor name
// (".?AVC@b@a@@" -> "a::b::C", templates included). Unparseable input is
// returned unchanged.
std::string DemangleRttiClassName(const std::string& mangled);
