#include "resolver.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>

#include "embedded_recipes.h"
#include "engine.h"
#include "image.h"
#include "recipe.h"

namespace {

// Part of the cache key, derived from the embedded recipe set itself (FNV-1a
// of the JSON): any change to recipes.json invalidates every existing cache,
// with nothing to remember to bump. In-memory only - safe under DllMain's
// loader lock.
std::uint32_t RecipeSetHash() {
    std::uint32_t h = 2166136261u;
    for (const char* p = kEmbeddedRecipesJson; *p; ++p) {
        h = (h ^ static_cast<unsigned char>(*p)) * 16777619u;
    }
    return h;
}

std::string RecipeSetLine() {
    char line[40];
    snprintf(line, sizeof(line), "recipes_version=%08x", RecipeSetHash());
    return line;
}

std::map<std::string, std::uintptr_t> g_resolved;
std::size_t g_failed = 0;
bool g_attempted = false;

// Cache key identifying the running game build, read from the main module's
// in-memory PE header - the same triple V1's versions.h matching relies on.
// Deliberately NOT a content hash: no BCrypt (unsafe under DllMain's loader
// lock), no multi-MB file read on the hot path.
std::string BuildKeyFromPeHeaders() {
    const auto base = reinterpret_cast<PBYTE>(GetModuleHandleA(nullptr));
    const auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    const auto nt = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dos->e_lfanew);
    char key[80];
    snprintf(key, sizeof(key), "build=%08lx-%08lx-%08lx",
             nt->FileHeader.TimeDateStamp,
             nt->OptionalHeader.AddressOfEntryPoint,
             nt->OptionalHeader.SizeOfImage);
    return key;
}

std::string CachePath(const std::string& cache_dir) {
    return cache_dir + "mod_loader_recipes.cache";
}

// One line per name: "name=<rva>", "name=none" (this build does not have it) or
// "name=!<why>" (not found: kept, so that every launch says it again).
// Returns false when the cache is absent, stale, or malformed.
bool LoadCache(const std::string& path, const std::string& build_key, ResolvedSet& out, std::uint64_t base) {
    std::ifstream in(path);
    std::string line;
    if (!in || !std::getline(in, line) || line != build_key || !std::getline(in, line) || line != RecipeSetLine()) {
        return false;
    }
    while (std::getline(in, line)) {
        const auto eq = line.find('=');
        if (eq == std::string::npos) {
            return false;
        }
        const std::string name = line.substr(0, eq), value = line.substr(eq + 1);
        if (value == "none") {
            out.found[name] = 0;
        } else if (!value.empty() && value[0] == '!') {
            out.failed[name] = value.substr(1);
        } else {
            char* end = nullptr;
            const auto rva = std::strtoull(value.c_str(), &end, 16);
            if (end == value.c_str()) {
                return false;
            }
            out.found[name] = base + rva;
        }
    }
    return !out.found.empty();
}

void SaveCache(const std::string& path, const std::string& build_key, const ResolvedSet& set, std::uint64_t base) {
    // The mods dir normally exists already (config/logs live there), but on
    // a fresh install it might not - the cache is an optimization, so a
    // failed write is harmless either way.
    std::string dir = path.substr(0, path.find_last_of("\\/") + 1);
    CreateDirectoryA(dir.c_str(), nullptr);
    std::ofstream out(path, std::ios::trunc);
    if (!out) {
        return;
    }
    out << build_key << "\n" << RecipeSetLine() << "\n" << std::hex;
    for (const auto& [name, va] : set.found) {
        if (va) out << name << "=" << va - base << "\n";
        else out << name << "=none\n";
    }
    for (const auto& [name, why] : set.failed) {
        out << name << "=!" << why << "\n";
    }
}

} // namespace

void ResolveEmbeddedRecipes(const std::string& cache_dir,
                            const std::function<void(const std::string&)>& log) {
    if (g_attempted) {
        return;
    }
    g_attempted = true;

    try {
        // Cheap build key from the in-memory PE header (no file I/O, no
        // BCrypt - safe under DllMain's loader lock).
        const std::string build_key = BuildKeyFromPeHeaders();

        const auto module_base = reinterpret_cast<std::uintptr_t>(GetModuleHandleA(nullptr));
        // The game has no relocations: it always runs at its preferred base, so
        // a VA read in the file is the runtime address, and the recipes that
        // give a value (an offset in a structure) need no conversion.
        ResolvedSet set;
        if (LoadCache(CachePath(cache_dir), build_key, set, module_base)) {
            log("resolver: " + std::to_string(set.found.size()) + " address(es) from the cache");
        } else {
            char exe_path[MAX_PATH];
            if (GetModuleFileNameA(nullptr, exe_path, MAX_PATH) == 0) {
                log("resolver: GetModuleFileNameA failed, recipes unresolved");
                return;
            }
            Image img = LoadPeImageFromFile(exe_path);
            if (img.base != module_base) {
                log("resolver: the game is not at its preferred address, recipes unresolved");
                return;
            }
            set = ResolveAll(img, LoadRecipesFromString(kEmbeddedRecipesJson, "<embedded>"));
            SaveCache(CachePath(cache_dir), build_key, set, module_base);
            log("resolver: " + std::to_string(set.found.size()) + " address(es) found in the game's file");
        }
        for (const auto& [name, why] : set.failed) {
            log("resolver: WARNING: " + name + " not found on this build, the mods that need it will not work (" + why + ")");
        }
        for (const auto& [name, va] : set.found) {
            g_resolved[name] = static_cast<std::uintptr_t>(va);
        }
        g_failed = set.failed.size();
    } catch (const std::exception& e) {
        log(std::string("resolver: exception (recipes unresolved): ") + e.what());
    } catch (...) {
        log("resolver: unknown exception (recipes unresolved)");
    }
}

std::optional<std::uintptr_t> ResolvedAddress(const char* recipe_name) {
    auto it = g_resolved.find(recipe_name);
    if (it == g_resolved.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::size_t ResolvedCount() { return g_resolved.size(); }
std::size_t UnresolvedCount() { return g_failed; }
