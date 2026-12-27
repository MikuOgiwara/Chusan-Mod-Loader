// Recipe resolution for the live game process.
//
// The embedded recipe set (recipe-engine/recipes.json, baked into this DLL
// at build time) is resolved against the game exe on disk. Results are
// cached in mods\mod_loader_recipes.cache keyed by the build's
// TimeDateStamp/AddressOfEntryPoint/SizeOfImage triple (read from the
// in-memory PE header), so the one-time PE scan only re-runs when the game
// binary or the embedded recipe set changes.
//
// Hard rule: nothing here ever throws into the game. All failures are
// logged and leave the affected recipe unresolved.
#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

// Resolves every embedded recipe. Safe to call once at startup; later calls
// are no-ops. log receives human-readable progress/error lines.
void ResolveEmbeddedRecipes(const std::string& cache_dir,
                            const std::function<void(const std::string&)>& log);

// Runtime address of a resolved recipe (module base applied), or nullopt
// when unknown/unresolved. Valid after ResolveEmbeddedRecipes.
std::optional<std::uintptr_t> ResolvedAddress(const char* recipe_name);

std::size_t ResolvedCount();
std::size_t UnresolvedCount();
