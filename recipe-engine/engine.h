// Executes resolution recipes (see recipes.json) against an Image.
// Pure and Windows-API-free: works on an on-disk binary here, and on a
// captured live-process image in the loader (phase b) - one code path.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "image.h"
#include "recipe.h"

struct StepError {
    std::string recipe;
    std::size_t step_index;
    std::string reason;  // e.g. "confirm_aob: pattern not found at 0x401000"
};

// Returns the resolved VA of the recipe's `returns` value, or nullopt
// (with *err filled when non-null) on the first failing step.
std::optional<std::uint64_t> ExecuteRecipe(const Image& img, const Recipe& recipe, StepError* err);

struct ResolvedSet {
    std::map<std::string, std::uint64_t> found;  // name -> VA; 0 = known to be absent from this build
    std::map<std::string, std::string> failed;   // name -> why, one line, every shape tried
};

// Runs a whole recipe file: exports included, first resolving shape kept.
// The one place that knows these rules, for the loader and the offline tools.
ResolvedSet ResolveAll(const Image& img, const RecipeFile& file);
