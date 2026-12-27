#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

struct Step {
    std::string op;       // find_string|find_code|xrefs_to|select|function_start|confirm_aob|offset_add|read_imm32|call_target
    std::string bytes;    // find_string: hex string, no spaces ("6d6973734e756d00")
    std::string pattern;  // find_code/confirm_aob: AOB "55 8B EC ??"; function_start: prologue pattern
    std::string target;   // input value name
    std::string as;       // output value name
    std::string kind;     // xrefs_to: "imm32" (data refs) | "rel32" (E8/E9 call/jmp)
    std::string scope;    // xrefs_to: "exec" (default, executable sections) | "all" (every section)
    int index = 0;        // select
    bool unique = false;  // find_code: several matches = failure
    std::int64_t delta = 0; // offset_add / read_imm32 / call_target
    std::uint64_t window = 0x400; // function_start: max backscan distance in bytes
};

// Several recipes may share a name: one per shape of the code, the first that
// resolves wins (see ResolveAll).
struct Recipe {
    std::string name;
    std::string description;
    std::vector<Step> steps;
    std::string returns;  // value name holding the final VA
    // More names given by the same steps: {recipe name, value name}. An empty
    // value name = "this build does not have it": known, and 0.
    std::vector<std::pair<std::string, std::string>> exports;
    std::vector<std::string> validated_on;  // game versions the recipe resolved on
};

struct RecipeFile {
    int version = 0;
    std::vector<Recipe> recipes;
};

// Throws std::runtime_error on malformed JSON / missing required fields.
RecipeFile LoadRecipes(const std::string& path);

// Same parser as LoadRecipes, but takes the JSON text directly (used by the
// loader for its embedded recipes). source_name is only used in error
// messages. Throws std::runtime_error on malformed input.
RecipeFile LoadRecipesFromString(const std::string& json_text, const std::string& source_name);
