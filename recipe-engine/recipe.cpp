#include "recipe.h"

#include <fstream>
#include <sstream>
#include <stdexcept>

#include <nlohmann/json.hpp>

namespace {

// Reads a required string field; throws with recipe name + step index context.
std::string RequiredString(const nlohmann::json& j, const char* key,
                           const std::string& recipe, int step_index) {
    auto it = j.find(key);
    if (it == j.end() || !it->is_string()) {
        std::ostringstream oss;
        oss << "recipe '" << recipe << "' step " << step_index
            << ": missing required field '" << key << "'";
        throw std::runtime_error(oss.str());
    }
    return it->get<std::string>();
}

Step ParseStep(const nlohmann::json& j, const std::string& recipe, int step_index) {
    Step s;
    s.op = RequiredString(j, "op", recipe, step_index);
    s.bytes = j.value("bytes", std::string{});
    // function_start uses the JSON key "prologue"; both map onto Step::pattern
    // so the model carries a single pattern field.
    s.pattern = j.value("pattern", j.value("prologue", std::string{}));
    s.target = j.value("target", std::string{});
    s.as = j.value("as", std::string{});
    s.kind = j.value("kind", std::string{});
    s.scope = j.value("scope", std::string{});
    s.index = j.value("index", 0);
    s.unique = j.value("unique", false);
    s.delta = j.value("delta", std::int64_t{0});
    s.window = j.value("window", std::uint64_t{0x400});
    return s;
}

} // namespace

RecipeFile LoadRecipesFromString(const std::string& json_text, const std::string& source_name) {
    nlohmann::json root;
    try {
        root = nlohmann::json::parse(json_text);
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error("LoadRecipes: malformed JSON in '" + source_name + "': " + e.what());
    }

    RecipeFile rf;
    // All field extraction below goes through json::value(), which throws
    // nlohmann::json::type_error/out_of_range (not std::runtime_error) on
    // well-formed JSON with wrong-typed fields. Wrap it so the interface
    // contract ("throws std::runtime_error") holds for every failure mode.
    // The std::runtime_error thrown by RequiredString / the array checks is
    // not a json::exception and propagates unchanged.
    try {
        rf.version = root.value("version", 0);

        auto rit = root.find("recipes");
        if (rit == root.end() || !rit->is_array()) {
            throw std::runtime_error("LoadRecipes: '" + source_name + "' has no 'recipes' array");
        }

        for (const auto& rj : *rit) {
            Recipe r;
            const std::string name = rj.value("name", std::string{"<unnamed>"});
            r.name = rj.value("name", std::string{});
            r.description = rj.value("description", std::string{});
            r.returns = rj.value("returns", std::string{});
            if (auto eit = rj.find("exports"); eit != rj.end()) {
                for (const auto& [exported, value] : eit->items()) {
                    r.exports.emplace_back(exported, value.get<std::string>());
                }
            }
            // Informational metadata (spec §1 example format); absent = empty.
            if (auto vit = rj.find("validated_on"); vit != rj.end()) {
                r.validated_on = vit->get<std::vector<std::string>>();
            }

            auto sit = rj.find("steps");
            if (sit == rj.end() || !sit->is_array()) {
                throw std::runtime_error("LoadRecipes: recipe '" + name + "' has no 'steps' array");
            }
            int step_index = 0;
            for (const auto& sj : *sit) {
                r.steps.push_back(ParseStep(sj, name, step_index));
                step_index++;
            }
            rf.recipes.push_back(std::move(r));
        }
    } catch (const nlohmann::json::exception& e) {
        throw std::runtime_error("LoadRecipes: wrong-typed field in '" + source_name + "': " + e.what());
    }

    return rf;
}

RecipeFile LoadRecipes(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("LoadRecipes: cannot open '" + path + "'");
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return LoadRecipesFromString(ss.str(), path);
}
