// The recipe cache is what every launch but the first one uses.
#include "../src/resolver.cpp"

#include <cstdio>

int main() {
    const std::string path = "resolver_cache_test.tmp";
    ResolvedSet in, out;
    in.found = {{"address", 0xDA3EE0}, {"value", 0x5F8}, {"absent", 0}};  // a value is below the base
    in.failed = {{"lost", "step 0: a = b | step 1: c"}};
    SaveCache(path, "build", in, 0x400000);
    bool ok = LoadCache(path, "build", out, 0x400000) && out.found == in.found && out.failed == in.failed;
    ResolvedSet other;
    ok = ok && !LoadCache(path, "another build", other, 0x400000);
    ok = ok && LoadRecipesFromString(kEmbeddedRecipesJson, "embedded").recipes.size() > 30;  // survives the 4 KB chunks
    std::remove(path.c_str());
    std::printf(ok ? "PASS\n" : "FAIL\n");
    return !ok;
}
