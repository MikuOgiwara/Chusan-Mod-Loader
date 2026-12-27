#include "engine.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <span>
#include <stdexcept>
#include <vector>

#include "pattern_scan.h"

namespace {

using Env = std::map<std::string, std::vector<std::uint64_t>>;

int HexDigitValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Decodes a contiguous hex string (byte pairs, no spaces).
// Throws std::runtime_error on odd length or non-hex characters.
std::vector<std::uint8_t> HexToBytes(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::runtime_error("hex string has odd length: " + hex);
    }
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        int hi = HexDigitValue(hex[i]);
        int lo = HexDigitValue(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            throw std::runtime_error("invalid hex string: " + hex);
        }
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return out;
}

// Renders bytes as a ScanPattern pattern string ("6D 69 73 ...").
std::string BytesToPattern(const std::vector<std::uint8_t>& bytes) {
    std::string out;
    char buf[4];
    for (std::uint8_t b : bytes) {
        std::snprintf(buf, sizeof(buf), "%02X ", b);
        out += buf;
    }
    if (!out.empty()) out.pop_back();
    return out;
}

// Counts space-separated tokens in an AOB pattern (bytes or wildcards).
std::size_t PatternTokenCount(const std::string& pattern) {
    std::size_t count = 0;
    bool in_token = false;
    for (char c : pattern) {
        if (c == ' ') {
            in_token = false;
        } else if (!in_token) {
            in_token = true;
            ++count;
        }
    }
    return count;
}

std::string HexVa(std::uint64_t va) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(va));
    return buf;
}

// The section's bytes as a span into Image::bytes, clamped to the image size.
std::span<const std::uint8_t> SectionBytes(const Image& img, const Section& s) {
    std::size_t clamped = std::min(s.offset, img.bytes.size());
    std::size_t size = static_cast<std::size_t>(
        std::min<std::uint64_t>(s.va_end - s.va, img.bytes.size() - clamped));
    return std::span<const std::uint8_t>(img.bytes.data() + clamped, size);
}

// All match offsets of `pattern` in `memory`.
std::vector<std::size_t> ScanAll(std::span<const std::uint8_t> memory, const std::string& pattern) {
    std::vector<std::size_t> hits;
    std::size_t start = 0;
    while (start < memory.size()) {
        std::size_t m = ScanPattern(memory, pattern.c_str(), start);
        if (m == SIZE_MAX) break;
        hits.push_back(m);
        start = m + 1;
    }
    return hits;
}

const std::vector<std::uint64_t>* Get(const Env& env, const std::string& name) {
    auto it = env.find(name);
    return it == env.end() ? nullptr : &it->second;
}

} // namespace

// `env` receives every named value of the run.
static std::optional<std::uint64_t> Run(const Image& img, const Recipe& recipe, StepError* err, Env& env) {

    auto fail = [&](std::size_t i, const std::string& reason) -> std::optional<std::uint64_t> {
        if (err) {
            err->recipe = recipe.name;
            err->step_index = i;
            err->reason = reason;
        }
        return std::nullopt;
    };

    for (std::size_t i = 0; i < recipe.steps.size(); ++i) {
        const Step& st = recipe.steps[i];

        if (st.op == "find_string") {
            // Scan ALL sections for the byte string; collect every occurrence.
            std::vector<std::uint8_t> needle;
            try {
                needle = HexToBytes(st.bytes);
            } catch (const std::exception& e) {
                return fail(i, std::string("find_string: ") + e.what());
            }
            if (needle.empty()) {
                return fail(i, "find_string: empty byte string");
            }
            std::string pattern = BytesToPattern(needle);
            std::vector<std::uint64_t> hits;
            for (const Section& s : img.sections) {
                for (std::size_t m : ScanAll(SectionBytes(img, s), pattern)) {
                    hits.push_back(s.va + m);
                }
            }
            if (hits.empty()) {
                return fail(i, "find_string: no occurrence of " + st.bytes);
            }
            env[st.as] = std::move(hits);

        } else if (st.op == "find_code") {
            // Wildcard AOB scan over executable sections; collects every match.
            if (st.pattern.empty()) {
                return fail(i, "find_code: empty pattern");
            }
            std::vector<std::uint64_t> hits;
            for (const Section& s : img.sections) {
                if (!s.executable) continue;
                for (std::size_t m : ScanAll(SectionBytes(img, s), st.pattern)) {
                    hits.push_back(s.va + m);
                }
            }
            if (hits.empty()) {
                return fail(i, "find_code: no match for '" + st.pattern + "'");
            }
            if (st.unique && hits.size() > 1) {
                return fail(i, "find_code: " + std::to_string(hits.size()) + " matches for '" + st.pattern + "'");
            }
            env[st.as] = std::move(hits);

        } else if (st.op == "xrefs_to") {
            const auto* targets = Get(env, st.target);
            if (!targets || targets->empty()) {
                return fail(i, "xrefs_to: no input value '" + st.target + "'");
            }
            std::vector<std::uint64_t> sites;
            if (st.kind == "imm32") {
                // Scan for the 4 little-endian bytes of each target VA
                // (x86-32 data references are absolute). Default scope is
                // executable sections (code refs); scope "all" also covers
                // data sections (RTTI tables, vtables, jump tables).
                bool exec_only = st.scope.empty() || st.scope == "exec";
                if (!exec_only && st.scope != "all") {
                    return fail(i, "xrefs_to: unknown scope '" + st.scope + "'");
                }
                for (std::uint64_t t : *targets) {
                    std::uint32_t t32 = static_cast<std::uint32_t>(t);
                    std::vector<std::uint8_t> needle = {
                        static_cast<std::uint8_t>(t32 & 0xFF),
                        static_cast<std::uint8_t>((t32 >> 8) & 0xFF),
                        static_cast<std::uint8_t>((t32 >> 16) & 0xFF),
                        static_cast<std::uint8_t>((t32 >> 24) & 0xFF),
                    };
                    std::string pattern = BytesToPattern(needle);
                    for (const Section& s : img.sections) {
                        if (exec_only && !s.executable) continue;
                        for (std::size_t m : ScanAll(SectionBytes(img, s), pattern)) {
                            sites.push_back(s.va + m);
                        }
                    }
                }
            } else if (st.kind == "rel32") {
                // Scan executable sections for E8/E9 opcodes where
                // target == site + 5 + rel32. Mid-instruction E8/E9 bytes may
                // produce false positives; accepted in phase a (confirm_aob
                // disambiguates).
                for (const Section& s : img.sections) {
                    if (!s.executable) continue;
                    auto span = SectionBytes(img, s);
                    for (std::size_t p = 0; p + 5 <= span.size(); ++p) {
                        if (span[p] != 0xE8 && span[p] != 0xE9) continue;
                        std::int32_t rel;
                        std::memcpy(&rel, span.data() + p + 1, 4);
                        std::uint64_t site = s.va + p;
                        for (std::uint64_t t : *targets) {
                            if (site + 5 + static_cast<std::int64_t>(rel) == t) {
                                sites.push_back(site);
                                break;
                            }
                        }
                    }
                }
            } else {
                return fail(i, "xrefs_to: unknown kind '" + st.kind + "'");
            }
            if (sites.empty()) {
                return fail(i, "xrefs_to " + st.kind + ": no reference to " + HexVa(targets->front()));
            }
            env[st.as] = std::move(sites);

        } else if (st.op == "select") {
            const auto* in = Get(env, st.target);
            if (!in) {
                return fail(i, "select: no input value '" + st.target + "'");
            }
            if (st.index < 0 || static_cast<std::size_t>(st.index) >= in->size()) {
                return fail(i, "select: index " + std::to_string(st.index) + " out of bounds (" +
                                 std::to_string(in->size()) + " candidate(s))");
            }
            env[st.as] = {(*in)[static_cast<std::size_t>(st.index)]};

        } else if (st.op == "function_start") {
            // Backscan byte by byte (max st.window bytes, default 0x400) from
            // the target VA for the prologue pattern, via ScanPattern on
            // shrinking one-candidate windows. Lower bound clamped to the
            // image base and to the start of the section containing the target.
            const auto* in = Get(env, st.target);
            if (!in || in->empty()) {
                return fail(i, "function_start: no input value '" + st.target + "'");
            }
            std::size_t pat_len = PatternTokenCount(st.pattern);
            if (pat_len == 0) {
                return fail(i, "function_start: empty prologue pattern");
            }
            std::uint64_t va = in->front();
            {
                std::size_t off;
                if (!img.va_to_offset(va, off)) {
                    return fail(i, "function_start: " + HexVa(va) + " outside image");
                }
            }
            std::uint64_t low = va > st.window ? va - st.window : 0;
            if (low < img.base) low = img.base;
            for (const Section& s : img.sections) {
                if (va >= s.va && va < s.va_end && s.va > low) {
                    low = s.va;
                }
            }
            std::uint64_t cand = va;
            bool found = false;
            while (true) {
                std::size_t off;
                if (img.va_to_offset(cand, off) && img.bytes.size() - off >= pat_len) {
                    std::span<const std::uint8_t> window(img.bytes.data() + off, pat_len);
                    if (ScanPattern(window, st.pattern.c_str(), 0) == 0) {
                        found = true;
                        break;
                    }
                }
                if (cand == low) break;
                --cand;
            }
            if (!found) {
                return fail(i, "function_start: prologue not found within 0x" +
                                 ([&]{ char b[24]; snprintf(b, sizeof b, "%llx", (unsigned long long)st.window); return std::string(b); })() +
                                 " bytes before " + HexVa(va));
            }
            env[st.as] = {cand};

        } else if (st.op == "confirm_aob") {
            // The pattern must match within a 0x40-byte window at the current
            // VA. Produces no value.
            const auto* in = Get(env, st.target);
            if (!in || in->empty()) {
                return fail(i, "confirm_aob: no input value '" + st.target + "'");
            }
            std::uint64_t va = in->front();
            std::size_t off;
            if (!img.va_to_offset(va, off)) {
                return fail(i, "confirm_aob: " + HexVa(va) + " outside image");
            }
            std::size_t window = std::min<std::size_t>(0x40, img.bytes.size() - off);
            std::span<const std::uint8_t> span(img.bytes.data() + off, window);
            if (ScanPattern(span, st.pattern.c_str(), 0) == SIZE_MAX) {
                return fail(i, "confirm_aob: pattern not found at " + HexVa(va));
            }

        } else if (st.op == "offset_add") {
            const auto* in = Get(env, st.target);
            if (!in || in->empty()) {
                return fail(i, "offset_add: no input value '" + st.target + "'");
            }
            env[st.as] = {in->front() + static_cast<std::uint64_t>(st.delta)};

        } else if (st.op == "read_imm32") {
            // Reads 4 little-endian bytes from the image at target+delta and
            // yields the VALUE (not an address of it). Used to extract an
            // imm32 operand (global pointer, offset constant) from an
            // instruction located by the other ops.
            const auto* in = Get(env, st.target);
            if (!in || in->empty()) {
                return fail(i, "read_imm32: no input value '" + st.target + "'");
            }
            std::uint64_t va = in->front() + static_cast<std::uint64_t>(st.delta);
            std::size_t off;
            if (!img.va_to_offset(va, off) || img.bytes.size() - off < 4) {
                return fail(i, "read_imm32: " + HexVa(va) + " outside image");
            }
            std::uint32_t v;
            std::memcpy(&v, img.bytes.data() + off, 4);
            env[st.as] = {v};

        } else if (st.op == "call_target") {
            // Function called by the `call rel32` at target+delta, `jmp rel32`
            // thunks followed.
            const auto* in = Get(env, st.target);
            if (!in || in->empty()) {
                return fail(i, "call_target: no input value '" + st.target + "'");
            }
            std::uint64_t va = in->front() + static_cast<std::uint64_t>(st.delta);
            for (int hop = 0; hop < 9; ++hop) {
                std::size_t off;
                if (!img.va_to_offset(va, off) || img.bytes.size() - off < 5) {
                    return fail(i, "call_target: " + HexVa(va) + " outside image");
                }
                if (img.bytes[off] != (hop ? 0xE9 : 0xE8)) {
                    if (hop) break;
                    return fail(i, "call_target: no call at " + HexVa(va));
                }
                std::int32_t rel;
                std::memcpy(&rel, img.bytes.data() + off + 1, 4);
                va += 5 + static_cast<std::int64_t>(rel);
            }
            env[st.as] = {va};

        } else {
            return fail(i, "unknown op: " + st.op);
        }
    }

    const auto* out = Get(env, recipe.returns);
    if (!out || out->empty()) {
        return fail(recipe.steps.size(),
                    "returns value '" + recipe.returns + "' was not produced");
    }
    return out->front();
}

std::optional<std::uint64_t> ExecuteRecipe(const Image& img, const Recipe& recipe, StepError* err) {
    Env env;
    return Run(img, recipe, err, env);
}

ResolvedSet ResolveAll(const Image& img, const RecipeFile& file) {
    ResolvedSet out;
    for (const Recipe& recipe : file.recipes) {
        std::vector<std::string> names = {recipe.name};
        for (const auto& e : recipe.exports) names.push_back(e.first);
        if (out.found.count(recipe.name)) continue;  // an earlier shape matched

        Env env;
        StepError err{};
        auto const va = Run(img, recipe, &err, env);
        if (!va) {
            const std::string why = "step " + std::to_string(err.step_index) + ": " + err.reason;
            for (const std::string& n : names) {
                std::string& text = out.failed[n];
                text += (text.empty() ? "" : " | ") + why;
            }
            continue;
        }
        out.found[recipe.name] = *va;
        for (const auto& [name, value] : recipe.exports) {
            const auto* v = Get(env, value);
            if (value.empty()) out.found[name] = 0;
            else if (v && !v->empty()) out.found[name] = v->front();
            else out.failed[name] = "export: no value '" + value + "'";
        }
    }
    for (const auto& [name, va] : out.found) out.failed.erase(name);
    return out;
}
