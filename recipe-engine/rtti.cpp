#include "rtti.h"

#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace {

std::uint32_t ReadU32At(const Image& img, std::size_t off) {
    return static_cast<std::uint32_t>(img.bytes[off]) |
           (static_cast<std::uint32_t>(img.bytes[off + 1]) << 8) |
           (static_cast<std::uint32_t>(img.bytes[off + 2]) << 16) |
           (static_cast<std::uint32_t>(img.bytes[off + 3]) << 24);
}

bool ReadU32(const Image& img, std::uint64_t va, std::uint32_t& out) {
    std::size_t off;
    if (!img.va_to_offset(va, off) || img.bytes.size() - off < 4) return false;
    out = ReadU32At(img, off);
    return true;
}

const Section* FindSection(const Image& img, std::uint64_t va) {
    for (const Section& s : img.sections)
        if (va >= s.va && va < s.va_end) return &s;
    return nullptr;
}

bool InAny(const std::vector<const Section*>& secs, std::uint64_t va) {
    for (const Section* s : secs)
        if (va >= s->va && va < s->va_end) return true;
    return false;
}

// ".?AVC@b@a@@" -> "a::b::C", including template classes:
// ".?AU?$SkillCtrlUnitData@USkillChangeJudgeResultData@projData@@@SkillPlaying@projView@@"
//   -> "projView::SkillPlaying::SkillCtrlUnitData<projData::SkillChangeJudgeResultData>"
// (dbghelp's UnDecorateSymbolName does NOT handle this RTTI type-name
// grammar - tried, produces garbage - so this is a hand-rolled parser.)
// Unparseable names are returned unchanged.
namespace {

// Back-reference semantics verified against cl.exe output (typeid raw_name):
// the table holds (0) the outermost template's bare name, then, as every
// class-type template argument completes at any depth, its fully rendered
// type followed by its enclosing namespace components in stream order -
// capped at 10 entries. Primitive/non-type args and nested template names
// are never tabled. Backref digits have no trailing '@'.
struct Demangler {
    const std::string& s;
    size_t pos = 0;
    std::vector<std::string> backrefs;
    bool ok = true;

    explicit Demangler(const std::string& m) : s(m) {}

    char peek() const { return pos < s.size() ? s[pos] : '\0'; }
    char get() { return pos < s.size() ? s[pos++] : (ok = false, '\0'); }
    bool eat(char c) { if (peek() == c) { ++pos; return true; } return false; }

    // Qualified name as raw components, innermost first.
    std::vector<std::string> qualified_parts(bool outer_args) {
        std::vector<std::string> parts;
        while (ok && peek() && peek() != '@') parts.push_back(component(outer_args));
        eat('@'); // empty terminator
        return parts;
    }

    static std::string join(const std::vector<std::string>& parts) {
        std::string out;
        for (size_t i = parts.size(); i-- > 0;) {
            out += parts[i];
            if (i) out += "::";
        }
        return out;
    }

    std::string component(bool outer_args) {
        if (peek() == '?' && pos + 1 < s.size() && s[pos + 1] == '$')
            return template_name(false);
        if (peek() >= '0' && peek() <= '9') {
            size_t idx = get() - '0';
            if (idx >= backrefs.size()) { ok = false; return {}; }
            return backrefs[idx];
        }
        std::string name;
        while (peek() && peek() != '@') name += get();
        eat('@');
        if (name.empty()) ok = false;
        return name;
    }

    // Outermost-level component: plain names are not tabled; a template
    // tables its bare name and its argument types.
    std::string outer_component() {
        if (peek() == '?' && pos + 1 < s.size() && s[pos + 1] == '$')
            return template_name(true);
        if (peek() >= '0' && peek() <= '9') {
            size_t idx = get() - '0';
            if (idx >= backrefs.size()) { ok = false; return {}; }
            return backrefs[idx];
        }
        std::string name;
        while (peek() && peek() != '@') name += get();
        eat('@');
        if (name.empty()) ok = false;
        return name;
    }

    std::string template_name(bool outer) {
        get(); get(); // "?$"
        std::string name;
        while (peek() && peek() != '@') name += get();
        eat('@');
        if (name.empty()) { ok = false; return name; }
        if (outer) backrefs.push_back(name);
        std::string out = name + "<";
        bool first = true;
        while (ok && peek() && peek() != '@') {
            if (!first) out += ", ";
            out += template_arg(outer);
            first = false;
        }
        eat('@'); // end of args
        out += ">";
        return out;
    }

    // Function type with pos at '6': "6" conv-letter ret-type params "@Z",
    // or "XZ" for a void parameter list. The convention letter is skipped.
    std::string function_type(bool outer, const std::string& ptrs) {
        get(); // '6'
        get(); // calling convention
        std::string ret = template_arg(outer);
        std::string plist;
        if (peek() == 'X' && pos + 1 < s.size() && s[pos + 1] == 'Z') {
            get(); // void parameter list
        } else {
            while (ok && peek() && peek() != 'Z') {
                if (!plist.empty()) plist += ", ";
                plist += template_arg(outer);
                if (eat('@')) break;
            }
        }
        if (!eat('Z')) { ok = false; return {}; }
        return ret + "(" + ptrs + ")(" + plist + ")";
    }

    std::string template_arg(bool outer) {
        if (peek() >= '0' && peek() <= '9') {
            size_t idx = get() - '0';
            if (idx >= backrefs.size()) { ok = false; return {}; }
            return backrefs[idx];
        }
        // cv applies to the pointee (rendered before the base type), ptrs
        // after it. After P/A MSVC writes one cv letter: A=none, B=const,
        // C=volatile, D=const volatile ("PAD" = char*, "AAV" = T&).
        std::string cv, ptrs;
        if (peek() == '$' && pos + 3 < s.size() && s[pos + 1] == '$' && s[pos + 2] == 'C' && s[pos + 3] == 'B') {
            pos += 4; // "$$CB" = const
            cv += "const ";
        }
        if (peek() == '$' && pos + 3 < s.size() && s[pos + 1] == '$' && s[pos + 2] == 'A' && s[pos + 3] == '6') {
            pos += 3; // "$$A6..." = function type (no pointer), e.g. std::function arg
            return function_type(outer, "");
        }
        if (cv.empty() && (peek() == 'B' || peek() == 'C') && pos + 1 < s.size() && s[pos + 1] != '@')
            cv += (get() == 'B') ? "const " : "volatile ";
        while (peek() == 'P' || peek() == 'A') {
            ptrs += (get() == 'P') ? '*' : '&';
            if (peek() >= 'A' && peek() <= 'E' && pos + 1 < s.size() && s[pos + 1] != '@') {
                char m = get(); // A=none E=__ptr64: silent
                if (m == 'B') cv += "const ";
                else if (m == 'C') cv += "volatile ";
                else if (m == 'D') cv += "const volatile ";
            }
            if (peek() == '6') return function_type(outer, ptrs); // pointer to function
        }
        if (peek() >= '0' && peek() <= '9') {
            size_t idx = get() - '0';
            if (idx >= backrefs.size()) { ok = false; return {}; }
            return cv + backrefs[idx] + ptrs;
        }
        std::string base;
        char c = get();
        switch (c) {
            case 'V': case 'U': case 'T': {
                std::vector<std::string> parts = qualified_parts(outer);
                base = join(parts);
                if (ok && backrefs.size() < 10) {
                    // Pointer/reference args table the bare component names;
                    // direct class args table the rendered type. Verified
                    // against cl.exe (sp_counted_impl_pd vs basic_string).
                    size_t i = 0;
                    if (!ptrs.empty())
                        backrefs.push_back(parts[i++]);
                    else {
                        backrefs.push_back(cv + base + ptrs);
                        i = 1;
                    }
                    for (; i < parts.size() && backrefs.size() < 10; ++i)
                        backrefs.push_back(parts[i]);
                }
                break;
            }
            case 'W': { // enum: "W4Name@scope@@" (digit = underlying size)
                if (peek() >= '0' && peek() <= '9') get();
                std::vector<std::string> parts = qualified_parts(outer);
                base = join(parts);
                if (ok && backrefs.size() < 10) {
                    backrefs.push_back(cv + base + ptrs);
                    for (size_t i = 1; i < parts.size() && backrefs.size() < 10; ++i)
                        backrefs.push_back(parts[i]);
                }
                break;
            }
            case 'X': base = "void"; break;
            case 'C': base = "signed char"; break;
            case 'D': base = "char"; break;
            case 'E': base = "unsigned char"; break;
            case 'F': base = "short"; break;
            case 'G': base = "unsigned short"; break;
            case 'H': base = "int"; break;
            case 'I': base = "unsigned int"; break;
            case 'J': base = "long"; break;
            case 'K': base = "unsigned long"; break;
            case 'M': base = "float"; break;
            case 'N': base = "double"; break;
            case 'O': base = "long double"; break;
            case '_': { // _N bool, _J long long, _K u64, _W wchar_t, _U char16_t, _S char8_t
                char s2 = get();
                if (s2 == 'N') { base = "bool"; break; }
                if (s2 == 'J') { base = "long long"; break; }
                if (s2 == 'K') { base = "unsigned long long"; break; }
                if (s2 == 'W') { base = "wchar_t"; break; }
                if (s2 == 'U') { base = "char16_t"; break; }
                if (s2 == 'S') { base = "char8_t"; break; }
                ok = false;
                return {};
            }
            case '$': { // non-type integral arg: "$0<digit>" or "$0<hex A-P>@"
                if (get() != '0') { ok = false; return {}; }
                unsigned long value;
                if (peek() >= '0' && peek() <= '9') {
                    value = static_cast<unsigned long>(get() - '0'); // no terminator
                } else {
                    value = 0;
                    while (peek() >= 'A' && peek() <= 'P')
                        value = value * 16 + static_cast<unsigned long>(get() - 'A');
                    eat('@');
                }
                return std::to_string(value);
            }
            case '?': { // nested template as direct arg
                --pos;
                base = component(outer);
                if (ok && backrefs.size() < 10)
                    backrefs.push_back(cv + base + ptrs);
                break;
            }
            default:
                ok = false;
                return {};
        }
        if (!ok) return {};
        return cv + base + ptrs;
    }
};

} // namespace

std::string DemangleClassName(const std::string& mangled) {
    if (mangled.size() < 7 || mangled.rfind(".?A", 0) != 0) return mangled;
    if (mangled.compare(mangled.size() - 2, 2, "@@") != 0) return mangled;
    const char kind = mangled[3]; // V=class U=struct T=union
    if (kind != 'V' && kind != 'U' && kind != 'T') return mangled;

    Demangler d(mangled);
    d.pos = 4; // skip ".?AV"
    std::vector<std::string> parts;
    while (d.ok && d.pos < mangled.size() - 2 && d.peek()) {
        parts.push_back(d.outer_component());
    }
    if (!d.ok || parts.empty()) return mangled;

    std::string out;
    for (size_t i = parts.size(); i-- > 0;) {
        out += parts[i];
        if (i) out += "::";
    }
    return out;
}

// Type descriptors: {vftable of type_info, spare(0), char name[]} in a
// non-executable section, found by their ".?AV"/".?AU"/".?AT" name at TD+8.
std::unordered_map<std::uint64_t, std::string> CollectTypeDescriptors(
        const Image& img, const std::vector<const Section*>& data_secs) {
    std::unordered_map<std::uint64_t, std::string> tds;
    const char* data = reinterpret_cast<const char*>(img.bytes.data());
    for (const Section* sec : data_secs) {
        const std::size_t begin = sec->offset;
        // vsize can run past the materialized bytes on a malformed image.
        const std::size_t end = std::min(begin + static_cast<std::size_t>(sec->va_end - sec->va), img.bytes.size());
        std::size_t pos = begin;
        while (pos + 8 < end) {
            const void* hit = std::memchr(data + pos, '.', end - pos);
            if (!hit) break;
            const std::size_t o = static_cast<const char*>(hit) - data;
            pos = o + 1;
            if (o + 4 > end) break;
            if (data[o + 1] != '?' || data[o + 2] != 'A' ||
                (data[o + 3] != 'V' && data[o + 3] != 'U' && data[o + 3] != 'T'))
                continue;

            std::size_t nend = o;
            while (nend < end && data[nend] != '\0' && nend - o < 256) ++nend;
            if (nend >= end || data[nend] != '\0' || nend - o < 7) continue;
            bool printable = true;
            for (std::size_t i = o; i < nend; ++i) {
                if (data[i] < 0x21 || data[i] > 0x7e) { printable = false; break; }
            }
            if (!printable) continue;

            const std::uint64_t name_va = sec->va + (o - begin);
            const std::uint64_t td_va = name_va - 8;
            if ((td_va & 3) != 0 || td_va < sec->va) continue;
            std::uint32_t vftable, spare;
            if (!ReadU32(img, td_va, vftable) || !ReadU32(img, td_va + 4, spare)) continue;
            if (spare != 0 || !InAny(data_secs, vftable)) continue;
            tds.emplace(td_va, std::string(data + o, nend - o));
        }
    }
    return tds;
}

} // namespace

std::string DemangleRttiClassName(const std::string& mangled) {
    return DemangleClassName(mangled);
}

RttiIndex BuildRttiIndex(const Image& img) {
    // RTTI placement isn't guaranteed to be ".rdata": chusanApp.exe keeps
    // type descriptors and COLs in .data (only vtables land in .rdata), so
    // scan every non-executable section and let the structural validation
    // below sort the real records from coincidental byte patterns.
    std::vector<const Section*> data_secs;
    for (const Section& s : img.sections)
        if (!s.executable) data_secs.push_back(&s);

    const auto tds = CollectTypeDescriptors(img, data_secs);

    // Complete Object Locators: {signature(0), offset, cdOffset, pTD, pCHD}.
    // col va -> (offset within complete object, td va)
    std::unordered_map<std::uint64_t, std::pair<std::uint32_t, std::uint64_t>> cols;
    std::unordered_map<std::uint64_t, std::uint32_t> chd_by_td; // td va -> CHD va
    for (const Section* sec : data_secs) {
        const std::size_t begin = sec->offset;
        const std::size_t end = std::min(begin + static_cast<std::size_t>(sec->va_end - sec->va), img.bytes.size());
        for (std::size_t o = begin; o + 20 <= end; o += 4) {
            if (ReadU32At(img, o) != 0) continue; // signature
            const std::uint32_t offset = ReadU32At(img, o + 4);
            const std::uint32_t cd_offset = ReadU32At(img, o + 8);
            const std::uint32_t ptd = ReadU32At(img, o + 12);
            const std::uint32_t pchd = ReadU32At(img, o + 16);
            if (offset >= 0x10000 || cd_offset >= 0x10000 || (cd_offset & 3) != 0) continue;
            if (tds.find(ptd) == tds.end()) continue;
            std::uint32_t chd_sig, chd_attr, chd_bases, pbca;
            if (!ReadU32(img, pchd, chd_sig) || chd_sig != 0) continue;
            if (!ReadU32(img, pchd + 4, chd_attr) || chd_attr > 7) continue;
            if (!ReadU32(img, pchd + 8, chd_bases) || chd_bases < 1 || chd_bases > 512) continue;
            if (!ReadU32(img, pchd + 12, pbca) || !InAny(data_secs, pbca)) continue;
            cols.emplace(sec->va + (o - begin), std::make_pair(offset, static_cast<std::uint64_t>(ptd)));
            chd_by_td.emplace(static_cast<std::uint64_t>(ptd), pchd);
        }
    }

    // Vtables: *(V-4) == COL, and V's first slot is a code pointer.
    struct Candidate { std::uint64_t vtable_va; std::uint32_t col_offset; };
    std::unordered_map<std::uint64_t, std::vector<Candidate>> vtables_by_td;
    for (const Section* sec : data_secs) {
        const std::size_t begin = sec->offset;
        const std::size_t end = std::min(begin + static_cast<std::size_t>(sec->va_end - sec->va), img.bytes.size());
        for (std::size_t o = begin; o + 8 <= end; o += 4) {
            const auto it = cols.find(ReadU32At(img, o));
            if (it == cols.end()) continue;
            const std::uint64_t vtable_va = sec->va + (o - begin) + 4;
            std::uint32_t slot0;
            if (!ReadU32(img, vtable_va, slot0)) continue;
            const Section* code = FindSection(img, slot0);
            if (!code || !code->executable) continue;
            vtables_by_td[it->second.second].push_back({vtable_va, it->second.first});
        }
    }

    RttiIndex index;
    for (auto& [td_va, cands] : vtables_by_td) {
        // The primary vtable is the one whose COL sits at offset 0 in the
        // complete object; fall back to the lowest address otherwise.
        const Candidate& best = *std::min_element(cands.begin(), cands.end(),
            [](const Candidate& a, const Candidate& b) {
                const bool a0 = a.col_offset == 0, b0 = b.col_offset == 0;
                if (a0 != b0) return a0;
                return a.vtable_va < b.vtable_va;
            });
        RttiClassEntry e;
        e.mangled_name = tds.at(td_va);
        e.plain_name = DemangleClassName(e.mangled_name);
        e.type_descriptor_va = td_va;
        e.vtable_va = best.vtable_va;
        // Walk the vtable: consecutive code pointers. Stops at the first
        // non-code entry (next vtable's COL pointer, RTTI tail, padding).
        for (std::uint64_t slot = best.vtable_va; ; slot += 4) {
            std::uint32_t fn;
            if (!ReadU32(img, slot, fn)) break;
            const Section* code = FindSection(img, fn);
            if (!code || !code->executable) break;
            e.vtable_slots.push_back(fn - static_cast<std::uint32_t>(img.base));
            if (e.vtable_slots.size() >= 512) break; // runaway guard
        }
        // Base classes: CHD's pBaseClassArray points to an array of
        // 4-byte POINTERS to base class descriptors; entry 0 is the class
        // itself. BCD layout: {pTD, containedBases, pmd[3], attributes}.
        const auto chd_it = chd_by_td.find(td_va);
        if (chd_it != chd_by_td.end()) {
            std::uint32_t num_bases, pbca;
            if (ReadU32(img, chd_it->second + 8, num_bases) &&
                ReadU32(img, chd_it->second + 12, pbca) && num_bases >= 1) {
                for (std::uint32_t b = 1; b < num_bases; ++b) {
                    std::uint32_t pbcd, base_td;
                    if (!ReadU32(img, pbca + b * 4, pbcd)) break;
                    if (!ReadU32(img, pbcd, base_td)) continue;
                    const auto base_it = tds.find(base_td);
                    if (base_it == tds.end()) continue;
                    std::string base_name = DemangleClassName(base_it->second);
                    if (base_name != e.plain_name &&
                        std::find(e.bases.begin(), e.bases.end(), base_name) == e.bases.end())
                        e.bases.push_back(std::move(base_name));
                }
            }
        }
        index.classes.push_back(std::move(e));
    }
    std::sort(index.classes.begin(), index.classes.end(),
              [](const RttiClassEntry& a, const RttiClassEntry& b) {
                  return a.plain_name < b.plain_name;
              });
    for (std::size_t i = 0; i < index.classes.size(); ++i) {
        index.by_name.emplace(index.classes[i].plain_name, i);
        index.by_name.emplace(index.classes[i].mangled_name, i);
    }
    return index;
}
