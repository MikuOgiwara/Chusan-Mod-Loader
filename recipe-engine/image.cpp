#include "image.h"

#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>

namespace {

// Bounds-checked little-endian readers over the raw file buffer. Every
// malformed/truncated access throws so callers never see a partial Image.
// All bounds checks use the subtraction form (size - at < N) so a
// file-controlled `at` near SIZE_MAX cannot wrap the sum and slip through
// on the 32-bit build.
struct Reader {
    const std::vector<std::uint8_t>& f;

    std::uint16_t rd16(std::size_t at) const {
        if (at > f.size() || f.size() - at < 2)
            throw std::runtime_error("PE: truncated u16");
        return static_cast<std::uint16_t>(f[at] | (f[at + 1] << 8));
    }
    std::uint32_t rd32(std::size_t at) const {
        if (at > f.size() || f.size() - at < 4)
            throw std::runtime_error("PE: truncated u32");
        return static_cast<std::uint32_t>(f[at]) |
               (static_cast<std::uint32_t>(f[at + 1]) << 8) |
               (static_cast<std::uint32_t>(f[at + 2]) << 16) |
               (static_cast<std::uint32_t>(f[at + 3]) << 24);
    }
};

constexpr std::uint32_t kSectionExec = 0x20000000; // IMAGE_SCN_MEM_EXECUTE

} // namespace

Image LoadPeImageFromFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) throw std::runtime_error("PE: cannot open " + path);
    std::vector<std::uint8_t> f(static_cast<std::size_t>(in.tellg()));
    in.seekg(0);
    in.read(reinterpret_cast<char*>(f.data()), static_cast<std::streamsize>(f.size()));
    if (!in) throw std::runtime_error("PE: cannot read " + path);

    Reader const r{f};
    if (f.size() < 2 || f[0] != 'M' || f[1] != 'Z')
        throw std::runtime_error("PE: bad MZ signature");

    std::size_t const nt = r.rd32(0x3C); // e_lfanew
    if (nt > f.size() || f.size() - nt < 4 || r.rd32(nt) != 0x00004550) // "PE\0\0"
        throw std::runtime_error("PE: bad PE signature");

    std::size_t const fh = nt + 4; // IMAGE_FILE_HEADER; nt+4 <= f.size(), no wrap
    if (r.rd16(fh + 0) != 0x14C)
        throw std::runtime_error("PE: not an i386 image");
    std::uint16_t const num_sections = r.rd16(fh + 2);
    std::size_t const opt_size = r.rd16(fh + 16);

    if (f.size() - fh < 20) throw std::runtime_error("PE: truncated file header");
    std::size_t const oh = fh + 20; // IMAGE_OPTIONAL_HEADER32
    if (f.size() - oh < opt_size)
        throw std::runtime_error("PE: truncated optional header");
    if (r.rd16(oh + 0) != 0x10B)
        throw std::runtime_error("PE: not a PE32 optional header");
    std::uint64_t const base = r.rd32(oh + 28);  // ImageBase
    std::uint32_t const size_of_image = r.rd32(oh + 56); // SizeOfImage
    if (size_of_image == 0)
        throw std::runtime_error("PE: zero SizeOfImage");

    Image img;
    img.base = base;
    img.bytes.assign(size_of_image, 0);

    std::size_t const sec_table = oh + opt_size; // <= f.size(), no wrap
    // Division form: validates the whole table without any wrapping multiply/add.
    if (f.size() - sec_table < static_cast<std::size_t>(num_sections) * 40)
        throw std::runtime_error("PE: truncated section table");

    for (std::uint16_t i = 0; i < num_sections; i++) {
        std::size_t const s = sec_table + static_cast<std::size_t>(i) * 40;

        char name_buf[9] = {};
        std::size_t const name_len = strnlen(reinterpret_cast<const char*>(f.data() + s), 8);
        std::memcpy(name_buf, f.data() + s, name_len);

        std::uint32_t const vsize = r.rd32(s + 8);   // VirtualSize
        std::uint32_t const va = r.rd32(s + 12);     // VirtualAddress
        std::uint32_t const raw_size = r.rd32(s + 16); // SizeOfRawData
        std::uint32_t const raw_ptr = r.rd32(s + 20);  // PointerToRawData
        std::uint32_t const chars = r.rd32(s + 36);    // Characteristics

        if (raw_size > 0) {
            // Promoted to uint64_t: section ranges are 32-bit fields and can
            // never wrap a 64-bit sum.
            if (static_cast<std::uint64_t>(raw_ptr) + raw_size > f.size())
                throw std::runtime_error("PE: section raw data out of file");
            if (static_cast<std::uint64_t>(va) + raw_size > img.bytes.size())
                throw std::runtime_error("PE: section overflows SizeOfImage");
            std::memcpy(img.bytes.data() + va, f.data() + raw_ptr, raw_size);
        }

        Section sec;
        sec.name = name_buf;
        sec.va = base + va;
        sec.va_end = base + va + vsize;
        sec.offset = va; // into Image::bytes (VA - base)
        sec.executable = (chars & kSectionExec) != 0;
        img.sections.push_back(std::move(sec));
    }
    return img;
}

Image CaptureImageFromMemory(const void* base, std::size_t size_of_image) {
    if (!base || size_of_image < 0x40)
        throw std::runtime_error("PE: bad module capture");

    Image img;
    img.base = reinterpret_cast<std::uint64_t>(base);
    const auto* p = static_cast<const std::uint8_t*>(base);
    img.bytes.assign(p, p + size_of_image);

    // Same header parse as LoadPeImageFromFile, minus the raw-data copy
    // (sections are already mapped at their VAs in the captured span).
    Reader const r{img.bytes};
    if (img.bytes[0] != 'M' || img.bytes[1] != 'Z')
        throw std::runtime_error("PE: bad MZ signature");

    std::size_t const nt = r.rd32(0x3C);
    if (nt > img.bytes.size() || img.bytes.size() - nt < 4 || r.rd32(nt) != 0x00004550)
        throw std::runtime_error("PE: bad PE signature");

    std::size_t const fh = nt + 4;
    if (img.bytes.size() - fh < 20) throw std::runtime_error("PE: truncated file header");
    if (r.rd16(fh + 0) != 0x14C)
        throw std::runtime_error("PE: not an i386 image");
    std::uint16_t const num_sections = r.rd16(fh + 2);
    std::size_t const opt_size = r.rd16(fh + 16);

    std::size_t const oh = fh + 20;
    if (img.bytes.size() - oh < opt_size)
        throw std::runtime_error("PE: truncated optional header");
    if (r.rd16(oh + 0) != 0x10B)
        throw std::runtime_error("PE: not a PE32 optional header");

    std::size_t const sec_table = oh + opt_size;
    if (img.bytes.size() - sec_table < static_cast<std::size_t>(num_sections) * 40)
        throw std::runtime_error("PE: truncated section table");

    for (std::uint16_t i = 0; i < num_sections; i++) {
        std::size_t const s = sec_table + static_cast<std::size_t>(i) * 40;

        char name_buf[9] = {};
        std::size_t const name_len = strnlen(reinterpret_cast<const char*>(img.bytes.data() + s), 8);
        std::memcpy(name_buf, img.bytes.data() + s, name_len);

        std::uint32_t const vsize = r.rd32(s + 8);
        std::uint32_t const va = r.rd32(s + 12);
        std::uint32_t const chars = r.rd32(s + 36);

        Section sec;
        sec.name = name_buf;
        sec.va = img.base + va;
        sec.va_end = img.base + va + vsize;
        sec.offset = va; // into Image::bytes (VA - base)
        sec.executable = (chars & kSectionExec) != 0;
        img.sections.push_back(std::move(sec));
    }
    return img;
}
