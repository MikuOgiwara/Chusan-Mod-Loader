#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>

// Bytes readable in one block from the start of a loaded module, at most
// SizeOfImage. The header value alone is not safe to scan: on 2.55 its last
// 0x76000 bytes are reserved and never mapped, reading them crashes.
inline std::size_t MappedImageSize(const void* module, std::size_t size_of_image) {
    auto const* const base = static_cast<const std::uint8_t*>(module);
    std::size_t size = 0;
    while (size < size_of_image) {
        MEMORY_BASIC_INFORMATION info{};
        if (!VirtualQuery(base + size, &info, sizeof(info)) || info.State != MEM_COMMIT ||
            (info.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
            break;
        }
        size = static_cast<const std::uint8_t*>(info.BaseAddress) + info.RegionSize - base;
    }
    return size < size_of_image ? size : size_of_image;
}
