#include "mapped_image.h"
#include "rtti.h"

#include <windows.h>
#include <psapi.h>

#include <exception>
#include <mutex>

#include "../../recipe-engine/image.h"
#include "../../recipe-engine/rtti.h"

void LogLinef(const char* mod_name, const char* fmt, ...); // dllmain.cpp

namespace {
std::mutex g_rtti_mutex;
bool g_rtti_built = false;
RttiIndex g_rtti_index;
} // namespace

std::uintptr_t GetGameModuleBase() {
    return reinterpret_cast<std::uintptr_t>(GetModuleHandleA(nullptr));
}

// Lazy, mutex-guarded, built at most once - a mod's first
// resolve_class_vtable call pays the one-time scan (~26 MB copy + .rdata
// walk), every later call is a hash lookup.
std::uintptr_t ResolveClassVtable(const char* class_name) {
    if (!class_name) {
        return 0;
    }
    std::lock_guard<std::mutex> lock(g_rtti_mutex);
    if (!g_rtti_built) {
        g_rtti_built = true;
        MODULEINFO modinfo{};
        if (!GetModuleInformation(GetCurrentProcess(), GetModuleHandleA(nullptr),
                                  &modinfo, sizeof(modinfo))) {
            LogLinef("mod_loader", "rtti: GetModuleInformation failed (error %lu)", GetLastError());
            return 0;
        }
        try {
            Image img = CaptureImageFromMemory(modinfo.lpBaseOfDll,
                                               MappedImageSize(modinfo.lpBaseOfDll, modinfo.SizeOfImage));
            g_rtti_index = BuildRttiIndex(img);
            LogLinef("mod_loader", "rtti index built: %zu classes", g_rtti_index.class_count());
        } catch (const std::exception& e) {
            LogLinef("mod_loader", "rtti: index build failed: %s", e.what());
            return 0;
        }
    }
    return static_cast<std::uintptr_t>(g_rtti_index.find_vtable(class_name));
}
