// Implementation of ModAPI::on_frame's backing hook - see
// d3d9_frame_hook.h. Inline-hooks Direct3DCreate9(/Ex), patches the
// returned IDirect3D9's CreateDevice vtable entry, and from there the
// device's Present/Reset entries, all in place (VirtualProtect on the
// vtable page - it lives in d3d9.dll's read-only data).
//
// Loader-lock rule: DllMain only spawns the install thread and
// CloseHandle()s it - a thread created during DLL_PROCESS_ATTACH can't
// start until the loader lock is released, so waiting on it deadlocks
// the game boot.

#include "d3d9_frame_hook.h"

#include <windows.h>
#include <d3d9types.h> // structs only (adapter identifier, present parameters) - no d3d9.h / link dependency

#include <atomic>

#include "safetyhook.hpp"

#include "perf.h"

// Defined in dllmain.cpp (same extern pattern as spawn_3d_object.cpp).
// DispatchFrame owns the mod-callback vector + guarded dispatch.
extern void LogLine(const char* mod_name, const char* message);
extern void LogLinef(const char* mod_name, const char* fmt, ...);
extern void DispatchFrame(void* d3d9_device);

// Standard D3D9 vtable indices (IUnknown's 3 entries included; same
// layout spawn_3d_object.cpp confirmed live via SetTransform == index 44).
// IDirect3D9Ex appends its extras after the base layout, so
// kVtableIndexCreateDevice is correct for both.
constexpr std::uint32_t kVtableIndexCreateDevice = 16;
constexpr std::uint32_t kVtableIndexReset = 16;
constexpr std::uint32_t kVtableIndexPresent = 17;
constexpr std::uint32_t kVtableIndexCreateTexture = 23;
constexpr std::uint32_t kVtableIndexPresentEx = 121; // IDirect3DDevice9Ex only

// Raw 32-bit COM signatures (__stdcall, explicit `this` first); d3d9.h is
// deliberately not included - arguments are only forwarded, never read.
using CreateDeviceFn = long(__stdcall*)(void* self, unsigned int adapter, unsigned int device_type,
                                        void* focus_window, unsigned long behavior_flags,
                                        void* present_parameters, void** out_device);
using ResetFn = long(__stdcall*)(void* self, void* presentation_parameters);
using PresentFn = long(__stdcall*)(void* self, const void* source_rect, const void* dest_rect,
                                   void* dest_window_override, const void* dirty_region);
using PresentExFn = long(__stdcall*)(void* self, const void* source_rect, const void* dest_rect,
                                     void* dest_window_override, const void* dirty_region, unsigned long flags);
using CreateTextureFn = long(__stdcall*)(void* self, unsigned int width, unsigned int height, unsigned int levels,
                                         unsigned long usage, D3DFORMAT format, D3DPOOL pool, void** out_texture, void* shared);

enum HookStatus : int {
    kPending = 0, // normal during ModOnLoad
    kInstalled = 1,
    kFailed = 2,
};

auto static hook_direct3d_create9 = SafetyHookInline{};
auto static hook_direct3d_create9ex = SafetyHookInline{};
auto static hook_status = std::atomic<int>{kPending};

auto static d3d9_vtable_patch_once = std::atomic<bool>{false};
auto static device_vtable_patch_once = std::atomic<bool>{false};

auto static original_create_device = CreateDeviceFn{};
auto static original_reset = ResetFn{};
auto static original_present = PresentFn{};
auto static original_present_ex = PresentExFn{};
auto static original_create_texture = CreateTextureFn{};

// Undo info for DLL_PROCESS_DETACH; written at most once each (once-guards).
struct VtablePatch {
    void** vtable;
    std::uint32_t index;
    void* original;
    bool active;
};
auto static patched_create_device = VtablePatch{};
auto static patched_reset = VtablePatch{};
auto static patched_present = VtablePatch{};
auto static patched_present_ex = VtablePatch{};
auto static patched_create_texture = VtablePatch{};

bool PatchVtableEntry(void** vtable, std::uint32_t index, void* replacement, void** out_original) {
    void** const slot = &vtable[index];
    DWORD old_protect = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old_protect)) {
        return false;
    }
    void* const original = *slot;
    *slot = replacement;
    DWORD ignored = 0;
    VirtualProtect(slot, sizeof(void*), old_protect, &ignored);
    if (out_original) {
        *out_original = original;
    }
    return true;
}

auto static first_frame_seen = std::atomic<bool>{false};

void Frame(void* device, const char* through) {
    if (!first_frame_seen.exchange(true)) {
        LogLinef("mod_loader", "d3d9 frame hook: first frame, through %s", through);
    }
    DispatchFrame(device);
}

// "Hooked" does not prove that frames arrive: the game or segatools can present
// another way, and every on_frame mod is then dead without a word.
DWORD WINAPI NoFrameWarning(LPVOID) {
    Sleep(30000);
    if (!first_frame_seen) {
        LogLine("mod_loader", "WARNING: no frame seen 30 s after the device was created: the game presents its "
                "images in a way the loader does not hook. on_frame is silent, most mods will not work");
    }
    return 0;
}

long __stdcall PresentHook(void* self, const void* source_rect, const void* dest_rect,
                            void* dest_window_override, const void* dirty_region) {
    // Mods draw before the original Present so their work lands in this frame.
    Frame(self, "Present");
    perf::Scope perf_scope("driver", "Present");
    return original_present(self, source_rect, dest_rect, dest_window_override, dirty_region);
}

// Fullscreen segatools creates a D3D9Ex device and presents through PresentEx, never Present.
long __stdcall PresentExHook(void* self, const void* source_rect, const void* dest_rect,
                              void* dest_window_override, const void* dirty_region, unsigned long flags) {
    Frame(self, "PresentEx");
    perf::Scope perf_scope("driver", "PresentEx");
    return original_present_ex(self, source_rect, dest_rect, dest_window_override, dirty_region, flags);
}

// An Ex device refuses the managed pool. The mate animation engine (emotedriver.dll)
// always asks for it and never checks the result: the game died when the MATE room
// opened in fullscreen. A dynamic default texture can be locked the same way.
long __stdcall CreateTextureHook(void* self, unsigned int width, unsigned int height, unsigned int levels,
                                 unsigned long usage, D3DFORMAT format, D3DPOOL pool, void** out_texture, void* shared) {
    long const hr = original_create_texture(self, width, height, levels, usage, format, pool, out_texture, shared);
    if (hr >= 0 || pool != D3DPOOL_MANAGED) {
        return hr;
    }
    long const retry = original_create_texture(self, width, height, levels, usage | D3DUSAGE_DYNAMIC, format,
                                               D3DPOOL_DEFAULT, out_texture, shared);
    static std::atomic<bool> logged{false};
    if (retry < 0 || !logged.exchange(true)) {
        LogLinef("mod_loader", "%smanaged texture %ux%u (format %d) refused by the Ex device (%#lx), dynamic one instead: %#lx",
                 retry < 0 ? "WARNING: " : "", width, height, static_cast<int>(format), hr, retry);
    }
    return retry;
}

long __stdcall ResetHook(void* self, void* presentation_parameters) {
    // Reserved for a future device-lost notification - no mod dispatch yet.
    return original_reset(self, presentation_parameters);
}

long __stdcall CreateDeviceHook(void* self, unsigned int adapter, unsigned int device_type,
                                 void* focus_window, unsigned long behavior_flags,
                                 void* present_parameters, void** out_device) {
    long const hr = original_create_device(self, adapter, device_type, focus_window,
                                            behavior_flags, present_parameters, out_device);
    if (hr < 0 || !out_device || !*out_device) {
        return hr;
    }

    if (present_parameters) {
        auto const& pp = *static_cast<D3DPRESENT_PARAMETERS const*>(present_parameters);
        perf::Header("d3d9 device: %ux%u %s, %u back buffer(s), refresh %u Hz, present interval %#lx "
                     "(1 = vsync, 0x80000000 = immediate), swap effect %d, behavior flags %#lx",
                     pp.BackBufferWidth, pp.BackBufferHeight, pp.Windowed ? "WINDOWED" : "fullscreen",
                     pp.BackBufferCount, pp.FullScreen_RefreshRateInHz, pp.PresentationInterval,
                     static_cast<int>(pp.SwapEffect), behavior_flags);
    }

    // The game creates exactly one device early in boot - patch once.
    bool expected = false;
    if (!device_vtable_patch_once.compare_exchange_strong(expected, true)) {
        return hr;
    }

    auto const vtable = *reinterpret_cast<void***>(*out_device);
    void* original = nullptr;

    if (PatchVtableEntry(vtable, kVtableIndexPresent, reinterpret_cast<void*>(&PresentHook), &original)) {
        original_present = reinterpret_cast<PresentFn>(original);
        patched_present = {vtable, kVtableIndexPresent, original, true};
    }
    original = nullptr;
    if (PatchVtableEntry(vtable, kVtableIndexReset, reinterpret_cast<void*>(&ResetHook), &original)) {
        original_reset = reinterpret_cast<ResetFn>(original);
        patched_reset = {vtable, kVtableIndexReset, original, true};
    }

    // A plain device has no slot 121: only touch it when the device says it is an Ex one.
    static const GUID kIidDevice9Ex = {0xb18b10ce, 0x2649, 0x405a, {0x87, 0x0f, 0x95, 0xf7, 0x77, 0xd4, 0x31, 0x3a}};
    IUnknown* ex = nullptr;
    if (SUCCEEDED(static_cast<IUnknown*>(*out_device)->QueryInterface(kIidDevice9Ex, reinterpret_cast<void**>(&ex))) && ex) {
        auto const ex_vtable = *reinterpret_cast<void***>(ex);
        original = nullptr;
        if (PatchVtableEntry(ex_vtable, kVtableIndexPresentEx, reinterpret_cast<void*>(&PresentExHook), &original)) {
            original_present_ex = reinterpret_cast<PresentExFn>(original);
            patched_present_ex = {ex_vtable, kVtableIndexPresentEx, original, true};
        }
        original = nullptr;
        if (PatchVtableEntry(vtable, kVtableIndexCreateTexture, reinterpret_cast<void*>(&CreateTextureHook), &original)) {
            original_create_texture = reinterpret_cast<CreateTextureFn>(original);
            patched_create_texture = {vtable, kVtableIndexCreateTexture, original, true};
        }
        ex->Release();
    }

    if (original_present) {
        LogLinef("mod_loader", "d3d9 frame hook: game D3D9 device hooked (Present=%d, PresentEx=%d, Reset=%d)",
                 static_cast<int>(original_present != nullptr),
                 static_cast<int>(original_present_ex != nullptr),
                 static_cast<int>(original_reset != nullptr));
        if (HANDLE const thread = CreateThread(nullptr, 0, &NoFrameWarning, nullptr, 0, nullptr)) {
            CloseHandle(thread);
        }
    } else {
        LogLinef("mod_loader", "WARNING: d3d9 frame hook: VirtualProtect on the device vtable failed "
                 "(error %lu) - on_frame will never fire", GetLastError());
        hook_status = kFailed;
    }
    return hr;
}

void PatchD3D9Vtable(void* d3d9_object, const char* which_path) {
    bool expected = false;
    if (!d3d9_vtable_patch_once.compare_exchange_strong(expected, true)) {
        return;
    }

    auto const vtable = *reinterpret_cast<void***>(d3d9_object);

    // IDirect3D9::GetAdapterIdentifier (vtable 5): which GPU and driver the game renders with.
    D3DADAPTER_IDENTIFIER9 adapter = {};
    using GetAdapterIdentifierFn = long(__stdcall*)(void*, unsigned int, unsigned long, D3DADAPTER_IDENTIFIER9*);
    if (reinterpret_cast<GetAdapterIdentifierFn>(vtable[5])(d3d9_object, 0, 0, &adapter) >= 0) {
        auto const high = static_cast<unsigned long>(adapter.DriverVersion.HighPart);
        auto const low = static_cast<unsigned long>(adapter.DriverVersion.LowPart);
        perf::Header("gpu: %s | driver %s %lu.%lu.%lu.%lu | vendor %04lx device %04lx", adapter.Description,
                     adapter.Driver, high >> 16, high & 0xffff, low >> 16, low & 0xffff, adapter.VendorId,
                     adapter.DeviceId);
    }

    void* original = nullptr;
    if (!PatchVtableEntry(vtable, kVtableIndexCreateDevice,
                          reinterpret_cast<void*>(&CreateDeviceHook), &original)) {
        LogLinef("mod_loader", "WARNING: d3d9 frame hook: VirtualProtect on the IDirect3D9 vtable "
                 "failed (error %lu) - on_frame will never fire", GetLastError());
        hook_status = kFailed;
        return;
    }
    original_create_device = reinterpret_cast<CreateDeviceFn>(original);
    patched_create_device = {vtable, kVtableIndexCreateDevice, original, true};
    LogLinef("mod_loader", "d3d9 frame hook: %s - IDirect3D9::CreateDevice vtable entry patched",
             which_path);
}

void* __stdcall Direct3DCreate9Hook(unsigned int sdk_version) {
    void* const d3d9 = hook_direct3d_create9.stdcall<void*>(sdk_version);
    if (d3d9) {
        PatchD3D9Vtable(d3d9, "game called Direct3DCreate9");
    }
    return d3d9;
}

long __stdcall Direct3DCreate9ExHook(unsigned int sdk_version, void** out_d3d9ex) {
    long const hr = hook_direct3d_create9ex.stdcall<long>(sdk_version, out_d3d9ex);
    if (hr >= 0 && out_d3d9ex && *out_d3d9ex) {
        PatchD3D9Vtable(*out_d3d9ex, "game called Direct3DCreate9Ex");
    }
    return hr;
}

DWORD WINAPI D3D9FrameHookInstallThread(LPVOID) {
    HMODULE d3d9 = GetModuleHandleW(L"d3d9.dll");
    if (!d3d9) {
        d3d9 = LoadLibraryW(L"d3d9.dll"); // safe here: this thread starts only after the loader lock is released
    }
    if (!d3d9) {
        LogLine("mod_loader", "WARNING: d3d9.dll could not be loaded - d3d9 frame hook NOT installed, "
                "on_frame will never fire");
        hook_status = kFailed;
        return 0;
    }

    void* const create9 = reinterpret_cast<void*>(GetProcAddress(d3d9, "Direct3DCreate9"));
    if (!create9) {
        LogLine("mod_loader", "WARNING: Direct3DCreate9 not found in d3d9.dll - d3d9 frame hook NOT "
                "installed, on_frame will never fire");
        hook_status = kFailed;
        return 0;
    }

    hook_direct3d_create9 = safetyhook::create_inline(create9, &Direct3DCreate9Hook);
    if (!hook_direct3d_create9) {
        LogLine("mod_loader", "WARNING: failed to inline-hook Direct3DCreate9 - d3d9 frame hook NOT "
                "installed, on_frame will never fire");
        hook_status = kFailed;
        return 0;
    }

    // The game may use the Ex path instead - hook it too when exported.
    int ex_hooked = 0;
    if (void* const create9ex = reinterpret_cast<void*>(GetProcAddress(d3d9, "Direct3DCreate9Ex"))) {
        hook_direct3d_create9ex = safetyhook::create_inline(create9ex, &Direct3DCreate9ExHook);
        ex_hooked = static_cast<int>(static_cast<bool>(hook_direct3d_create9ex));
    }
    LogLinef("mod_loader", "d3d9 frame hook installed: %d (Direct3DCreate9Ex hook: %d)",
             static_cast<int>(static_cast<bool>(hook_direct3d_create9)), ex_hooked);
    hook_status = kInstalled;
    return 0;
}

void InstallD3D9FrameHookDeferred() {
    HANDLE const thread = CreateThread(nullptr, 0, &D3D9FrameHookInstallThread, nullptr, 0, nullptr);
    if (thread) {
        CloseHandle(thread); // fire and forget - never wait on it from DllMain
    } else {
        LogLinef("mod_loader", "WARNING: could not start the d3d9 frame hook install thread "
                 "(error %lu) - on_frame will never fire", GetLastError());
        hook_status = kFailed;
    }
}

void ShutdownD3D9FrameHook() {
    hook_direct3d_create9.reset();
    hook_direct3d_create9ex.reset();

    for (auto* patch : {&patched_create_device, &patched_reset, &patched_present, &patched_present_ex, &patched_create_texture}) {
        if (patch->active) {
            PatchVtableEntry(patch->vtable, patch->index, patch->original, nullptr);
            patch->active = false;
        }
    }
}

bool D3D9FrameHookFailed() {
    return hook_status.load() == kFailed;
}
