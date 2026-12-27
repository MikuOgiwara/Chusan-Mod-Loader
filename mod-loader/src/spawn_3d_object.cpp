// Implementation of ModAPI::spawn_3d_object.
//
// APPROACH CHANGE (2026-07-23): the original approach - constructing a
// real engine GeometryShape/Mesh object via ceylon::resource::
// ModelFactory-style calls - is now a confirmed dead end. Extensive
// live testing showed that
// calling the engine's own object-construction/allocator code from
// ANY mod-loader hook context crashes reliably with
// EXCEPTION_BREAKPOINT, regardless of which screen/thread it's called
// from - so that whole path is abandoned (kept as history in the
// findings docs, not reproduced here).
//
// NEW APPROACH: draw the cube with RAW Direct3D9 calls instead of any
// engine C++ object. This needs no engine constructors/allocators at
// all - only standard COM vtable calls on the IDirect3DDevice9
// instance itself, which is a plain Win32 API surface with a fully
// documented, standard calling convention (__stdcall, explicit `this`
// as the first stack argument - NOT the engine's own C++ __thiscall
// classes that turned out to be unsafe to call into).
//
// Confirmed building blocks:
//   - The live IDirect3DDevice9* is readable at a fixed, static
//     address: *(IDirect3DDevice9**)(0x01c84828 + 0x78).
//   - SetTransform sits at the STANDARD D3D9 vtable offset 0xb0,
//     confirmed live via a real call site (FUN_01050350) using
//     D3DXMatrixLookAtLH and recognizable D3DTRANSFORMSTATETYPE
//     values. Since this matches the standard, undocumented-deviation
//     COM vtable layout exactly, every other offset used below
//     (SetRenderState, SetFVF, SetVertexShader, SetPixelShader,
//     DrawIndexedPrimitiveUP) is trusted as the same standard,
//     well-documented D3D9 vtable layout - not independently
//     live-confirmed one by one, but consistent with the one offset
//     that WAS independently confirmed matching the standard layout
//     with zero deviation.
//   - FUN_00e260a0 is the game's own confirmed
//     wrapper that calls EndScene() then Present() every frame, called
//     from FUN_00e58d60 (the master per-frame render dispatch). This
//     file hooks FUN_00e260a0 directly (via install_inline_hook, NOT
//     install_mid_hook) rather than FUN_00e58d60 or its two callees
//     (SceneManager::vfunction3, BasicScene::vfunction2_for_ChainScene)
//     - install_mid_hook's trampoline
//     mechanism specifically wedges the mod-loader's own log pipeline
//     when placed on THOSE three functions (a thread/exception-chain
//     hazard tied to that specific position in the call chain, not to
//     "anything near BeginScene/EndScene" universally - the deeper
//     FUN_0063d340 was proven safe to hook the same way). Hooking a
//     DIFFERENT function (FUN_00e260a0, not the hazardous one) with a
//     DIFFERENT hook mechanism (inline, not mid) is the best-motivated,
//     lowest-risk position found so far to inject a draw call right
//     before the frame's Present() - not yet independently confirmed
//     safe by a live test; that live test is exactly what running this
//     code will provide.
//
// Vertex format: the Vertex3D struct (3 floats position +
// 4 bytes RGBA) is used directly as the D3D9 vertex buffer via
// DrawIndexedPrimitiveUP - no vertex buffer OBJECT needs to be created
// at all (the "UP" - User Pointer - variant draws straight from a
// plain memory buffer this file already owns). FVF is set to
// D3DFVF_XYZ | D3DFVF_DIFFUSE (position + one packed 32-bit color per
// vertex) to match this exact 16-byte-per-vertex layout. Byte order
// note: D3DCOLOR is 0xAARRGGBB, but Vertex3D's bytes are stored as
// r,g,b,a - read as a little-endian uint32 this becomes 0xAABBGGRR
// (red/blue swapped) - harmless for this proof of concept's BLACK cube
// (0,0,0,255 in every channel order is still opaque black), but a real
// future color would need Vertex3D's color bytes reordered to b,g,r,a
// or the FVF path changed to work around it.
//
// KNOWN GAP, not yet resolved: this draws with an IDENTITY world
// matrix (cube at local origin (0,0,0), unit scale) while re-using
// whatever VIEW/PROJECTION transform the CURRENT scene already has
// active on the device (we only set D3DTS_WORLD, never touching
// D3DTS_VIEW/D3DTS_PROJECTION) - so the cube's on-screen position
// depends entirely on where world-space origin happens to sit relative
// to whatever camera is active when this fires. It may not be visible
// on the first try (off-screen, too small/large for the scene's unit
// scale, or occluded) - positioning/scale tuning is expected follow-up
// work once basic visibility is confirmed live, not something more
// static analysis can resolve.

#include "spawn_3d_object.h"

#include <windows.h>

#include <atomic>
#include <cstdint>

#include "guarded_invoke.h"
#include "modapi.h"

// Declared (not defined) here - both are defined with external linkage in
// dllmain.cpp (see LogLine/LogLinef forward declarations there). No
// header exposes them outside dllmain.cpp today, so they're redeclared
// here with matching signatures rather than adding a new shared header
// just for this.
extern void LogLine(const char* mod_name, const char* message);
extern void LogLinef(const char* mod_name, const char* fmt, ...);
extern void* InstallMidHook(const char* mod_name, std::uintptr_t offset, MidHookCallback callback, void* user_data);

namespace {

// Confirmed static address for the live IDirect3DDevice9* - see this
// file's top comment and the original findings doc. NOT module-
// relative (this is a raw absolute address, unlike every hook offset
// below, which follow this project's established "raw Ghidra address
// added directly to the module's own base" convention).
constexpr std::uintptr_t kDevicePointerHolderAddress = 0x01c84828;
constexpr std::uintptr_t kDevicePointerFieldOffset = 0x78;

// Standard, well-documented D3D9 IDirect3DDevice9 vtable offsets
// (32-bit COM, __stdcall, explicit `this` as first stack argument).
// SetTransform (0xb0) is the only one of these independently confirmed
// live in this exact binary (see this file's top comment); the rest
// are trusted as the same standard layout given zero deviation was
// found at the one offset that WAS checked.
constexpr std::uintptr_t kVtableSetTransform = 0xb0;
constexpr std::uintptr_t kVtableSetRenderState = 0xe4;
constexpr std::uintptr_t kVtableGetRenderState = 0xe8;
constexpr std::uintptr_t kVtableGetFVF = 0x168;
constexpr std::uintptr_t kVtableSetFVF = 0x164;
constexpr std::uintptr_t kVtableGetVertexShader = 0x174;
constexpr std::uintptr_t kVtableSetVertexShader = 0x170;
constexpr std::uintptr_t kVtableGetPixelShader = 0x1ac;
constexpr std::uintptr_t kVtableSetPixelShader = 0x1a8;
constexpr std::uintptr_t kVtableDrawIndexedPrimitiveUP = 0x150;

// D3D9 constants used below (from d3d9.h/d3d9types.h - standard,
// public, documented values, not offsets/addresses needing live
// confirmation).
constexpr std::uint32_t kD3DTS_WORLD = 256;
constexpr std::uint32_t kD3DRS_LIGHTING = 137;
constexpr std::uint32_t kD3DRS_ZENABLE = 7;
constexpr std::uint32_t kD3DRS_CULLMODE = 22;
constexpr std::uint32_t kD3DCULL_NONE = 1;
constexpr std::uint32_t kD3DFVF_XYZ = 0x002;
constexpr std::uint32_t kD3DFVF_DIFFUSE = 0x040;
constexpr std::uint32_t kD3DFVF_CUBE_VERTEX = kD3DFVF_XYZ | kD3DFVF_DIFFUSE;
constexpr std::uint32_t kD3DFMT_INDEX32 = 101;
constexpr std::uint32_t kD3DPT_TRIANGLELIST = 4;

using SetTransformFn = long(__stdcall*)(void* device, std::uint32_t state, const void* matrix);
using SetRenderStateFn = long(__stdcall*)(void* device, std::uint32_t state, std::uint32_t value);
using GetRenderStateFn = long(__stdcall*)(void* device, std::uint32_t state, std::uint32_t* out_value);
using SetFVFFn = long(__stdcall*)(void* device, std::uint32_t fvf);
using GetFVFFn = long(__stdcall*)(void* device, std::uint32_t* out_fvf);
using SetShaderFn = long(__stdcall*)(void* device, void* shader);
using GetShaderFn = long(__stdcall*)(void* device, void** out_shader);
using DrawIndexedPrimitiveUPFn = long(__stdcall*)(void* device, std::uint32_t primitive_type,
                                                    std::uint32_t min_vertex_index, std::uint32_t num_vertices,
                                                    std::uint32_t primitive_count, const void* index_data,
                                                    std::uint32_t index_format, const void* vertex_data,
                                                    std::uint32_t vertex_stride);

const Vertex3D* g_pending_vertices = nullptr;
std::uint32_t g_pending_vertex_count = 0;
const std::uint32_t* g_pending_indices = nullptr;
std::uint32_t g_pending_index_count = 0;
std::uint32_t g_next_handle = 1;
std::atomic<std::uint32_t> g_draw_attempt_count{0};
std::atomic<std::uint32_t> g_draw_success_count{0};

// Identity world matrix (row-major, D3DMATRIX layout) - places the
// cube at local origin (0,0,0) with no rotation/scale. See this file's
// top comment for why this may not be visible on the first try.
constexpr float kIdentityWorldMatrix[16] = {
    1.0f, 0.0f, 0.0f, 0.0f,
    0.0f, 1.0f, 0.0f, 0.0f,
    0.0f, 0.0f, 1.0f, 0.0f,
    0.0f, 0.0f, 0.0f, 1.0f,
};

// The actual draw call - deliberately kept to only trivial-typed
// locals/params so it can run inside InvokeCallbackGuarded's __try
// (see guarded_invoke.h's own comment on why that's required). Reads
// the live device pointer itself rather than taking it as a
// parameter, since this needs to be callable with InvokeCallbackGuarded's
// exact signature matching.
void DrawCubeNow() {
    void* device = *reinterpret_cast<void**>(kDevicePointerHolderAddress + kDevicePointerFieldOffset);
    if (device == nullptr) {
        return;
    }

    auto* vtable = *reinterpret_cast<void***>(device);
    auto set_transform = reinterpret_cast<SetTransformFn>(vtable[kVtableSetTransform / 4]);
    auto set_render_state = reinterpret_cast<SetRenderStateFn>(vtable[kVtableSetRenderState / 4]);
    auto get_render_state = reinterpret_cast<GetRenderStateFn>(vtable[kVtableGetRenderState / 4]);
    auto set_fvf = reinterpret_cast<SetFVFFn>(vtable[kVtableSetFVF / 4]);
    auto get_fvf = reinterpret_cast<GetFVFFn>(vtable[kVtableGetFVF / 4]);
    auto set_vertex_shader = reinterpret_cast<SetShaderFn>(vtable[kVtableSetVertexShader / 4]);
    auto get_vertex_shader = reinterpret_cast<GetShaderFn>(vtable[kVtableGetVertexShader / 4]);
    auto set_pixel_shader = reinterpret_cast<SetShaderFn>(vtable[kVtableSetPixelShader / 4]);
    auto get_pixel_shader = reinterpret_cast<GetShaderFn>(vtable[kVtableGetPixelShader / 4]);
    auto draw_indexed_primitive_up = reinterpret_cast<DrawIndexedPrimitiveUPFn>(vtable[kVtableDrawIndexedPrimitiveUP / 4]);

    // Save every piece of state this draw call touches, to restore
    // afterward - this draw call must not visibly affect anything else
    // the game draws this same frame or later frames.
    std::uint32_t saved_lighting = 0;
    std::uint32_t saved_zenable = 0;
    std::uint32_t saved_cullmode = 0;
    std::uint32_t saved_fvf = 0;
    void* saved_vertex_shader = nullptr;
    void* saved_pixel_shader = nullptr;
    get_render_state(device, kD3DRS_LIGHTING, &saved_lighting);
    get_render_state(device, kD3DRS_ZENABLE, &saved_zenable);
    get_render_state(device, kD3DRS_CULLMODE, &saved_cullmode);
    get_fvf(device, &saved_fvf);
    get_vertex_shader(device, &saved_vertex_shader);
    get_pixel_shader(device, &saved_pixel_shader);

    // Force the fixed-function pipeline, flat-shaded, no culling (so
    // the cube is visible regardless of the winding-order question
    // flagged in the original findings doc), no depth test (so this
    // first visibility test can't fail just because of a depth-buffer
    // mismatch against whatever the current scene already drew) -
    // re-enabling proper depth testing is expected follow-up once
    // basic visibility is confirmed.
    set_vertex_shader(device, nullptr);
    set_pixel_shader(device, nullptr);
    set_render_state(device, kD3DRS_LIGHTING, 0);
    set_render_state(device, kD3DRS_ZENABLE, 0);
    set_render_state(device, kD3DRS_CULLMODE, kD3DCULL_NONE);
    set_fvf(device, kD3DFVF_CUBE_VERTEX);

    // Only the WORLD transform is touched - VIEW/PROJECTION are left
    // exactly as the current scene already set them, so the cube
    // appears using whatever camera is active right now.
    set_transform(device, kD3DTS_WORLD, kIdentityWorldMatrix);

    draw_indexed_primitive_up(device, kD3DPT_TRIANGLELIST, 0, g_pending_vertex_count,
                               g_pending_index_count / 3, g_pending_indices, kD3DFMT_INDEX32,
                               g_pending_vertices, sizeof(Vertex3D));

    // Restore.
    set_render_state(device, kD3DRS_LIGHTING, saved_lighting);
    set_render_state(device, kD3DRS_ZENABLE, saved_zenable);
    set_render_state(device, kD3DRS_CULLMODE, saved_cullmode);
    set_fvf(device, saved_fvf);
    set_vertex_shader(device, saved_vertex_shader);
    set_pixel_shader(device, saved_pixel_shader);

    g_draw_success_count.fetch_add(1);
}

// ARCHITECTURE CHANGE (2026-07-24): two independent links in the
// statically-traced call chain (chusan-re/INDEX.md: DrawThread loop ->
// FUN_00e5a3e0 -> FUN_00e58d60 -> thunk -> FUN_00e260a0) were each
// hooked in turn - FUN_00e260a0 directly (inline hook, byte-level
// verified to genuinely patch a JMP at the correct address) and then
// FUN_00e5a3e0 one level further up (mid hook, logging only its first
// call) - and NEITHER ever fired, even across multiple full
// playthroughs reaching confirmed real 3D InGame gameplay ("Ville").
// Per systematic-debugging's Phase 4.5 (2+ fixes on the same
// hypothesis both failing cleanly means question the architecture,
// not try a third link in the same chain): the statically-traced call
// chain itself is not trustworthy here - it may be dead code, an
// alternate render path, or simply mis-identified.
//
// ARCHITECTURE CHANGE #2 (2026-07-24): the EndScene vtable patch
// installed cleanly but never fired, even during confirmed active
// Attract-screen rendering. A diagnostic probe (calling GetRenderState
// through the same device pointer, from OUR OWN background thread)
// crashed with EXCEPTION_BREAKPOINT (0x80000003) - the SAME exception
// code that killed the original engine-allocator approach months
// earlier. 0x80000003 is literally the INT3/__debugbreak() opcode
// (0xCC) - this is not a bogus-pointer access violation, it is a
// deliberate trap. Combined with chusan-re/INDEX.md's newer finding
// that rendering happens exclusively on a dedicated `ceylon::DrawThread`
// (not the main thread, not any mod-loader-created thread), the most
// coherent explanation is a thread-affinity guard: engine/D3D9 calls
// issued from any thread other than the real draw thread trigger this
// trap. That single insight explains BOTH dead ends in this file's
// history.
//
// The fix: never call engine/D3D9 code from a thread we created
// ourselves. Instead, inject the draw call from INSIDE a function the
// engine itself calls, every frame, on the real draw thread.
//
// ARCHITECTURE CHANGE #3 (2026-07-24): the first candidate tried here,
// `sea::BasicScene::vfunction2_for_ChainScene` (0x00600860, chusan-re/
// INDEX.md's "CAPSTONE FINDING"), installed cleanly, stayed installed
// (byte-monitor confirmed no anti-tamper revert over 5s), yet never
// fired even during confirmed live InGame gameplay. Decompiling its one
// findable call site (`sea::ShadowParalellScene::ShadowParalellScene`'s
// constructor) showed it's called from a flag-gated branch matching
// MSVC's generated partial-construction-unwind pattern (cleanup after
// a constructor throws) - i.e. it's a destructor/teardown path, not a
// per-frame render call, which fully explains why it never fires
// during normal successful gameplay. See chusan-re/INDEX.md's
// "CORRECTION (2026-07-24)" section for the full evidence trail.
//
// The real per-frame candidate: `ceylon::scene::SceneManager::
// vfunction3` (the confirmed per-object dispatch loop) calls a
// scene object's OWN vtable+8 or vtable+0xc depending on a per-object
// flag byte - vtable+8 turned out to be the destructor-only function
// above, so vtable+0xc is the untested other branch. Reading
// `sea::BasicScene`'s own vtable directly (the slot right after the
// vtable+8 entry) resolved to `sea::BasicScene::vfunction3_for_
// ChainScene` (0x0040440D) - a real, substantive function (several
// vtable calls, one with args pulled from a field at +0x58/+0x5c
// consistent with a camera/viewport update) that ends by setting
// `DAT_01be2550 = 2`, immediately preceding `SceneManager::vfunction3`
// itself setting the same global to `3` at its own end - strong
// circumstantial evidence these run back-to-back in the same per-frame
// sequence. This is the new candidate.
constexpr std::uintptr_t kPerSceneRenderTickOffset = 0x0040440D;

// DIAGNOSTIC (2026-07-24): still unconfirmed whether the per-object
// scene dispatch loop (`ceylon::scene::SceneManager::vfunction3`,
// 0x00433415 - the function that calls vtable+8/vtable+0xc on each
// scene, per chusan-re/INDEX.md) runs every frame at all during normal
// gameplay - chusan-re/INDEX.md flags installing a mid-hook directly
// on it as hazardous ("wedges the mod-loader's own log pipeline"), but
// that finding is from an OLDER session and specifically describes a
// hook callback that itself calls LogLine. This hook does the opposite
// on purpose: it only increments an atomic counter, no logging, no
// other side effects, to see whether the hazard is specific to
// logging-from-this-exact-spot or to touching this function at all.
// A separate background thread (not the hook itself) polls and logs
// the counter's value periodically, entirely outside the hook's own
// call context.
constexpr std::uintptr_t kSceneManagerDispatchLoopOffset = 0x00433415;
std::atomic<std::uint32_t> g_scene_manager_dispatch_call_count{0};

void SceneManagerDispatchLoopMidHook(RegisterContext&, void* /*user_data*/) {
    g_scene_manager_dispatch_call_count.fetch_add(1, std::memory_order_relaxed);
}

DWORD WINAPI MonitorSceneManagerDispatchCountThread(LPVOID) {
    // 90 samples every 5s = 7.5 minutes, long enough to cover boot all
    // the way through Attract and into a manually-started song.
    for (int i = 0; i < 90; ++i) {
        Sleep(5000);
        LogLinef("mod-loader", "spawn_3d_object: MONITOR t+%ds SceneManager::vfunction3 call count = %u",
                 (i + 1) * 5, g_scene_manager_dispatch_call_count.load(std::memory_order_relaxed));
    }
    return 0;
}

void PerSceneRenderTickMidHook(RegisterContext&, void* /*user_data*/) {
    static bool logged_first_ever_call = false;
    if (!logged_first_ever_call) {
        logged_first_ever_call = true;
        LogLine("mod-loader", "spawn_3d_object: per-scene render tick hook fired for the first time");
    }

    if (g_pending_vertices != nullptr) {
        std::uint32_t const attempt = g_draw_attempt_count.fetch_add(1) + 1;
        if (attempt <= 3) {
            // Only log the first few attempts - this fires every frame,
            // for every active scene, logging every single one would
            // flood mods/mod_loader.log.
            LogLinef("mod-loader", "spawn_3d_object: draw attempt #%u", attempt);
        }
        InvokeCallbackGuarded(&DrawCubeNow);
    }
}

} // namespace

std::uint32_t SpawnGameObject(const Vertex3D* vertices, std::uint32_t vertex_count,
                               const std::uint32_t* indices, std::uint32_t index_count,
                               void* /*user_data*/) {
    static bool hook_installed = false;
    if (!hook_installed) {
        hook_installed = true;
        void* hook_handle = InstallMidHook("mod-loader", kPerSceneRenderTickOffset, &PerSceneRenderTickMidHook, nullptr);
        if (hook_handle == nullptr) {
            LogLine("mod-loader", "spawn_3d_object: failed to install per-scene render tick hook");
            return 0;
        }
        LogLine("mod-loader", "spawn_3d_object: per-scene render tick hook installed (sea::BasicScene::"
                               "vfunction3_for_ChainScene @ 0x0040440D) - cube will draw every frame from now on, "
                               "reusing the active scene's camera, identity world transform");

        void* scene_manager_hook =
            InstallMidHook("mod-loader", kSceneManagerDispatchLoopOffset, &SceneManagerDispatchLoopMidHook, nullptr);
        if (scene_manager_hook == nullptr) {
            LogLine("mod-loader", "spawn_3d_object: failed to install SceneManager::vfunction3 diagnostic hook");
        } else {
            LogLine("mod-loader", "spawn_3d_object: SceneManager::vfunction3 diagnostic hook installed (counter-only, "
                                   "no logging inside the hook)");
            HANDLE monitor_thread = CreateThread(nullptr, 0, &MonitorSceneManagerDispatchCountThread, nullptr, 0, nullptr);
            if (monitor_thread != nullptr) {
                CloseHandle(monitor_thread);
            }
        }
    }

    g_pending_vertices = vertices;
    g_pending_vertex_count = vertex_count;
    g_pending_indices = indices;
    g_pending_index_count = index_count;

    return g_next_handle++;
}
