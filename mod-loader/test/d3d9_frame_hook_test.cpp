// Unit test for PatchVtableEntry (the helper d3d9_frame_hook.cpp uses to
// patch COM vtables in place) against a fake COM object: swap a vtable
// entry, call through the object, verify hook + original both ran, then
// restore and verify the original is back.

#include <windows.h>
#include <d3d9.h>

#include <cstdint>
#include <cstdio>

#include "../src/d3d9_frame_hook.h"

// Stubs for the externs d3d9_frame_hook.cpp expects from dllmain.cpp.
void LogLine(const char*, const char*) {}
void LogLinef(const char*, const char*, ...) {}
static int g_frames = 0;
void DispatchFrame(void*) { g_frames++; }

using FakeMethodFn = long(__stdcall*)(void* self, int value);

static int g_original_calls = 0;
static int g_hook_calls = 0;

long __stdcall FakeOriginal(void*, int value) {
    g_original_calls++;
    return value + 1;
}

long __stdcall FakeOther(void*, int value) {
    return value * 2;
}

static FakeMethodFn g_saved_original = nullptr;

long __stdcall FakeHook(void* self, int value) {
    g_hook_calls++;
    return g_saved_original(self, value) * 10; // call through, like the real Present hook
}

// Fake COM object: first (only) field is the vtable pointer.
static void* g_fake_vtable[3] = {
    reinterpret_cast<void*>(&FakeOther),
    reinterpret_cast<void*>(&FakeOther),
    reinterpret_cast<void*>(&FakeOriginal),
};
static void* g_fake_object[1] = {g_fake_vtable};

// A real D3D9Ex device made the way fullscreen segatools does: each present is one frame,
// whichever of the two calls is used.
static int TestExDevice() {
    InstallD3D9FrameHookDeferred();
    Sleep(1000);
    auto const create = reinterpret_cast<HRESULT(WINAPI*)(UINT, IDirect3D9Ex**)>(
        GetProcAddress(LoadLibraryW(L"d3d9.dll"), "Direct3DCreate9Ex"));
    HWND const window = CreateWindowW(L"STATIC", L"", WS_POPUP, 0, 0, 64, 64, nullptr, nullptr, nullptr, nullptr);
    IDirect3D9Ex* d3d = nullptr;
    IDirect3DDevice9* device = nullptr;
    IDirect3DDevice9Ex* device_ex = nullptr;
    D3DPRESENT_PARAMETERS pp = {};
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.hDeviceWindow = window;
    if (!create || FAILED(create(D3D_SDK_VERSION, &d3d)) ||
        FAILED(d3d->CreateDevice(0, D3DDEVTYPE_HAL, window, D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &device)) ||
        FAILED(device->QueryInterface(__uuidof(IDirect3DDevice9Ex), reinterpret_cast<void**>(&device_ex)))) {
        printf("SKIP: no D3D9Ex device on this machine\n");
        return 0;
    }
    device_ex->PresentEx(nullptr, nullptr, nullptr, nullptr, 0);
    int const after_ex = g_frames;
    device->Present(nullptr, nullptr, nullptr, nullptr);
    if (after_ex != 1 || g_frames != 2) {
        printf("FAIL: frames after PresentEx=%d, then Present=%d, expected 1 and 2\n", after_ex, g_frames);
        return 1;
    }
    printf("PASS: PresentEx and Present each count one frame\n");

    // The mate animation engine's call: every level is locked, filled, released.
    IDirect3DTexture9* texture = nullptr;
    HRESULT hr = device->CreateTexture(2048, 2048, 0, 0, D3DFMT_DXT5, D3DPOOL_MANAGED, &texture, nullptr);
    for (DWORD level = 0; SUCCEEDED(hr) && level < texture->GetLevelCount(); ++level) {
        D3DLOCKED_RECT locked{};
        hr = texture->LockRect(level, &locked, nullptr, 0);
        if (SUCCEEDED(hr)) {
            *static_cast<int*>(locked.pBits) = 1;
            hr = texture->UnlockRect(level);
        }
    }
    if (FAILED(hr) || texture->Release() != 0) {
        printf("FAIL: managed texture on an Ex device (%#lx)\n", hr);
        return 1;
    }
    printf("PASS: managed texture usable on an Ex device\n");
    return 0;
}

int main() {
    int failures = TestExDevice();

    void* original = nullptr;
    if (!PatchVtableEntry(g_fake_vtable, 2, reinterpret_cast<void*>(&FakeHook), &original)) {
        printf("FAIL: PatchVtableEntry returned false (error %lu)\n", GetLastError());
        return 1;
    }
    if (original != reinterpret_cast<void*>(&FakeOriginal)) {
        printf("FAIL: out_original is not FakeOriginal\n");
        failures++;
    } else {
        printf("PASS: original entry captured\n");
    }
    g_saved_original = reinterpret_cast<FakeMethodFn>(original);

    long const via_hook = reinterpret_cast<FakeMethodFn>(g_fake_vtable[2])(g_fake_object, 5);
    if (via_hook != 60 || g_hook_calls != 1 || g_original_calls != 1) {
        printf("FAIL: hooked call wrong (result=%ld hook_calls=%d original_calls=%d, expected 60/1/1)\n",
               via_hook, g_hook_calls, g_original_calls);
        failures++;
    } else {
        printf("PASS: call through patched vtable hit hook, hook called original\n");
    }

    long const untouched = reinterpret_cast<FakeMethodFn>(g_fake_vtable[0])(g_fake_object, 7);
    if (untouched != 14) {
        printf("FAIL: neighboring vtable entry was clobbered (result=%ld, expected 14)\n", untouched);
        failures++;
    } else {
        printf("PASS: neighboring vtable entries untouched\n");
    }

    if (!PatchVtableEntry(g_fake_vtable, 2, original, nullptr) ||
        g_fake_vtable[2] != reinterpret_cast<void*>(&FakeOriginal)) {
        printf("FAIL: restore did not put the original entry back\n");
        failures++;
    } else {
        long const via_restored = reinterpret_cast<FakeMethodFn>(g_fake_vtable[2])(g_fake_object, 5);
        if (via_restored != 6 || g_original_calls != 2 || g_hook_calls != 1) {
            printf("FAIL: restored call wrong (result=%ld, expected 6)\n", via_restored);
            failures++;
        } else {
            printf("PASS: restore put the original back and it runs directly\n");
        }
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All tests PASSED\n");
    return 0;
}
