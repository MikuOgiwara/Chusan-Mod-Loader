// D3D9 per-frame hook backing ModAPI::on_frame. Version-independent:
// hooks d3d9.dll's Direct3DCreate9/Ex and patches the returned COM
// objects' vtables - never touches game code.

#pragma once

#include <cstdint>

// Spawns the install thread and returns immediately (see the loader-lock
// note in d3d9_frame_hook.cpp). Call from DllMain's DLL_PROCESS_ATTACH.
void InstallD3D9FrameHookDeferred();

// Removes the inline hooks and restores patched vtable entries. Call from
// DllMain's DLL_PROCESS_DETACH.
void ShutdownD3D9FrameHook();

// True only once installation is known to have failed (on_frame refuses
// registration then). False while pending - the normal case during
// ModOnLoad - and once installed.
bool D3D9FrameHookFailed();

// Overwrites vtable[index] with replacement, returning the previous entry
// via out_original. COM vtables live in read-only DLL data, so the page
// is temporarily made writable. Kept d3d9-free so the test exe can
// exercise it against a fake COM object.
bool PatchVtableEntry(void** vtable, std::uint32_t index, void* replacement, void** out_original);
