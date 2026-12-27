#pragma once

// Source of on_screen_entered / on_track_started on every build: the game's own
// state machines, followed with the SDK's scene.h. No address table.

struct ModAPI;

// Before the mods load: can this build be followed? Places no hook.
bool ScreenEventsAvailable(const ModAPI* api);

// After the mods loaded, so that they still find the original bytes.
// `entered` gets a Screen value (modapi.h).
bool StartScreenEvents(const ModAPI* api, void (*entered)(int screen));
