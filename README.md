# SDHD Mod Loader

`mod_loader.dll` loads mods into SDHD (`chusanApp.exe`). It finds the places it
needs in the game by itself, at each new version, so mods do not contain
addresses.

Made for SDHD 2.55, 2.50 and 2.47.

**Just want to play?** The loader comes with its mods in the pack of
[Chusan-Mods](https://github.com/MikuOgiwara/Chusan-Mods/releases).

| repository | |
|---|---|
| [Chusan-Mods](https://github.com/MikuOgiwara/Chusan-Mods) | the mods, their documentation, the pack |
| **Chusan-Mod-Loader** (here) | the loader |
| [Chusan-SDK](https://github.com/MikuOgiwara/Chusan-SDK) | write your own mods |

## How it works

1. `inject_x86` loads `mod_loader.dll` with the game.
2. The loader finds the functions it needs with **recipes**: byte patterns and
   class names, listed in [`recipe-engine/recipes.json`](recipe-engine/recipes.json)
   and built into the DLL. The result is kept in
   `mods\mod_loader_recipes.cache` for the next start.
3. It hooks these functions and loads every DLL of the `mods\` folder.
4. Each mod gets `ModAPI`: events (frame, end of a track, network, files),
   hooks, patches, settings and log. A mod that crashes in a callback is
   turned off, and the game goes on.

What it does not recognise stays off, and the log says so.

## Build

You need Visual Studio 2022 with "Desktop development with C++" (CMake 3.27 or
later) and an internet connection: CMake downloads safetyhook and zlib. The
game is 32-bit, so `-A Win32` is required.

```
git clone --recursive https://github.com/MikuOgiwara/Chusan-Mod-Loader.git
cd Chusan-Mod-Loader
cmake -S mod-loader -B build -A Win32
cmake --build build --config Release
```

`--recursive` also downloads the SDK, in `sdk\`. GitHub's "Download ZIP" does
not contain it. If you already cloned without it, run
`git submodule update --init`.

The result is `build\Release\mod_loader.dll`.

## Install

1. Copy `mod_loader.dll` into the game's `bin\` folder, next to
   `chusanApp.exe`.
2. In `start.bat`, add `-k mod_loader.dll` to the line that starts the game:

   ```
   inject_x86 -d -k chusanhook_x86.dll -k mod_loader.dll chusanApp.exe
   ```

3. Put the mods in `bin\mods\`.

## Settings

In `bin\mods\modLoaderConfig.ini`, shared by the loader and the mods:

| section | key | default | |
|---|---|---|---|
| `[logging]` | `mod_loader_log` | 1 | write the log |
| `[logging]` | `latest_log` | 0 | `1` = one `mods\latest.log`, recreated at each start; `0` = `mods\mod_loader.log`, the previous one is kept as `mod_loader.prev.log` |
| `[mods]` | `<file>.dll` | 1 | `0` = do not load this mod |

After a crash, the log has `[CRASH]` lines and there may be a
`mods\crash-<date>.dmp`. Do not post that file in public: it is a piece of the
game's memory and can contain account data.

## What is in this repository

| path | |
|---|---|
| `mod-loader/src/` | the loader; `dllmain.cpp` is the core |
| `mod-loader/include/modapi.h` | the functions given to the mods |
| `mod-loader/test/` | tests that run without the game |
| `mod-loader/packaging/` | the `package` target: one folder per game version, in `dist/` |
| `recipe-engine/` | finds the places in the game, and the list of recipes |
| `sdk/` | [Chusan-SDK](https://github.com/MikuOgiwara/Chusan-SDK) (submodule) |

To write a mod, start with the SDK.

## Known limits

- `spawn_3d_object` is an old experiment: nothing appears. Draw in `on_frame`.
- `on_network_sent` only works on 2.47.

## Third-party code

[safetyhook](https://github.com/cursey/safetyhook),
[zlib](https://github.com/madler/zlib),
[nlohmann/json](https://github.com/nlohmann/json) and `ppp.h` from
[single_header](https://github.com/moonshadow565/single_header), each under its
own license.

## Disclaimer

Unofficial, not affiliated with or endorsed by SEGA. No game file is included.
Provided as is, without warranty of any kind; use it at your own risk and make
sure your use complies with the terms of the game and the law that applies to
you.
