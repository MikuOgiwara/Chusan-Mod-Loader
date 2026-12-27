cmake_minimum_required(VERSION 3.27)
project(chunithm_mod_loader VERSION 0.1.0 LANGUAGES CXX)

include(FetchContent)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_SYSTEM_PROCESSOR "i386")

set(SAFETYHOOK_FETCH_ZYDIS ON)
FetchContent_Declare(
    safetyhook
    GIT_REPOSITORY "https://github.com/cursey/safetyhook.git"
    GIT_TAG "c3f3f306a0f12d1811c0b713ad2ed2a8ddc6cf55" # v0.6.9
)
set(ZLIB_BUILD_TESTING OFF)
FetchContent_Declare(
    zlib
    GIT_REPOSITORY "https://github.com/madler/zlib.git"
    GIT_TAG "v1.3.1"
)
FetchContent_MakeAvailable(safetyhook zlib)

# Header-only target other mods link against to get modapi.h, without
# pulling in mod_loader.dll itself as a link dependency.
add_library(mod-loader-include INTERFACE)
target_include_directories(mod-loader-include INTERFACE include)

# Shared recipe-resolution engine (also used by dev/tools/sigcheck).
add_library(recipe-engine STATIC
    ../recipe-engine/image.cpp
    ../recipe-engine/recipe.cpp
    ../recipe-engine/engine.cpp
    ../recipe-engine/pattern_scan.cpp
    ../recipe-engine/rtti.cpp)
target_include_directories(recipe-engine PUBLIC ../recipe-engine ../recipe-engine/vendor)

# Embed the recipe set into the DLL: recipe-engine/recipes.json is the single
# source of truth, baked in at configure time. Re-run CMake configure after
# editing the JSON. The JSON is emitted as 4 KB concatenated raw-string chunks:
# a single big literal trips MSVC's C2026 in some build environments.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../recipe-engine/recipes.json" EMBEDDED_RECIPES_JSON)
# Re-run configure when the recipes change, so a plain build never embeds a stale set.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
             "${CMAKE_CURRENT_SOURCE_DIR}/../recipe-engine/recipes.json")
string(LENGTH "${EMBEDDED_RECIPES_JSON}" _json_len)
set(EMBEDDED_RECIPES_CHUNKS "")
set(_pos 0)
while(_pos LESS _json_len)
    string(SUBSTRING "${EMBEDDED_RECIPES_JSON}" ${_pos} 4096 _chunk)
    if(NOT EMBEDDED_RECIPES_CHUNKS STREQUAL "")
        string(APPEND EMBEDDED_RECIPES_CHUNKS "\n")
    endif()
    string(APPEND EMBEDDED_RECIPES_CHUNKS "R\"RECIPESJSON(${_chunk})RECIPESJSON\"")
    math(EXPR _pos "${_pos} + 4096")
endwhile()
configure_file(src/embedded_recipes.h.in "${CMAKE_CURRENT_BINARY_DIR}/embedded_recipes.h")

add_library(${PROJECT_NAME} SHARED src/dllmain.cpp src/calibration.cpp src/crash_guard.cpp src/custom_mid_hooks.cpp src/d3d9_frame_hook.cpp src/spawn_3d_object.cpp src/screen_events.cpp src/resolver.cpp src/rtti.cpp)
target_include_directories(${PROJECT_NAME} PRIVATE vendor "${CMAKE_CURRENT_BINARY_DIR}")
target_include_directories(${PROJECT_NAME} PRIVATE "${zlib_SOURCE_DIR}" "${zlib_BINARY_DIR}")
target_link_libraries(${PROJECT_NAME} PRIVATE mod-loader-include safetyhook ws2_32 zlibstatic recipe-engine)
set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "mod_loader")

add_executable(apply-patch-test test/apply_patch_test.cpp)
add_executable(guarded-invoke-test test/guarded_invoke_test.cpp)

add_executable(custom-mid-hooks-test test/custom_mid_hooks_test.cpp src/custom_mid_hooks.cpp)
target_link_libraries(custom-mid-hooks-test PRIVATE safetyhook)

add_executable(d3d9-frame-hook-test test/d3d9_frame_hook_test.cpp src/d3d9_frame_hook.cpp)
target_link_libraries(d3d9-frame-hook-test PRIVATE safetyhook)

add_executable(resolver-cache-test test/resolver_cache_test.cpp)
target_include_directories(resolver-cache-test PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(resolver-cache-test PRIVATE recipe-engine)

add_executable(crash-guard-test test/crash_guard_test.cpp src/crash_guard.cpp)
target_link_libraries(crash-guard-test PRIVATE safetyhook)

add_executable(perf-test test/perf_test.cpp)
add_executable(pattern-scan-test test/pattern_scan_test.cpp)
target_link_libraries(pattern-scan-test PRIVATE recipe-engine)

add_executable(raw-memory-access-test test/raw_memory_access_test.cpp)

add_executable(load-test test/load_test.cpp)

# Per-version distribution packs under dist/ at the repo root, one
# chusan-modloader-<version>/ folder per game version listed in
# packaging/packaged_versions.cmake. $<TARGET_FILE:...> follows the config
# being built, so building with --config Release packs the Release DLL.
# Build with: cmake --build build --config Release --target package
add_custom_target(package
    COMMAND "${CMAKE_COMMAND}"
        -D "DLL_PATH=$<TARGET_FILE:${PROJECT_NAME}>"
        -D "REPO_ROOT=${CMAKE_CURRENT_SOURCE_DIR}/.."
        -D "DIST_DIR=${CMAKE_CURRENT_SOURCE_DIR}/../dist"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/packaging/package.cmake"
    DEPENDS ${PROJECT_NAME}
    COMMENT "Building per-version distribution packs in dist/"
    VERBATIM)
