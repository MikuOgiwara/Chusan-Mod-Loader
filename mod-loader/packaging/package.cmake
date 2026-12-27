# Builds one dist/chusan-modloader-<version>/ folder per supported game
# version. Invoked by the `package` target in mod-loader/CMakeLists.txt:
#   cmake -D DLL_PATH=... -D REPO_ROOT=... -D DIST_DIR=... -P package.cmake

foreach(required_var DLL_PATH REPO_ROOT DIST_DIR)
    if(NOT DEFINED ${required_var} OR "${${required_var}}" STREQUAL "")
        message(FATAL_ERROR "package.cmake: -D${required_var}=... is required")
    endif()
endforeach()

if(NOT EXISTS "${DLL_PATH}")
    message(FATAL_ERROR "package.cmake: mod_loader.dll not found at ${DLL_PATH} (build Release first)")
endif()

include("${CMAKE_CURRENT_LIST_DIR}/packaged_versions.cmake")

string(TIMESTAMP BUILD_DATE "%Y-%m-%d")

# Clean rebuild of dist/ on every run.
file(REMOVE_RECURSE "${DIST_DIR}")
file(MAKE_DIRECTORY "${DIST_DIR}")

foreach(entry IN LISTS PACKAGED_VERSIONS)
    string(REPLACE "|" ";" fields "${entry}")
    list(GET fields 0 GAME_VERSION)
    list(GET fields 1 TIMESTAMP_HEX)

    set(pack_dir "${DIST_DIR}/chusan-modloader-${GAME_VERSION}")
    message(STATUS "Packaging ${pack_dir}")

    file(MAKE_DIRECTORY "${pack_dir}/mods")
    file(COPY "${DLL_PATH}" DESTINATION "${pack_dir}")
    configure_file("${CMAKE_CURRENT_LIST_DIR}/README-pack.md.in" "${pack_dir}/README.md" @ONLY)
    file(WRITE "${pack_dir}/VERSION.txt"
        "game_version=${GAME_VERSION}\nexpected_timedatestamp=${TIMESTAMP_HEX}\nloader_build_date=${BUILD_DATE}\n")
    file(WRITE "${pack_dir}/mods/README.txt" "put mod DLLs here\n")
endforeach()
