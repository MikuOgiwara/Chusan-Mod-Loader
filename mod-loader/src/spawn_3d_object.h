#pragma once

#include <cstdint>

#include "modapi.h"

// Implementation of ModAPI::spawn_3d_object - see modapi.h for the
// full contract. Declared separately from dllmain.cpp so the D3D9
// draw logic stays in its own focused file rather than growing
// dllmain.cpp further.
std::uint32_t SpawnGameObject(const Vertex3D* vertices, std::uint32_t vertex_count,
                               const std::uint32_t* indices, std::uint32_t index_count,
                               void* user_data);
