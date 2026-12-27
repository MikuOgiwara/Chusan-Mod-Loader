// ModAPI-facing RTTI gateway - the actual scanner lives in
// recipe-engine/rtti.cpp; this just caches its index for the running
// chusanApp.exe. See ModAPI::resolve_class_vtable / get_module_base.
#pragma once

#include <cstdint>

std::uintptr_t ResolveClassVtable(const char* class_name);
std::uintptr_t GetGameModuleBase();
