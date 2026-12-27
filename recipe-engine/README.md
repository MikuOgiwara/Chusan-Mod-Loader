# recipe-engine

Address-resolution library used by `mod-loader`.
This is the piece that makes the whole project survive game updates: **no
game address is ever hardcoded** — everything is found at runtime (or
validated offline) from byte-signature **recipes**.

## Concepts

- **Recipe** (`recipe.h`): a named way to find one game location. Kinds:
  - `anchor_rtti` — resolve a class by its RTTI name (vtable → methods →
    instances). Preferred kind: works for anything with a name in the
    binary (6 083 classes), no curation needed.
  - `code`/`global` — classic AOB byte patterns with `??` wildcards,
    optionally followed by pointer-chase steps (`FollowPointers` semantics:
    `current = [current] + offset` per step).
  - `serialize` — derive struct field offsets from a boost-serialization
    function's code (the ground-truth layout extractor).
- **Catalog** (`recipes.json`): the curated recipe list, one entry per
  feature the loader/mods need. Maintained by hand.
- **Resolution** (`engine.cpp`): runs recipes against a PE32 binary
  (offline) or a live process (runtime, via the loader). Cross-checks:
  a recipe that matches more than once is rejected (the false-positive
  failure mode that killed V1).

## Several shapes, one name

- Recipes with the same name are tried in order, the first that resolves wins.
  A function changed by a new version = one more recipe with the same name.
- `"unique": true` on `find_code`: several matches is a failure. Without it the
  steps that follow pick one.
- `call_target`: the function called at target+delta, thunks followed.
- `exports`: more names from the same steps; `""` = known to be absent, gives 0.

`mod-loader` embeds the catalog at build time, resolves it at game boot and
exposes the results through `ModAPI` (`scan_pattern`, `resolve_class_vtable`, …).

## Files

- `engine.{h,cpp}` — resolution engine (offline PE + runtime modes)
- `recipe.{h,cpp}`, `recipes.json` — recipe model + catalog
- `pattern_scan.{h,cpp}` — AOB scanning (unique-match enforcement)
- `rtti.{h,cpp}` — RTTI name → vtable/method/instance resolution
- `image.{h,cpp}` — PE32 parsing (sections, imports, image base)
- `vendor/` — bundled deps

See `sdk/docs/RECIPES.md` for the recipe format reference.
