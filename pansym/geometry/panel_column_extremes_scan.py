"""panel_column_extremes_scan (FUN_00441498) — readable translation of
Pansym98.exe code at 0x441498.

Native address range: 0x441498 .. 0x441531 (exclusive end), 153 addresses,
10 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00441498()  [unknown; body shows
                   void FUN_00441498(double *param_1, double *param_2)]
Callers:           0x427070.
Callees:           -.

Semantics:
  Column-extremes scan over the panel array.  Returns through
  param_1[0] the running maximum over two geometry_plane_00 columns
  (elements 3999+r and 3999+r+1999) and through param_2[0] the running
  maximum over the third column (3999+r+35982), seeded from
  initial_max (0x2673900) and 0.0 respectively; finally adds
  additive_scale (0x26c5d48) * C_47ABC8 to *param_1.

Constants:         double@0x47ab50 = 0.0, double@0x47abc8 (UNRESOLVED
                   runtime value).
Translation notes (preserved verbatim from the raw translation):
- VERIFIED MATCH: the scan gates use FCOMP cand vs [param]; AND AH,0x5;
  JNP skip-store, i.e. the store executes iff *param_1 <= candidate
  (ordered, or unordered) -- exactly Ghidra's rendering.
- The scan table base 0x267b5f0 is geometry_plane_00-relative: elem
  offset (0x267b5f0 - 0x26738f8) / 8 = 3999; the three scanned columns
  sit at {3999+r, 3999+r+1999, 399+r+35982} there.  Modelled as a view
  of the shared geometry_plane_00 sparse array (callers/tests may
  inject a shared array into this module's namespace under the name
  geometry_plane_00).
- UNRESOLVED: value of _DAT_0047abc8 (0x47abc8, runtime .data double).


Moved from the flat ``port_sync/FUN_00441498.py`` to
``pansym/geometry/panel_column_extremes_scan.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00441498.py``
is now a module-alias transition shim resolving to this
module object."""
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float):
        self.cells[idx] = float(v)


class _I32:
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = value

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _ArenaF64Cell:
    """Mutable float64 out-cell backed by the image arena at a native
    address (models the native ``*param`` write to that address when the
    caller passes a raw pointer instead of a cell list)."""
    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr & 0xFFFFFFFF

    def __getitem__(self, i):
        if i != 0:
            raise IndexError(i)
        import struct as _st
        from pansym.native.arena import image_arena
        a = image_arena()
        b = bytes(a.get((self.addr + k) & 0xFFFFFFFF, 0) & 0xFF
                  for k in range(8))
        return _st.unpack("<d", b)[0]

    def __setitem__(self, i, v):
        if i != 0:
            raise IndexError(i)
        import struct as _st
        from pansym.native.arena import image_arena
        a = image_arena()
        for k, bb in enumerate(_st.pack("<d", float(v))):
            a[(self.addr + k) & 0xFFFFFFFF] = bb


# Shared-region convention (per FUN_0043a944/FUN_0042f99e): the panel
# array and the panel-count dword live in several sibling modules at the
# same native addresses; callers/tests inject the shared objects into
# this module's namespace when cross-function consistency is exercised.
geometry_plane_00 = _SF64Arr(0x26738F8)  # @ 0x26738f8 (scan base (arena-backed: shared native array)
                                 # 0x267b5f0 = element 3999 of this array)
panel_count_cell = _SI32(0x26C58E0)        # @ 0x26c58e0 (panel count) (arena-backed: shared native cell)

C_ZERO = 0.0              # double @ 0x47ab50
C_47ABC8 = _F64(0.0)      # double @ 0x47abc8 (UNRESOLVED runtime value)
initial_max = _SF64(0x2673900)      # @ 0x2673900 (initial max candidate) (arena-backed: shared native cell)
additive_scale = _SF64(0x26C5D48)   # @ 0x26c5d48 (additive scale) (arena-backed: shared 0x26c5d block)


def panel_column_extremes_scan(param_1, param_2) -> None:
    """Native 0x441498..0x441530.  See module docstring for semantics."""
    if isinstance(param_1, int):
        param_1 = _ArenaF64Cell(param_1)
    if isinstance(param_2, int):
        param_2 = _ArenaF64Cell(param_2)
    panel_count = panel_count_cell.value
    param_1[0] = initial_max.value
    param_2[0] = C_ZERO
    if 0 < panel_count:
        for r in range(panel_count):
            b = 3999 + r                     # &DAT_0267b5f0 cursor (+1/row)
            if param_1[0] <= geometry_plane_00[b]:
                param_1[0] = geometry_plane_00[b]
            if param_1[0] <= geometry_plane_00[b + 1999]:
                param_1[0] = geometry_plane_00[b + 1999]
            if param_2[0] <= geometry_plane_00[b + 35982]:
                param_2[0] = geometry_plane_00[b + 35982]
    # 0x441519: *param_1 += 0x26c5d48 * 0x47abc8
    param_1[0] = additive_scale.value * C_47ABC8.value + param_1[0]
    return


FUN_00441498 = panel_column_extremes_scan  # legacy alias
