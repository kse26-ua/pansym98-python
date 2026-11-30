"""table_lookup_distance_scale (FUN_004214c2) — readable translation of
Pansym98.exe code at 0x4214c2.

Native address range: 0x4214c2 .. 0x42155e (exclusive end), 156 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004214c2(float *param_1, float *param_2)
                   [stdcall, RET 0x10: callee cleans the two 4-byte args]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x4 (alignment only);
                   no stack locals are consumed.
Semantics:         table lookup plus distance-based linear rescale. Runs
                   sorted_table_lookup_interpolate on the x/y element rows to
                   fill lookup_out_cell, then computes the squared distance
                   from (boundary_left, aux_boundary_a) in data space,
                   takes its sqrt (scaled by 1/boundary_span) and linearly
                   rescales it between delta_left and delta_right into
                   *out_cell.
Globals touched (native address in comments; registry names reused):
  lookup_out_cell @ 0x48b890      interpolation output cell (new name)
  boundary_left @ 0x6784e0        data-space x reference (registry)
  aux_boundary_a @ 0x6784e8       data-space y reference (registry)
  delta_left @ 0x6784f0           rescale lower bound (registry)
  delta_right @ 0x6784f4          rescale upper bound (registry)
  boundary_span @ 0x6784f8        distance normaliser (registry)
  element_work_count @ 0xd88ee0   table count cell (registry)
  element_value_row @ 0xd88f20    x table (registry)
  element_aux_row @ 0xd890b0      y table (registry)
Calls:             sorted_table_lookup_interpolate (0x421876, this batch);
                   sqrt_wait_stub (0x44c058, polished).
Callers:           none recorded in index.json for this body; called from
                   FUN_0041c703 / FUN_0041ef0e.

Translation notes (preserved verbatim from the raw translation):
- FUN_00421876(&0xd88f20, &0xd890b0, &0xd88ee0, param_1, &0x48b890)
  performs the table lookup/interpolation into 0x48b890.
- The x87 dead-value prologue (Ghidra's four ffree() calls) actually
  feeds sqrt_wait_stub: the stack chain computes
      ssq = (0x48b890 - 0x6784e8)^2 + (*param_1 - 0x6784e0)^2
  and ST0 = ssq at the CALL (verified by register-rename trace of
  FLD/FST/FSTP ST1..ST4, 0x4214e0-0x4214ff).  fVar2 is therefore
  sqrt_wait_stub(ssq) (a distance), scaled by 1/0x6784f8.
- *param_2 = (0x6784f4 - 0x6784f0) * fVar2 + 0x6784f0 (linear rescale).
- x87 float10 modelled as Python float (binary64).


Moved from the flat ``port_sync/FUN_004214c2.py`` to
``pansym/viscous/table_lookup_distance_scale.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004214c2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.crtmath import sqrt_wait_stub   # native 0x44c058 (polished)
from pansym.viscous.sorted_table_lookup_interpolate import FUN_00421876     # native 0x421876 (this batch)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F32:
    """One float32 slot; models a dword global or stack/param cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


class _I32:
    """One signed 32-bit slot; models an int32 cell."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32Arr:
    """Sparse float32 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


# Globals at their native addresses.
lookup_out_cell = _F32()            # @ 0x48b890 (FUN_00421876 out cell)
boundary_left = _F32()              # @ 0x6784e0
aux_boundary_a = _F32()             # @ 0x6784e8
delta_left = _F32()                 # @ 0x6784f0
delta_right = _F32()                # @ 0x6784f4
boundary_span = _F32()              # @ 0x6784f8
element_work_count = _SI32(0xD88EE0)         # @ 0xd88ee0 (count cell) (arena-backed: shared native cell)
element_value_row = _SF32Arr(0xD88F20)   # @ 0xd88f20 x-table (arena-backed: shared native array)
element_aux_row = _SF32Arr(0xD890B0)       # @ 0xd890b0 y-table (arena-backed: shared native array)


def table_lookup_distance_scale(
    query_cell: _F32,
    out_cell: _F32,
) -> None:
    """Mirror of 0x4214c2..0x42155c.

    query_cell/out_cell: _F32-like cells (native float* single-slot access).
    """
    # 0x4214c8-0x4214db: FUN_00421876(&0xd88f20, &0xd890b0, &0xd88ee0,
    #                                  param_1, &0x48b890)
    FUN_00421876(element_value_row, element_aux_row, element_work_count,
                 query_cell, lookup_out_cell)

    # 0x4214e0-0x4214ff: x87 chain computing
    #   ssq = (0x48b890 - 0x6784e8)^2 + (*param_1 - 0x6784e0)^2
    # (Ghidra renders the intermediates as ffree() calls; see header note)
    dy = lookup_out_cell.value - aux_boundary_a.value
    dx = query_cell.value - boundary_left.value
    ssq = dy * dy + dx * dx

    # 0x42150a: CALL FUN_0044c058 (ST0 = ssq)
    distance = sqrt_wait_stub(ssq)
    # 0x42150c: FDIV [0x6784f8]  -> distance = distance / 0x6784f8
    distance = distance / boundary_span.value

    # 0x421513-0x421522: *param_2 = (0x6784f4 - 0x6784f0)*distance +
    #                    0x6784f0
    out_cell.value = ((delta_right.value - delta_left.value) * distance
                      + delta_left.value)
    # 0x421522-0x42155a: epilogue; RET 0x10
    return


FUN_004214c2 = table_lookup_distance_scale  # legacy alias for callers
