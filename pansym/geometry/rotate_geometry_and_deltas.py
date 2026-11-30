"""rotate_geometry_and_deltas (FUN_0043aa85) — readable translation of
Pansym98.exe code at 0x43aa85.

Native address range: 0x43aa85 .. 0x43b8a1 (exclusive end), 3612 addresses,
58 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0043aa85(void)  [cdecl]
Callers:           0x427070.
Callees:           FUN_00449050 (0x449050, forrtl read entry, pending —
                   read_list_item);
                   FUN_004495b0 (0x4495b0, pending — read_list_value);
                   FUN_0043f28c (0x43f28c, polished: compose_three_axis_rotation).
Constants:         double@0x47ab50 = 0.0, double@0x47ab10 = 1e-5,
                   float@0x47abe8 = 57.29999923706055 (180/pi, prior bank).
Translation notes:
- The iostat cell ioc is modelled as a one-element list; the
  `local_44 = (double)((ulonglong)local_44 & 0xffffffff00000000)`
  lines are the low-dword clears (ioc[0] = 0).
- FUN_004495b0 arg3 cells hold the target address: modelled as
  _Pair8(lo=address, hi=0) per the FUN_00427070 convention.
- The CONCAT44(*(undefined4 *)((int)puVar3 + N+4), *(undefined4 *)(puVar3
  + k)) groups are plain double reads of element k (the two dwords of the
  same cell); translated as network_geometry[cursor + k].
- The record loop applies compose_three_axis_rotation to 4 field triples
  per record: (0, 0x1f3c, 0x3e78), (1999, 0x270b, 0x4647), (0xf9e, 0x2eda,
  0x4e16), (0x176d, 0x36a9, 0x55e5) for network_geometry; analogous
  triples for the rotation_block_a / rotation_block_b blocks.
- Delta loop: the first compose_three_axis_rotation call rotates the
  (pair1, pair2, pair3) dword pairs (old values); the second rotates the
  summed (local_14, local_1c, local_24).  The stores are the differences
  local_14 - pair1 etc.  Modelled with one-element lists per pair (the
  helper's 8-byte stores update the whole pair; the CONCAT44 read-back is
  the list's double).
- The accumulated-delta cursor starts at element first_row of
  accumulated_delta_rows and advances +0xb4 elements per step (three
  field planes at [0], [0xa8c], [0x1518]).
- ffree(...) lines are dead x87 bookkeeping; float10 modelled as binary64;
  fcos/fsin per math.cos/math.sin.
- The pending forrtl callees are imported under their legacy names so the
  real modules shadow the stubs once polished (cross-stream convention).
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0043aa85.py`` to
``pansym/geometry/rotate_geometry_and_deltas.py`` (deep-refactor step 21,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043aa85.py``
is now a module-alias transition shim resolving to this
module object."""

import math
from typing import Dict, List
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050  # native 0x449050 (pending idx 125)
except ImportError:                        # read_list_item once polished
    def FUN_00449050(*args):
        raise NotImplementedError("FUN_00449050 (0x449050) is a pending export")
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0  # native 0x4495b0 (pending idx 126)
except ImportError:                        # read_list_value once polished
    def FUN_004495b0(*args):
        raise NotImplementedError("FUN_004495b0 (0x4495b0) is a pending export")
try:
    from pansym.geometry.compose_three_axis_rotation import FUN_0043f28c  # native 0x43f28c (polished:
except ImportError:                        # compose_three_axis_rotation)
    FUN_0043f28c = None


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F64:
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0) -> None:
        self.value = float(value)


class _I32:
    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _i32(value)


class _Pair8:
    """8-byte cell: two dwords (lo, hi) with a double view (forrtl
    descriptor convention from FUN_00427070)."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0) -> None:
        self.lo = _i32(lo)
        self.hi = _i32(hi)


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells: Dict[int, float] = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells: Dict[int, int] = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


C_ZERO = 0.0                 # double @ 0x47ab50
C_1EM5 = 1e-05               # double @ 0x47ab10
C_57_3 = 57.29999923706055   # float  @ 0x47abe8 (180/pi)

panel_count = _SI32(0x26C58E0)         # @ 0x26c58e0 (arena-backed: shared native cell)
aux_counter_be4 = _SI32(0x26C5BE4)  # @ 0x26c5be4 (arena-backed: shared native cell)
dispatch_flag_table = _SI32(0x26C5C80)  # @ 0x26c5c80 (arena-backed: shared native cell)
group_size_table = _SI32(0x24E2E00)    # @ 0x24e2e00 (arena-backed: shared native cell)
aux_counter_df0 = _SI32(0x26C5DF0)    # @ 0x26c5df0 (arena-backed: shared 0x26c5d block)

chord_divisor_cell = _SF64(0x600A10)    # @ 0x600a10 (arena-backed: shared native cell)
chord_divisor_cell_b = _SF64(0x600A08)    # @ 0x600a08 (arena-backed: shared native cell)
chord_divisor_cell_c = _SF64(0x600A00)    # @ 0x600a00 (arena-backed: shared native cell)
rotation_offset_x = _SF64(0x6009F8)   # @ 0x6009f8 (arena-backed: shared native cell)
rotation_offset_y = _SF64(0x6009F0)   # @ 0x6009f0 (arena-backed: shared native cell)
rotation_offset_z = _SF64(0x6009E8)   # @ 0x6009e8 (arena-backed: shared native cell)
rotation_angle_deg_x = _SF64(0x6009E0)  # @ 0x6009e0 (arena-backed: shared native cell)
rotation_angle_deg_y = _SF64(0x6009D8)  # @ 0x6009d8 (arena-backed: shared native cell)
rotation_angle_deg_z = _SF64(0x6009D0)  # @ 0x6009d0 (arena-backed: shared native cell)

mach_report_offset = _SF64(0x2673440)   # @ 0x2673440 (arena-backed: shared native cell)
beta_report_offset = _SF64(0x2673448)   # @ 0x2673448 (arena-backed: shared native cell)
alpha_report_offset = _SF64(0x2673450)   # @ 0x2673450 (arena-backed: shared native cell)
axis_vector_x = _SF64(0x676800)       # @ 0x676800 (arena-backed: shared native cell)
axis_vector_y = _SF64(0x676808)       # @ 0x676808 (arena-backed: shared native cell)
axis_vector_z = _SF64(0x676810)       # @ 0x676810 (arena-backed: shared native cell)
moment_ref_a = _SF64(0x26C5D58)        # @ 0x26c5d58 (arena-backed: shared 0x26c5d block)
moment_ref_b = _SF64(0x26C5D60)        # @ 0x26c5d60 (arena-backed: shared 0x26c5d block)
moment_ref_c = _SF64(0x26C5D68)        # @ 0x26c5d68 (arena-backed: shared 0x26c5d block)

network_geometry = _SF64Arr(0x2673900)   # @ 0x2673900 (12-field records) (arena-backed: shared native array)
rotation_block_a = _SF64Arr(0x1DC3C20)   # @ 0x1dc3c20 (arena-backed: shared native array)
rotation_block_b = _SF64Arr(0x1DC61A0)   # @ 0x1dc61a0 (arena-backed: shared native array)
zero_fill_rows_a = _SF64Arr(0x66C140)   # @ 0x66c140 (arena-backed: shared native array)
accumulated_delta_rows = _SF64Arr(0x65C9B8)  # @ 0x65c9b8 (arena-backed: shared native array)
row_flag_table = _SI32Arr(0x66D220)       # @ 0x66d220 (arena-backed: shared native array)
row_record_counts_b = _SI32Arr(0x24E41B4)  # @ 0x24e41b4 (arena-backed: shared native array)

# format-descriptor / string globals: address-only opaque cells
FMT_47AB60 = object()   # @ 0x47ab60
FMT_483378 = object()   # @ 0x483378
FMT_47ABF8 = object()   # @ 0x47abf8
FMT_483364 = object()   # @ 0x483364
FMT_47ABF0 = object()   # @ 0x47abf0


class _LocalCell(list):
    """One-element list modelling an undefined8 local (callee may write
    through the passed pointer)."""

    __slots__ = ()

    def __init__(self, v: float = 0.0) -> None:
        super().__init__([float(v)])


class _CellV(list):
    """One-element list view over an _F64 global (live get/set)."""

    __slots__ = ("cell",)

    def __init__(self, cell: _F64) -> None:
        self.cell = cell

    def __getitem__(self, i: int) -> float:
        return self.cell.value

    def __setitem__(self, i: int, v: float) -> None:
        self.cell.value = float(v)


def rotate_geometry_and_deltas() -> None:
    """Read the rotation inputs (forrtl list reads), clamp near-zero
    shifts, precompute the nine sin/cos stage factors, then rotate the
    geometry record blocks and the accumulated delta rows in place."""
    ioc: List[int] = [0]                    # local_44 iostat cell
    FUN_00449050(ioc, 0x21, 0x784FF00, FMT_47AB60, 0, FMT_483378)
    ioc[0] = 0                              # low-dword clear
    FUN_00449050(ioc, 0x21, 0x784FF00, FMT_47ABF8,
                 _Pair8(lo=0x600A10, hi=0), FMT_483364)
    FUN_004495b0(ioc, FMT_47ABF8, _Pair8(lo=0x600A08, hi=0))
    FUN_004495b0(ioc, FMT_47ABF8, _Pair8(lo=0x600A00, hi=0))
    FUN_004495b0(ioc, FMT_47ABF8, _Pair8(lo=0x6009F8, hi=0))
    FUN_004495b0(ioc, FMT_47ABF8, _Pair8(lo=0x6009F0, hi=0))
    FUN_004495b0(ioc, FMT_47ABF8, _Pair8(lo=0x6009E8, hi=0))
    FUN_004495b0(ioc, FMT_47ABF8, _Pair8(lo=0x6009E0, hi=0))
    FUN_004495b0(ioc, FMT_47ABF8, _Pair8(lo=0x6009D8, hi=0))
    FUN_004495b0(ioc, FMT_47ABF0, _Pair8(lo=0x6009D0, hi=0))
    mach_report_offset.value = rotation_angle_deg_x.value
    beta_report_offset.value = rotation_angle_deg_y.value
    alpha_report_offset.value = rotation_angle_deg_z.value
    # near-zero clamps (|x| < 1e-5 -> 0.0)
    if not (abs(chord_divisor_cell.value) >= C_1EM5):
        chord_divisor_cell.value = C_ZERO
    if not (abs(chord_divisor_cell_b.value) >= C_1EM5):
        chord_divisor_cell_b.value = C_ZERO
    if not (abs(chord_divisor_cell_c.value) >= C_1EM5):
        chord_divisor_cell_c.value = C_ZERO
    if not (abs(rotation_angle_deg_x.value) >= C_1EM5):
        rotation_angle_deg_x.value = C_ZERO
    if not (abs(rotation_angle_deg_y.value) >= C_1EM5):
        rotation_angle_deg_y.value = C_ZERO
    if not (abs(rotation_angle_deg_z.value) >= C_1EM5):
        rotation_angle_deg_z.value = C_ZERO
    # angle-derived sin/cos locals (native 180/pi constant, not deg2rad)
    fVar5 = rotation_angle_deg_x.value / C_57_3
    # ffree(fVar5) — dead.
    fVar10 = math.cos(fVar5)
    fVar6 = math.sin(fVar5)
    sin_x = _LocalCell(fVar6)
    cos_x = _LocalCell(fVar10)
    fVar10 = math.cos(rotation_angle_deg_y.value / C_57_3)
    fVar5 = math.sin(rotation_angle_deg_y.value / C_57_3)
    sin_y = _LocalCell(fVar5)
    cos_y = _LocalCell(fVar10)
    fVar5 = math.cos(rotation_angle_deg_z.value / C_57_3)
    fVar7 = math.sin(rotation_angle_deg_z.value / C_57_3)
    sin_z = _LocalCell(fVar7)
    cos_z = _LocalCell(fVar5)
    fVar9 = fVar5
    fVar8 = fVar7
    fVar11 = fVar6

    def apply_rotation(lx: _LocalCell, ly: _LocalCell, lz: _LocalCell) -> None:
        FUN_0043f28c(lx, ly, lz,
                     _CellV(chord_divisor_cell), _CellV(chord_divisor_cell_b),
                     _CellV(chord_divisor_cell_c),
                     _CellV(rotation_offset_x), _CellV(rotation_offset_y),
                     _CellV(rotation_offset_z),
                     sin_x, cos_x, sin_y, cos_y, sin_z, cos_z)

    # ---- main record loop over network_geometry -------------------------
    if 0 < panel_count.value:
        cursor = 0                            # network_geometry cursor
        rows_left = panel_count.value
        while True:                           # do-while (0 < rows_left)
            # ffree(fVar6/fVar10/fVar8/fVar9/fVar7/fVar5) — dead.
            cell_a = _LocalCell(network_geometry[cursor])
            cell_b = _LocalCell(network_geometry[cursor + 0x1f3c])
            cell_c = _LocalCell(network_geometry[cursor + 0x3e78])
            apply_rotation(cell_a, cell_b, cell_c)
            network_geometry[cursor] = cell_a[0]
            network_geometry[cursor + 0x1f3c] = cell_b[0]
            cell_a = _LocalCell(network_geometry[cursor + 1999])
            cell_b = _LocalCell(network_geometry[cursor + 0x270b])
            cell_c = _LocalCell(network_geometry[cursor + 0x4647])
            network_geometry[cursor + 0x3e78] = cell_c[0]
            apply_rotation(cell_a, cell_b, cell_c)
            network_geometry[cursor + 1999] = cell_a[0]
            network_geometry[cursor + 0x270b] = cell_b[0]
            cell_a = _LocalCell(network_geometry[cursor + 0xf9e])
            cell_b = _LocalCell(network_geometry[cursor + 0x2eda])
            cell_c = _LocalCell(network_geometry[cursor + 0x4e16])
            network_geometry[cursor + 0x4647] = cell_c[0]
            apply_rotation(cell_a, cell_b, cell_c)
            network_geometry[cursor + 0xf9e] = cell_a[0]
            network_geometry[cursor + 0x2eda] = cell_b[0]
            cell_a = _LocalCell(network_geometry[cursor + 0x176d])
            cell_b = _LocalCell(network_geometry[cursor + 0x36a9])
            cell_c = _LocalCell(network_geometry[cursor + 0x55e5])
            network_geometry[cursor + 0x4e16] = cell_c[0]
            fVar5 = None   # ST0 leftover of the call (dead)
            apply_rotation(cell_a, cell_b, cell_c)
            network_geometry[cursor + 0x176d] = cell_a[0]
            network_geometry[cursor + 0x36a9] = cell_b[0]
            network_geometry[cursor + 0x55e5] = cell_c[0]
            cursor = cursor + 1
            rows_left = rows_left - 1
            fVar7 = None                      # extraout_ST1 (dead)
            if not (0 < rows_left):
                break
    # ---- rotation_block_a ------------------------------------------------
    if aux_counter_be4.value != 0:
        if 0 < aux_counter_be4.value:
            cursor = 0                        # rotation_block_a cursor
            rows_left = aux_counter_be4.value
            while True:                       # do-while (0 < rows_left)
                cell_a = _LocalCell(rotation_block_a[cursor])
                cell_b = _LocalCell(rotation_block_a[cursor + 400])
                cell_c = _LocalCell(rotation_block_a[cursor + 800])
                # ffree sites dead.
                apply_rotation(cell_a, cell_b, cell_c)
                rotation_block_a[cursor] = cell_a[0]
                rotation_block_a[cursor + 400] = cell_b[0]
                rotation_block_a[cursor + 800] = cell_c[0]
                cell_a = _LocalCell(rotation_block_a[cursor + 100])
                cell_b = _LocalCell(rotation_block_a[cursor + 500])
                cell_c = _LocalCell(rotation_block_a[cursor + 900])
                apply_rotation(cell_a, cell_b, cell_c)
                rotation_block_a[cursor + 100] = cell_a[0]
                rotation_block_a[cursor + 500] = cell_b[0]
                rotation_block_a[cursor + 900] = cell_c[0]
                cell_a = _LocalCell(rotation_block_a[cursor + 200])
                cell_b = _LocalCell(rotation_block_a[cursor + 600])
                cell_c = _LocalCell(rotation_block_a[cursor + 1000])
                apply_rotation(cell_a, cell_b, cell_c)
                rotation_block_a[cursor + 200] = cell_a[0]
                rotation_block_a[cursor + 600] = cell_b[0]
                rotation_block_a[cursor + 1000] = cell_c[0]
                cell_a = _LocalCell(rotation_block_a[cursor + 300])
                cell_b = _LocalCell(rotation_block_a[cursor + 700])
                cell_c = _LocalCell(rotation_block_a[cursor + 0x44c])
                fVar5 = None   # ST0 leftover of the call (dead)
                apply_rotation(cell_a, cell_b, cell_c)
                rotation_block_a[cursor + 300] = cell_a[0]
                rotation_block_a[cursor + 700] = cell_b[0]
                rotation_block_a[cursor + 0x44c] = cell_c[0]
                cursor = cursor + 1
                rows_left = rows_left - 1
                fVar7 = None                  # extraout_ST1_00 (dead)
                if not (0 < rows_left):
                    break
        # ---- rotation_block_b ---------------------------------------------
        if 0 < dispatch_flag_table.value:
            cursor = 0                        # rotation_block_b cursor
            rows_left = dispatch_flag_table.value
            while True:                       # do-while (0 < rows_left)
                cell_a = _LocalCell(rotation_block_b[cursor])
                cell_b = _LocalCell(rotation_block_b[cursor + 0x98])
                cell_c = _LocalCell(rotation_block_b[cursor + 0x130])
                # ffree sites dead.
                apply_rotation(cell_a, cell_b, cell_c)
                rotation_block_b[cursor] = cell_a[0]
                rotation_block_b[cursor + 0x98] = cell_b[0]
                rotation_block_b[cursor + 0x130] = cell_c[0]
                cell_a = _LocalCell(rotation_block_b[cursor + 0x26])
                cell_b = _LocalCell(rotation_block_b[cursor + 0xbe])
                cell_c = _LocalCell(rotation_block_b[cursor + 0x156])
                apply_rotation(cell_a, cell_b, cell_c)
                rotation_block_b[cursor + 0x26] = cell_a[0]
                rotation_block_b[cursor + 0xbe] = cell_b[0]
                rotation_block_b[cursor + 0x156] = cell_c[0]
                cell_a = _LocalCell(rotation_block_b[cursor + 0x4c])
                cell_b = _LocalCell(rotation_block_b[cursor + 0xe4])
                cell_c = _LocalCell(rotation_block_b[cursor + 0x17c])
                apply_rotation(cell_a, cell_b, cell_c)
                rotation_block_b[cursor + 0x4c] = cell_a[0]
                rotation_block_b[cursor + 0xe4] = cell_b[0]
                rotation_block_b[cursor + 0x17c] = cell_c[0]
                cell_a = _LocalCell(rotation_block_b[cursor + 0x72])
                cell_b = _LocalCell(rotation_block_b[cursor + 0x10a])
                cell_c = _LocalCell(rotation_block_b[cursor + 0x1a2])
                fVar5 = None   # ST0 leftover of the call (dead)
                apply_rotation(cell_a, cell_b, cell_c)
                rotation_block_b[cursor + 0x72] = cell_a[0]
                rotation_block_b[cursor + 0x10a] = cell_b[0]
                rotation_block_b[cursor + 0x1a2] = cell_c[0]
                cursor = cursor + 1
                rows_left = rows_left - 1
                fVar7 = None                  # extraout_ST1_01 (dead)
                if not (0 < rows_left):
                    break
    # ---- delta loop -------------------------------------------------------
    records_left = group_size_table.value
    first_row = 1
    if 0 < records_left:
        flag_cursor = 0                   # row_flag_table cursor
        out_cursor = 0                    # zero_fill_rows_a cursor
        count_cursor = 0                  # row_record_counts_b cursor
        while True:                       # do-while (0 < records_left)
            if row_flag_table[flag_cursor] != 0:
                cell_x = _LocalCell(zero_fill_rows_a[out_cursor])
                cell_y = _LocalCell(zero_fill_rows_a[out_cursor + 0xb4])
                cell_z = _LocalCell(zero_fill_rows_a[out_cursor + 0x168])
                rows_here = row_record_counts_b[count_cursor] - 1
                if 0 < rows_here:
                    delta_cursor = first_row   # accumulated_delta_rows cursor
                    while True:                # do-while (0 < rows_here)
                        sum_x = cell_x[0] + accumulated_delta_rows[delta_cursor]
                        # pair1 = lo dword of cell_x; pair2/pair3 likewise.
                        pair1 = _LocalCell(cell_x[0])
                        pair2 = _LocalCell(cell_y[0])
                        pair3 = _LocalCell(cell_z[0])
                        sum_y = cell_y[0] + accumulated_delta_rows[delta_cursor + 0xa8c]
                        sum_z = cell_z[0] + accumulated_delta_rows[delta_cursor + 0x1518]
                        local_14 = _LocalCell(sum_x)
                        cell_x[0] = sum_x
                        local_1c = _LocalCell(sum_y)
                        cell_y[0] = sum_y
                        local_24 = _LocalCell(sum_z)
                        cell_z[0] = sum_z
                        # ffree sites dead.
                        apply_rotation(pair1, pair2, pair3)
                        fVar5 = None   # ST0 leftover of the call (dead)
                        apply_rotation(local_14, local_1c, local_24)
                        accumulated_delta_rows[delta_cursor] = local_14[0] - pair1[0]
                        accumulated_delta_rows[delta_cursor + 0xa8c] = local_1c[0] - pair2[0]
                        accumulated_delta_rows[delta_cursor + 0x1518] = local_24[0] - pair3[0]
                        delta_cursor = delta_cursor + 0xb4
                        rows_here = rows_here - 1
                        fVar7 = None          # extraout_ST1_02 (dead)
                        if not (0 < rows_here):
                            break
            first_row = first_row + 1
            flag_cursor = flag_cursor + 1
            out_cursor = out_cursor + 1
            count_cursor = count_cursor + 1
            records_left = records_left - 1
            if not (0 < records_left):
                break
    # ---- axis block -------------------------------------------------------
    if aux_counter_df0.value != 0:
        cell_a = _LocalCell(axis_vector_x.value)
        cell_b = _LocalCell(axis_vector_y.value)
        cell_c = _LocalCell(axis_vector_z.value)
        # ffree sites dead.
        apply_rotation(cell_a, cell_b, cell_c)
        axis_vector_x.value = cell_a[0]
        axis_vector_y.value = cell_b[0]
        axis_vector_z.value = cell_c[0]
        cell_a = _LocalCell(moment_ref_a.value)
        cell_b = _LocalCell(moment_ref_b.value)
        cell_c = _LocalCell(moment_ref_c.value)
        fVar5 = None                      # ST0 leftover of the call (dead)
        apply_rotation(cell_a, cell_b, cell_c)
        moment_ref_a.value = cell_a[0]
        moment_ref_b.value = cell_b[0]
        moment_ref_c.value = cell_c[0]
        fVar7 = None                          # extraout_ST1_03 (dead)
    # ffree tail — dead.
    return


FUN_0043aa85 = rotate_geometry_and_deltas  # legacy alias
