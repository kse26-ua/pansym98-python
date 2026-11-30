"""panel_normal_recompute_loop (FUN_0043eea6) — readable translation of
Pansym98.exe code at 0x43eea6.

Native address range: 0x43eea6 .. 0x43f28c (exclusive end), 998 addresses,
19 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0043eea6(void)  [cdecl]
Callers:           0x427070.
Callees:           quad_panel_normal_engine (0x4338c5, polished);
                   sqrt_wait_stub (0x44c058, polished — WAIT stub taking
                   the x87 ST0 argument positionally).

Semantics:
  Per-group panel recomputation.  For each of the DAT_026c5da0 groups:
    - first nest: for every row of panel_corner_table (0x265d958), reload
      the 12 corner coordinates into the engine input block, call
      quad_panel_normal_engine, and write the three centroid components
      back into the table;
    - second nest (gated on group_row_counts[k-3] != 0): for every row of
      corner_source (0x25d5048) reload the 12 corners, run the engine,
      store the six outputs into normal_output (0x25f4640), then form the
      three half-difference components d1..d3 = (opposite-corner sums
      difference) * C_47AB38, normalize (d1, d2) via 1/sqrt(d1^2+d2^2)
      (x87_sqrt ST0 idiom) and write the two cross terms and
      |cross| normalizer, accumulating normal_projection_norm into
      group_area_accum (0x2607fd0).

Constants:         double@0x47ab50 = 0.0, double@0x47ab40 = 1.0,
                   double@0x47ab38 = UNRESOLVED (prior streams disagree:
                   FUN_00427070 banked 0.5 as the double@0x47ab38; the
                   FUN_0042b357 header lists 0.0010000000474974513 —
                   likely a float/double view split of the same bytes;
                   left as a named runtime constant).
Translation notes (preserved verbatim from the raw translation):
- puVar5 byte-offset groups are all on the one physical table at
  0x265d958; offsets converted to elements (8 bytes each).  puVar5 =
  0x265d958 + local_20 (bytes) + local_24*8; local_20 starts 0x960 and
  += 0x960 per outer iteration; local_24 accumulates across the whole
  iVar7 loop (NOT reset per group).
- Second nest: pdVar9 = 0x25d4598 + local_10 bytes (local_10 starts
  0xab0, += 0xab0); puVar6 = 0x25f3cd0 + local_14 bytes (local_14 starts
  0x980, += 0x980).  Modelled as element cursors into corner_source
  @ 0x25d5048 and normal_output @ 0x25f4640 respectively (bases advance
  0x156 / 0x130 elements per outer iteration).
- sqrt_wait_stub's ST0 argument (verified idiom at all 3 sites,
  FUN_0042b357 header): the squared sum d1^2 + d2^2 (this is the only
  call site in this function — passed explicitly here).
- The engine result block (0x65c360..0x65c388) is read back into the
  +0xfd28/+0x11948/+0x13568 stores and the cross-product block;
  declared module-locally (self-contained convention; the engine
  module declares the same native addresses; callers/tests may inject
  shared cells into either namespace).
- ffree(...) lines are dead x87 bookkeeping.
- float10 modelled as binary64.


Moved from the flat ``port_sync/FUN_0043eea6.py`` to
``pansym/geometry/panel_normal_recompute_loop.py`` (deep-refactor step 22,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043eea6.py``
is now a module-alias transition shim resolving to this
module object."""
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.geometry.quad_panel_normal_engine import quad_panel_normal_engine as _normal_engine
    from pansym.geometry.quad_panel_normal_engine import FUN_004338c5  # legacy alias of the same
except ImportError:
    def FUN_004338c5(*args):
        raise NotImplementedError("FUN_004338c5 (0x4338c5) pending export")
try:
    from pansym.native.crtmath import sqrt_wait_stub as _x87_sqrt
    from pansym.native.crtmath import FUN_0044c058  # legacy alias of the same
except ImportError:
    def FUN_0044c058(*args):
        raise NotImplementedError("FUN_0044c058 (0x44c058) pending export")


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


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
class _I32:
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float):
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int):
        self.cells[_i32(idx)] = _i32(v)


C_ZERO = 0.0             # double @ 0x47ab50
C_ONE = 1.0              # double @ 0x47ab40
C_47AB38 = _F64(0.5)     # double @ 0x47ab38 (UNRESOLVED — see header)

group_count_cell = _SI32(0x26C5DA0)    # @ 0x26c5da0 (arena-backed: shared 0x26c5d block)

# quad_panel_normal_engine result / working block (same native addresses
# as the callee module's declarations).
panel_centroid_x = _SF64(0x65C360)    # @ 0x65c360 (arena-backed: shared native cell)
panel_centroid_y = _SF64(0x65C368)    # @ 0x65c368 (arena-backed: shared native cell)
panel_centroid_z = _SF64(0x65C370)    # @ 0x65c370 (arena-backed: shared native cell)
panel_normal_x = _SF64(0x65C378)      # @ 0x65c378 (arena-backed: shared native cell)
panel_normal_y = _SF64(0x65C380)      # @ 0x65c380 (arena-backed: shared native cell)
panel_normal_z = _SF64(0x65C388)      # @ 0x65c388 (arena-backed: shared native cell)
normal_projection_norm = _SF64(0x65C3F0)  # @ 0x65c3f0 (arena-backed: shared native cell)
diag_vector1_norm = _SF64(0x65C3F8)   # @ 0x65c3f8 (arena-backed: shared native cell)
corner1_x = _SF64(0x65C390)           # @ 0x65c390 (arena-backed: shared native cell)
corner2_x = _SF64(0x65C398)           # @ 0x65c398 (arena-backed: shared native cell)
corner3_x = _SF64(0x65C3A0)           # @ 0x65c3a0 (arena-backed: shared native cell)
corner4_x = _SF64(0x65C3A8)           # @ 0x65c3a8 (arena-backed: shared native cell)
corner1_y = _SF64(0x65C3B0)           # @ 0x65c3b0 (arena-backed: shared native cell)
corner2_y = _SF64(0x65C3B8)           # @ 0x65c3b8 (arena-backed: shared native cell)
corner3_y = _SF64(0x65C3C0)           # @ 0x65c3c0 (arena-backed: shared native cell)
corner4_y = _SF64(0x65C3C8)           # @ 0x65c3c8 (arena-backed: shared native cell)
corner1_z = _SF64(0x65C3D0)           # @ 0x65c3d0 (arena-backed: shared native cell)
corner2_z = _SF64(0x65C3D8)           # @ 0x65c3d8 (arena-backed: shared native cell)
corner3_z = _SF64(0x65C3E0)           # @ 0x65c3e0 (arena-backed: shared native cell)
corner4_z = _SF64(0x65C3E8)           # @ 0x65c3e8 (arena-backed: shared native cell)

panel_corner_table = _SF64Arr(0x265D958)  # @ 0x265d958 (first nest) (arena-backed: shared native array)
corner_source = _SF64Arr(0x25D5048)  # @ 0x25d5048 (pdVar9 base: (arena-backed: shared native array)
                                          # 0x25d4598+0xab0)
normal_output = _SF64Arr(0x25F4640)  # @ 0x25f4640 (puVar6 base: (arena-backed: shared native array)
                                          # 0x25f3cd0+0x980)
group_area_accum = _SF64Arr(0x2607FD0)  # @ 0x2607fd0 (accum, stride 1) (arena-backed: shared native array)
group_row_counts = _SI32Arr(0x265382C)  # @ 0x265382c (dword group: (arena-backed: shared native array)
                                          # [k]=row count, [k+3], [k-3], [k+6])


def panel_normal_recompute_loop() -> None:
    """Native 0x43eea6..0x43f28b.  See module docstring for semantics."""
    groups_left = group_count_cell.value
    if 0 < groups_left:
        src_off_ab0 = 0xab0          # second-nest source byte offset
        accum_i = 0                  # group_area_accum cursor (element)
        dst_off_980 = 0x980          # second-nest dst byte offset
        counts_i = 0                 # group_row_counts cursor (dword element)
        tbl_off_960 = 0x960          # first-nest byte offset
        while True:                  # do-while (0 < groups_left)
            row_i = 0                # row cursor (accumulates across the
                                     # whole row-count loop, NOT per group)
            group_area_accum[accum_i] = C_ZERO
            rows_left = group_row_counts[counts_i]
            while 0 < rows_left:     # for-loop (rows_left = count...)
                rows_left = rows_left - 1
                row_cols = group_row_counts[counts_i + 3]
                if 0 < row_cols:
                    # panel_corner_table element = (0x960 + tbl_off_960)/8
                    # + row_i
                    corner_i = _i32((tbl_off_960 >> 3) + row_i)
                    while True:      # do-while (0 < row_cols)
                        corner1_x.value = panel_corner_table[corner_i + 1]
                        row_i = row_i + 1
                        corner2_x.value = panel_corner_table[corner_i - 0xa8b]
                        corner3_x.value = panel_corner_table[corner_i + 0x1519]
                        corner4_x.value = panel_corner_table[corner_i + 0xa8d]
                        corner1_y.value = panel_corner_table[corner_i + 0x385]
                        corner2_y.value = panel_corner_table[corner_i - 0x707]
                        corner3_y.value = panel_corner_table[corner_i + 0x189d]
                        corner4_y.value = panel_corner_table[corner_i + 0xe11]
                        corner1_z.value = panel_corner_table[corner_i + 0x709]
                        corner2_z.value = panel_corner_table[corner_i - 0x383]
                        corner3_z.value = panel_corner_table[corner_i + 0x1c21]
                        corner4_z.value = panel_corner_table[corner_i + 0x1195]
                        # ffree(in_ST2/in_ST1/in_ST0) — dead.
                        FUN_004338c5()
                        panel_corner_table[corner_i + 0x1fa5] = \
                            panel_centroid_x.value
                        panel_corner_table[corner_i + 0x2329] = \
                            panel_centroid_y.value
                        panel_corner_table[corner_i + 0x26ad] = \
                            panel_centroid_z.value
                        corner_i = corner_i + 1
                        row_cols = row_cols - 1
                        if not (0 < row_cols):
                            break
                # for-loop tail: rows_left + -1 (done at top)
            if group_row_counts[counts_i - 3] != 0:
                nest_rows = group_row_counts[counts_i]
                if 0 < nest_rows:
                    src_i = 0        # corner_source cursor (elements)
                    dst_i = 0        # normal_output cursor (elements)
                    while True:      # do-while (0 < nest_rows)
                        # inner-loop advance: next_src = src + 8 elems,
                        # next_dst = dst + 9 elems (BYTE offsets 0x40/0x48
                        # in the native = 8/9 elements).
                        next_src = src_i + 8
                        next_dst = dst_i + 9
                        pairs_left = group_row_counts[counts_i + 6] - 1
                        if 0 < pairs_left:
                            src_elem = src_i     # corner_source cursor
                            out_elem = dst_i     # normal_output cursor
                            while True:          # do-while (0 < pairs_left)
                                corner1_x.value = corner_source[src_elem]
                                corner2_x.value = corner_source[src_elem - 9]
                                corner3_x.value = corner_source[src_elem + 1]
                                corner4_x.value = corner_source[src_elem - 8]
                                corner1_y.value = corner_source[src_elem + 0x402]
                                corner2_y.value = corner_source[src_elem + 0x3f9]
                                corner3_y.value = corner_source[src_elem + 0x403]
                                corner4_y.value = corner_source[src_elem + 0x3fa]
                                corner1_z.value = corner_source[src_elem + 0x804]
                                corner2_z.value = corner_source[src_elem + 0x7fb]
                                corner3_z.value = corner_source[src_elem + 0x805]
                                corner4_z.value = corner_source[src_elem + 0x7fc]
                                # ffree(in_ST2/in_ST1/in_ST0) — dead.
                                FUN_004338c5()
                                normal_output[out_elem] = \
                                    panel_centroid_x.value
                                normal_output[out_elem + 0xab0] = \
                                    panel_normal_x.value
                                normal_output[out_elem + 0x390] = \
                                    panel_centroid_y.value
                                normal_output[out_elem + 0xe40] = \
                                    panel_normal_y.value
                                normal_output[out_elem + 0x720] = \
                                    panel_centroid_z.value
                                normal_output[out_elem + 0x11d0] = \
                                    panel_normal_z.value
                                d1 = ((corner1_x.value + corner3_x.value)
                                      - corner2_x.value
                                      - corner4_x.value) * C_47AB38.value
                                d2 = ((corner1_y.value + corner3_y.value)
                                      - corner2_y.value
                                      - corner4_y.value) * C_47AB38.value
                                d3 = ((corner1_z.value + corner3_z.value)
                                      - corner2_z.value
                                      - corner4_z.value) * C_47AB38.value
                                # sqrt_wait_stub's ST0 arg is the squared
                                # sum (verified idiom):
                                norm = _x87_sqrt(d1 * d1 + d2 * d2)
                                norm = C_ONE / norm
                                src_elem = src_elem + 1
                                in_ST1 = d1 * norm
                                in_ST2 = d2 * norm
                                normal_output[out_elem + 0x18f0] = (
                                    in_ST1 * panel_normal_z.value
                                    - d3 * norm * panel_normal_x.value)
                                in_ST0 = in_ST1 * panel_normal_y.value
                                normal_output[out_elem + 0x1560] = (
                                    panel_normal_x.value * in_ST2 - in_ST0)
                                normal_output[out_elem + 0x23a0] = \
                                    normal_projection_norm.value
                                out_elem = out_elem + 1
                                pairs_left = pairs_left - 1
                                group_area_accum[accum_i] = (
                                    normal_projection_norm.value
                                    + group_area_accum[accum_i])
                                if not (0 < pairs_left):
                                    break
                        nest_rows = nest_rows - 1
                        src_i = next_src
                        dst_i = next_dst
                        if not (0 < nest_rows):
                            break
            src_off_ab0 = src_off_ab0 + 0xab0
            dst_off_980 = dst_off_980 + 0x980
            accum_i = accum_i + 1
            counts_i = counts_i + 1
            tbl_off_960 = tbl_off_960 + 0x960
            groups_left = groups_left - 1
            if not (0 < groups_left):
                break
    # ffree(in_ST2/in_ST1/in_ST0) — dead.
    return


FUN_0043eea6 = panel_normal_recompute_loop  # legacy alias
