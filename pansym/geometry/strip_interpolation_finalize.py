"""strip_interpolation_finalize (FUN_0043f58f) — readable translation of
Pansym98.exe code at 0x43f58f.

Native address range: 0x43f58f .. 0x43fa51 (exclusive end), 1218 addresses,
26 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0043f58f(void)  [cdecl]
Callers:           0x427070.
Callees:           quad_panel_normal_engine (0x4338c5, polished);
                   guarded_linear_interpolate (0x4346ae, polished —
                   interpolation helper).

Semantics:
  Final per-network strip interpolation + summary.  For the network
  selected by network_index_cell (0x26c5dcc):
    1. Early exit when group_dispatch_table[record] == 3.
    2. Copies the twelve geometry_plane_00 fields of the network's rows
       into running_element_index (0x24ea9d8, +0x961/+0x12c1/... field
       offsets, 0x1f3c/0x3e78/... source strides).
    3. Zero-fills four fields ([0],[600],[0x4b0],[0x708]) of the
       record_family_05 view (0x24ef4e0).
    4. Interpolation pass over record_family_09 (0x24f3fe0) using
       guarded_linear_interpolate (six by-reference 8-byte cells) with a
       1e-5 span guard; writes interpolated values back through the pair
       cells.
    5. Final panel loop: reloads 12 fields of packed_records_p1
       (0x24ebca0) into the engine input block, runs the panel normal
       engine, accumulates |cross| (0x65c3f0) into total_norm.
    6. Summary stores: summary_q (0x26c5d50) from the first/last strip
       difference with the mode/threshold-gated formula selection, and
       summary_total (0x26c5d40) = total_norm * C_47AB38 when
       C_47AC20 <= total_norm.

Constants:         double@0x47ab50/54 = 0.0 (dword pair), double@0x47ab10
                   = 1e-5 (prior bank).  0x47ab78, 0x47ab38, 0x47ac20 =
                   UNRESOLVED runtime doubles (0x47ab38 has conflicting
                   prior-stream bankings — see FUN_0043eea6 header; left
                   as named globals).
Translation notes (preserved verbatim from the raw translation):
- Line 43 (raw) early-exit: *(int *)(0x24e33a0 + iVar6*4) == 3 -> straight
  to the function tail (LAB_0043fa3e).
- First copy loop: puVar3 is an undefined4* (dword cursor) over
  0x24ea9d8; offsets are dword units (+2 dwords = +1 double element).
  puVar7 = geometry_plane_00[row_first_index_table[dcc]] advances +1
  element per record.
- Zero-fill loop: 4 zero double fields per record ([0],[600],[0x4b0],
  [0x708]) of record_family_05, unrolled x4 + scalar tail, gated 3 < n.
- Transform loop: puVar7 = &0x24f3fe0 + iVar6 (ELEMENT offset) is the
  +iVar6 partner of pdVar5 = element k of record_family_09.  The six
  guarded_linear_interpolate args are pointers to 8-byte cells:
  (record_family_09[k-0x12c0], local_24=0.0, record_family_09[k+iVar6-0x12c0],
  record_family_09[k+iVar6], local_14=0.0 pair, out 0x600368) — modelled
  with one-element lists per the call convention ([p1], [p2], ...).
- The local_14/uStack_10 pair: local_14 = dword@0x47ab50, uStack_10 =
  dword@0x47ab54, so CONCAT44(uStack_10, local_14) = double@0x47ab50 =
  0.0; the callee may write through &local_14 — modelled as a live
  _PairCell-style one-element list whose element 0 is the low dword of
  the 0.0 pair (the callee writes doubles, so the list holds the double
  and the CONCAT44 read-back takes the low dword bits; dVar1 is 0.0
  whenever the callee does not touch *param_5).
- The 1e-5 interpolation guard: FABS(|in_ST2 - in_ST1|) compared with
  FCOMP [0x47ab10] + FNSTSW idiom (Ghidra renders the strict <).
- Final panel loop reads 12 fields of packed_records_p1 into the 0x65c3xx
  block (engine input block; same native addresses as the callee module),
  accumulates local_24 += normal_projection_norm (0x65c3f0).
- _DAT_026c5d50 / _DAT_026c5d40 outputs; the fVar8 selection between the
  two formulas follows Ghidra's rendering of the AND-gated branch.
- ffree(...) lines are dead x87 bookkeeping.
- float10 modelled as binary64.


Moved from the flat ``port_sync/FUN_0043f58f.py`` to
``pansym/geometry/strip_interpolation_finalize.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043f58f.py``
is now a module-alias transition shim resolving to this
module object."""

import struct
from typing import Dict, List
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.geometry.quad_panel_normal_engine import quad_panel_normal_engine as _normal_engine
    from pansym.geometry.quad_panel_normal_engine import FUN_004338c5  # legacy alias of the same
except ImportError:
    def FUN_004338c5(*args):
        raise NotImplementedError("FUN_004338c5 (0x4338c5) pending export")
try:
    from pansym.geometry.interpolation import guarded_linear_interpolate as _interp
    from pansym.geometry.interpolation import FUN_004346ae  # legacy alias of the same
except ImportError:
    def FUN_004346ae(*args):
        raise NotImplementedError("FUN_004346ae (0x4346ae) pending export")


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


class _PairCell:
    """8-byte cell passed by reference; [0] get/set the double; the low
    dword view (.lo) models CONCAT44 reads of the pair."""

    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    @property
    def lo(self) -> int:
        return _i32(struct.unpack("<I", struct.pack("<d", self.value)[0:4])[0])

    def __getitem__(self, idx: int) -> float:
        assert idx == 0
        return self.value

    def __setitem__(self, idx: int, v: float):
        assert idx == 0
        self.value = float(v)


C_ZERO = 0.0                 # double @ 0x47ab50 (hi dword 0x47ab54)
C_1EM5 = 1e-05               # double @ 0x47ab10
C_47AB78 = _F64(2.0)         # double @ 0x47ab78 (image value, was UNRESOLVED)
C_47AB38 = _F64(0.5)         # double @ 0x47ab38 (UNRESOLVED — see header)
C_47AC20 = _F64(0.0)         # double @ 0x47ac20 (UNRESOLVED)

network_index_cell = _SI32(0x26C5DCC)  # @ 0x26c5dcc (arena-backed: shared 0x26c5d block)
mode_cell = _SI32(0x26C5DC0)           # @ 0x26c5dc0 (arena-backed: shared 0x26c5d block)
interp_out_cell = _SF64(0x600368)     # @ 0x600368 (guarded_linear_interpolate out) (arena-backed: shared native cell)
summary_q = _SF64(0x26C5D50)           # @ 0x26c5d50 (arena-backed: shared 0x26c5d block)
summary_total = _SF64(0x26C5D40)       # @ 0x26c5d40 (arena-backed: shared 0x26c5d block)

row_record_start_table = _SI32Arr(0x26C5B48)  # @ 0x26c5b48 (arena-backed: shared native array)
group_dispatch_table = _SI32Arr(0x24E33A0)  # @ 0x24e33a0 (arena-backed: shared native array)
row_total_points_table = _SI32Arr(0x26C5980)  # @ 0x26c5980 (arena-backed: shared native array)
row_first_index_table = _SI32Arr(0x26C58E8)  # @ 0x26c58e8 (arena-backed: shared native array)
group_size_table = _SI32Arr(0x24E2E00)  # @ 0x24e2e00 (arena-backed: shared native array)

running_element_index = _SF64Arr(0x24EA9D8)  # @ 0x24ea9d8 (copy target) (arena-backed: shared native array)
geometry_plane_00 = _SF64Arr(0x26738F8)  # @ 0x26738f8 (copy source) (arena-backed: shared native array)
record_family_05 = _SF64Arr(0x24EF4E0)   # @ 0x24ef4e0 (zero-fill target) (arena-backed: shared native array)
record_family_09 = _SF64Arr(0x24F3FE0)   # @ 0x24f3fe0 (transform table) (arena-backed: shared native array)
packed_records_p1 = _SF64Arr(0x24EBCA0)  # @ 0x24ebca0 (final panel source) (arena-backed: shared native array)
record_family_10 = _SF64Arr(0x24F52A0)   # @ 0x24f52a0 (arena-backed: shared native array)

# quad_panel_normal_engine input block (same native addresses as the
# callee module's declarations; callers/tests may inject shared cells).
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
normal_projection_norm = _SF64(0x65C3F0)  # @ 0x65c3f0 (arena-backed: shared native cell)



def _fdiv(a: float, b: float) -> float:
    """x87 FDIV semantics: division never traps.  x/0 -> signed INF
    (0/0 or INF/INF -> NaN), matching the native FPU flag-only behavior."""
    import math as _m
    a = float(a); b = float(b)
    if b != 0.0:
        return a / b
    if a != a or b != b:
        return float('nan')
    if a == 0.0:
        return float('nan')
    neg = (_m.copysign(1.0, a) < 0.0) != (_m.copysign(1.0, b) < 0.0)
    return -float('inf') if neg else float('inf')

from pansym import trace as _trace

_DEBUG_SHAR = None  # set to a list to capture per-panel area contributions
_DEBUG_SHAR_ENV = _trace.path("PANSYM_SHAR_DEBUG")


def strip_interpolation_finalize() -> None:
    """Native 0x43f58f..0x43fa50.  See module docstring for semantics."""
    dcc = network_index_cell.value
    global _DEBUG_SHAR
    if _DEBUG_SHAR_ENV and _DEBUG_SHAR is None:
        _DEBUG_SHAR = []
    record = row_record_start_table[dcc]
    if group_dispatch_table[record] == 3:
        return                       # goto LAB_0043fa3e (tail)
    row_span = (row_total_points_table[dcc]
                - row_first_index_table[dcc]) + 1
    copied = 0                       # local_c (record count actually copied)
    if 0 < row_span:
        dst_i = 1                    # running_element_index cursor (elements;
                                     # native dword cursor +2/iter)
        src_i = row_first_index_table[dcc]  # geometry_plane_00 cursor
        while True:                  # do-while (0 < row_span)
            running_element_index[dst_i] = geometry_plane_00[src_i]
            copied = copied + 1
            # Native dst offsets are relative to element 0 of the
            # 0x24ea9d8 array (the loop's edx starts AT the base; store 1
            # explicitly skips the header with [edx+8]).  dst_i is the
            # 1-based element cursor (== edx element + 1), so all offsets
            # except store 1's must be one less than the raw byte-derived
            # constants, else every field lands one column to the right.
            running_element_index[dst_i + 0x960] = \
                geometry_plane_00[src_i + 0x1f3c]
            running_element_index[dst_i + 0x12c0] = \
                geometry_plane_00[src_i + 0x3e78]
            running_element_index[dst_i + 0x258] = \
                geometry_plane_00[src_i + 1999]
            running_element_index[dst_i + 0xbb8] = \
                geometry_plane_00[src_i + 0x270b]
            running_element_index[dst_i + 0x1518] = \
                geometry_plane_00[src_i + 0x4647]
            running_element_index[dst_i + 0x4b0] = \
                geometry_plane_00[src_i + 0xf9e]
            running_element_index[dst_i + 0xe10] = \
                geometry_plane_00[src_i + 0x2eda]
            running_element_index[dst_i + 0x1770] = \
                geometry_plane_00[src_i + 0x4e16]
            running_element_index[dst_i + 0x708] = \
                geometry_plane_00[src_i + 0x176d]
            running_element_index[dst_i + 0x1068] = \
                geometry_plane_00[src_i + 0x36a9]
            running_element_index[dst_i + 0x19c8] = \
                geometry_plane_00[src_i + 0x55e5]
            dst_i = dst_i + 1
            src_i = src_i + 1
            row_span = row_span - 1
            if not (0 < row_span):
                break
    record = group_size_table[record]
    has_records = 1 if copied < 1 else 0     # local_1c (0 when records exist)
    if has_records == 0:
        zero_span = copied
        zero_tail = 0                # record_family_05 cursor (tail)
        zero_unroll = 0              # record_family_05 cursor (unroll)
        if 3 < copied:
            while True:              # unrolled x4
                zero_span = zero_span - 4
                record_family_05[zero_unroll] = C_ZERO
                zero_tail = zero_unroll + 4
                record_family_05[zero_unroll + 600] = C_ZERO
                record_family_05[zero_unroll + 0x4b0] = C_ZERO
                record_family_05[zero_unroll + 0x708] = C_ZERO
                record_family_05[zero_unroll + 1] = C_ZERO
                record_family_05[zero_unroll + 0x259] = C_ZERO
                record_family_05[zero_unroll + 0x4b1] = C_ZERO
                record_family_05[zero_unroll + 0x709] = C_ZERO
                record_family_05[zero_unroll + 2] = C_ZERO
                record_family_05[zero_unroll + 0x25a] = C_ZERO
                record_family_05[zero_unroll + 0x4b2] = C_ZERO
                record_family_05[zero_unroll + 0x70a] = C_ZERO
                record_family_05[zero_unroll + 3] = C_ZERO
                record_family_05[zero_unroll + 0x25b] = C_ZERO
                record_family_05[zero_unroll + 0x4b3] = C_ZERO
                record_family_05[zero_unroll + 0x70b] = C_ZERO
                zero_unroll = zero_tail
                if not (3 < zero_span):
                    break
            if zero_span >= 1:
                while True:          # scalar tail
                    zero_span = zero_span - 1
                    record_family_05[zero_tail] = C_ZERO
                    record_family_05[zero_tail + 600] = C_ZERO
                    record_family_05[zero_tail + 0x4b0] = C_ZERO
                    record_family_05[zero_tail + 0x708] = C_ZERO
                    zero_tail = zero_tail + 1
                    if not (0 < zero_span):
                        break
        else:
            while True:              # scalar tail only
                zero_span = zero_span - 1
                record_family_05[zero_tail] = C_ZERO
                record_family_05[zero_tail + 600] = C_ZERO
                record_family_05[zero_tail + 0x4b0] = C_ZERO
                record_family_05[zero_tail + 0x708] = C_ZERO
                zero_tail = zero_tail + 1
                if not (0 < zero_span):
                    break
    # ---- LAB_0043f7c5: interpolation loop ------------------------------
    # `record` (local_18) is preserved for the summary store below.
    pairs = record                 # iVar6 loop mirror
    if 0 < pairs:
        partner_i = pairs          # record_family_09 partner cursor (puVar7)
        elem_i = 0                 # record_family_09 cursor (pdVar5)
        while True:                # do-while (0 < pairs)
            # ffree(in_ST1); ffree(in_ST0) — dead.
            lo_pair = _PairCell(C_ZERO)   # (0x47ab50, 0x47ab54) pair
            zero_val = C_ZERO             # local_24
            hi_val = record_family_09[partner_i]          # local_2c
            lo_dst = record_family_09[elem_i - 0x12c0]    # local_34
            lo_src = record_family_09[partner_i - 0x12c0]  # local_3c
            p6 = [interp_out_cell.value]  # live out-cell for arg 6
            FUN_004346ae([lo_dst], [zero_val],
                         [lo_src], [hi_val],
                         lo_pair, p6)
            interp_out_cell.value = p6[0]
            dVar1 = lo_pair.value         # CONCAT44(uStack_10, local_14)
            in_ST0 = dVar1
            record_family_09[elem_i] = dVar1
            record_family_09[elem_i - 0x12c0] = interp_out_cell.value
            in_ST1 = record_family_09[elem_i + 0x4b0]
            in_ST2 = record_family_09[partner_i + 0x4b0]
            interp_out_cell.value = record_family_09[elem_i - 0xe10]
            in_ST3 = interp_out_cell.value
            in_ST4 = record_family_09[partner_i - 0xe10]
            if C_1EM5 < abs(in_ST2 - in_ST1):
                in_ST5 = in_ST0 - in_ST1
                in_ST4 = (in_ST4 - in_ST3) * in_ST5
                interp_out_cell.value = _fdiv(in_ST4, (in_ST2 - in_ST1)) + in_ST3
            pairs = pairs - 1
            partner_i = partner_i + 1
            record_family_09[elem_i + 0x4b0] = dVar1
            record_family_09[elem_i - 0xe10] = interp_out_cell.value
            elem_i = elem_i + 1
            if not (0 < pairs):
                break
    # ---- final panel loop ----------------------------------------------
    total_norm = C_ZERO            # local_24
    if has_records == 0:
        src_i = 0                  # packed_records_p1 cursor
        panel_rows = copied        # iVar6 loop mirror
        while True:                # do-while (0 < panel_rows)
            corner1_x.value = packed_records_p1[src_i]
            corner2_x.value = packed_records_p1[src_i - 600]
            corner3_x.value = packed_records_p1[src_i + 0x4b0]
            corner4_x.value = packed_records_p1[src_i + 600]
            corner1_z.value = packed_records_p1[src_i + 0x12c0]
            corner2_z.value = packed_records_p1[src_i + 0x1068]
            corner3_z.value = packed_records_p1[src_i + 6000]
            corner4_z.value = packed_records_p1[src_i + 0x1518]
            corner1_y.value = packed_records_p1[src_i + 0x960]
            corner2_y.value = packed_records_p1[src_i + 0x708]
            corner3_y.value = packed_records_p1[src_i + 0xe10]
            corner4_y.value = packed_records_p1[src_i + 3000]
            # ffree(in_ST5..in_ST0) — dead.
            FUN_004338c5()
            if _DEBUG_SHAR is not None:
                _DEBUG_SHAR.append((src_i, normal_projection_norm.value,
                                    corner1_x.value, corner2_x.value,
                                    corner3_x.value, corner4_x.value,
                                    corner1_y.value, corner4_y.value,
                                    corner1_z.value))
            src_i = src_i + 1
            panel_rows = panel_rows - 1
            total_norm = total_norm + normal_projection_norm.value
            if not (0 < panel_rows):
                break
    # ---- summary stores -------------------------------------------------
    in_ST0 = ((record_family_10[copied - record] - record_family_09[0])
              * C_47AB78.value)
    if mode_cell.value < 1:
        in_ST0 = in_ST0 * C_47AB38.value
    fVar8 = _fdiv((in_ST0 * C_47AB78.value * in_ST0), total_norm)
    if mode_cell.value == 1 and C_47AC20.value <= total_norm:
        fVar8 = _fdiv((in_ST0 * in_ST0), total_norm)
    summary_q.value = fVar8
    if C_47AC20.value <= total_norm:
        summary_total.value = total_norm * C_47AB38.value
    if _DEBUG_SHAR is not None:
        import json as _json
        with open(_DEBUG_SHAR_ENV, "a") as _fh:
            _fh.write(_json.dumps({"dcc": dcc, "record": record,
                                   "copied": copied,
                                   "total_norm": total_norm,
                                   "panels": _DEBUG_SHAR}) + "\n")
        if _DEBUG_SHAR_ENV.endswith(".jsonl"):
            import struct as _struct
            from pansym.native.arena import image_arena
            _a = image_arena()
            _rows = {}
            for _r in range(-1, 11):
                _row = []
                for _c in range(120):
                    _off = (0x24EBCA0 + (_r * 600 + _c) * 8) & 0xFFFFFFFF
                    _b = bytes(_a.get((_off + k) & 0xFFFFFFFF, 0) & 0xFF
                               for k in range(8))
                    _row.append(_struct.unpack("<d", _b)[0])
                _rows[_r] = _row
            with open(_DEBUG_SHAR_ENV + ".table", "w") as _tf:
                _json.dump(_rows, _tf)
            # geometry_plane_00 (0x26738f8): 12 fields at element stride 1999
            _gp = {}
            for _k in range(12):
                _row = []
                for _c in range(120):
                    _off = (0x26738F8 + (_k * 1999 + _c) * 8) & 0xFFFFFFFF
                    _b = bytes(_a.get((_off + k2) & 0xFFFFFFFF, 0) & 0xFF
                               for k2 in range(8))
                    _row.append(_struct.unpack("<d", _b)[0])
                _gp[_k] = _row
            with open(_DEBUG_SHAR_ENV + ".gp", "w") as _gf:
                _json.dump(_gp, _gf)
        _DEBUG_SHAR = None
    # ffree(in_ST5..in_ST0) — dead (LAB_0043fa3e tail).
    return


FUN_0043f58f = strip_interpolation_finalize  # legacy alias
