"""smooth_row_records (FUN_004352b7) — readable translation of
Pansym98.exe code at 0x4352b7.

Native address range: 0x4352b7 .. 0x435e68 (exclusive end), 2993
addresses, 32 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004352b7(void)  [cdecl]
Callers:           0x427070.
Callees:           none.
Constants:         double@0x47ab38 = 0.5 (C_HALF; smoothing halving weight).
Globals:           int@0xd69c00 (row_kind_table, read per row),
                   int@0x26c58ec (row_base_table; +0x26 = point span,
                   +0x98 = the 0x24e2e00 index), int@0x24e2e00
                   (group_size_table), int@0x26c58e8 (segment_total_count),
                   double@0x26738f8 (geometry_plane_00 row records),
                   double@0x2506bd8 (packed_record_scratch),
                   double@0x2507e98 (smoothing_scratch).

Semantics: for every row of kind 2, copy the row's records from
geometry_plane_00 into packed_record_scratch, then — unless the record
count divides evenly by the group size — run (count/group - 1)
smoothing passes that accumulate each group into smoothing_scratch with
weight 0.001, copy the smoothed groups back over the tail records, and
finally write the 12 fields of every record back into the
geometry_plane_00 row.

Translation notes (carried from the raw):
- Record field layouts follow the verified packed-row idiom: 12 fields
  per record at element strides {1,601,1201,1801,2401,3001,3601,4201,
  4801,5401,6001,6601} for the 0x2506bd8/0x2507e98 blocks and the
  0x26738f8-native strides {0,1999,0xf9e,0x176d,0x1f3c,0x270b,0x2eda,
  0x36a9,0x3e78,0x4647,0x4e16,0x55e5} for the source rows.
- The smoothing pass reads the (group_base + m + {1,0x961,0x12c1,0x4b1,
  0xe11,0x1771}) fields of packed_record_scratch and accumulates into
  the (m + {1,0x961,0x12c1,0x4b1,0xe11,0x1771}) fields of
  smoothing_scratch (accum_base accumulates across passes; dest base for
  pass j is j*group_size).
- The copy-back moves smoothing_scratch[j*group_size+m+1+f] into
  packed_record_scratch[group_size*(j+1)+m+1+f] for f in the six field
  offsets.
- The final copy writes the geometry_plane_00 row fields
  {0,0x1f3c,0x3e78,1999,0x270b,0x4647,0xf9e,0x2eda,0x4e16,0x176d,0x36a9,
  0x55e5} (element row_start+m) from the packed_record_scratch fields
  {1,0x961,0x12c1,0x259,0xbb9,0x1519,0x4b1,0xe11,0x1771,0x709,0x1069,
  0x19c9} (element m).
- group_size/count uses native truncating IDIV (modelled _cdiv).
- float10 modelled as binary64.
- UNRESOLVED: none.
"""
# Moved from the flat port_sync/FUN_004352b7.py (deep-refactor step 22).
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _cdiv(a: int, b: int) -> int:
    # C-style truncating integer division (native IDIV).
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


from pansym import trace as _trace
import json as _json
import struct as _struct

# Env-gated binary64 capture of the plane cell 0x2687180 chain
# (native-validated cycle 16: smoothing_scratch[2406] -> phase D ->
# geometry_plane_00 element 10001). Inert unless PANSYM_TRACE_352B is set.
_TRACE_352B = _trace.path("PANSYM_TRACE_352B")


def _bits(x):
    return _struct.unpack("<Q", _struct.pack("<d", float(x)))[0]


def _t352b(ev, **kw):
    if _TRACE_352B:
        print(_json.dumps({"ev": ev, **kw}), flush=True)


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        self.cells[idx] = float(v)


class _I32Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0)

    def __setitem__(self, idx, v):
        self.cells[idx] = int(v)


class _Cell32:
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = int(value)


row_kind_table = _SI32Arr(0xD69C00)       # @ 0xd69c00 (row-kind table) (arena-backed: shared native array)
row_base_table = _SI32Arr(0x26C58EC)       # @ 0x26c58ec (arena-backed: shared native array)
segment_total_count = _SI32(0x26C58E8)     # @ 0x26c58e8 (arena-backed: shared native cell)
group_size_table = _SI32Arr(0x24E2E00)   # @ 0x24e2e00 (count table) (arena-backed: shared native array)
geometry_plane_00 = _SF64Arr(0x26738F8)  # @ 0x26738f8 (row records) (arena-backed: shared native array)
packed_record_scratch = _SF64Arr(0x2506BD8)  # @ 0x2506bd8 (arena-backed: shared native array)
smoothing_scratch = _SF64Arr(0x2507E98)  # @ 0x2507e98 (arena-backed: shared native array)

C_SMOOTH_WEIGHT = 0.5      # double @ 0x47ab38 (image bytes 000000000000e03f; verified
                         # live via frida = 0.5 — prior banks bank this cell as C_HALF)

# dest field strides for the packed_record_scratch/smoothing_scratch
# blocks (12 fields)
D_ST = [1, 601, 1201, 1801, 2401, 3001, 3601, 4201, 4801, 5401, 6001, 6601]
# source strides into the geometry_plane_00 rows for the first copy
S_ST = [0, 1999, 0xf9e, 0x176d, 0x1f3c, 0x270b, 0x2eda, 0x36a9, 0x3e78,
        0x4647, 0x4e16, 0x55e5]
# smoothing / copy-back field offsets (6 groups)
SM_F = [1, 0x961, 0x12c1, 0x4b1, 0xe11, 0x1771]
# final-copy destination strides into geometry_plane_00 and source strides
# into packed_record_scratch (element m + src)
FN_D = [0, 0x1f3c, 0x3e78, 1999, 0x270b, 0x4647, 0xf9e, 0x2eda, 0x4e16,
        0x176d, 0x36a9, 0x55e5]
FN_S = [1, 0x961, 0x12c1, 0x259, 0xbb9, 0x1519, 0x4b1, 0xe11, 0x1771,
        0x709, 0x1069, 0x19c9]


def smooth_row_records() -> None:
    """Smoothing pass over the kind-2 row records (native 0x4352b7..0x435e68)."""
    rows_left = segment_total_count.value
    if 0 < rows_left:
        row = 0
        while True:
            if row_kind_table[row] == 2:
                row_start = row_base_table[row]
                record_count = 0                      # iVar8
                point_span = (row_base_table[row + 0x26] - row_start) + 1
                # ---------------------------------- 0x43547f..0x43561d:
                # copy the row records into packed_record_scratch
                if 0 < point_span:
                    for m in range(point_span):
                        record_count = record_count + 1
                        s = row_start + m
                        for d_off, s_off in zip(D_ST, S_ST):
                            if s + s_off == 0x2711:  # plane elem 10001 = cell 0x2687180
                                _t352b("pha", row=row, m=m, s=s, s_off=s_off,
                                       val=_bits(geometry_plane_00[s + s_off]),
                                       packed_idx=m + d_off)
                            packed_record_scratch[m + d_off] = \
                                geometry_plane_00[s + s_off]
                # ---------------------------------- 0x43561d..0x435975:
                # optional smoothing passes
                group_size = group_size_table[row_base_table[row + 0x98]]
                if _TRACE_352B:
                    _t352b("row", row=row, row_start=row_start,
                           point_span=point_span, record_count=record_count,
                           gs_index=row_base_table[row + 0x98],
                           group_size=group_size,
                           cdiv=_cdiv(record_count, group_size))
                if _cdiv(record_count, group_size) != 1:
                    pass_count = _cdiv(record_count, group_size) + -1
                    accum_base = 0                    # iVar13
                    if 0 < pass_count:
                        for _p in range(pass_count):  # smoothing pass
                            if 0 < group_size:
                                for m in range(group_size):
                                    d = accum_base + m + 1
                                    s = group_size + accum_base + m
                                    for f in SM_F:
                                        if d - 1 + f == 2406 or s + f == 2464:
                                            _t352b("phb", row=row, p=_p, d=d, s=s, f=f,
                                                   v_old=_bits(smoothing_scratch[d - 1 + f]),
                                                   shift=_bits(packed_record_scratch[s + f]),
                                                   row_start=row_start, gs=group_size)
                                        smoothing_scratch[d - 1 + f] = (
                                            smoothing_scratch[d - 1 + f]
                                            + packed_record_scratch[s + f]
                                        ) * C_SMOOTH_WEIGHT
                            accum_base += group_size
                    # ---------------------------------- 0x435975..0x435b2e:
                    # copy the smoothed block back over the tail records
                    if 0 < pass_count:
                        for j in range(pass_count):
                            if 0 < group_size:
                                for m in range(group_size):
                                    d = group_size * (j + 1) + m + 1
                                    s = j * group_size + m + 1
                                    for f in SM_F:
                                        packed_record_scratch[d - 1 + f] = \
                                            smoothing_scratch[s - 1 + f]
                # ---------------------------------- 0x435b2e..0x435e39:
                # write the block back into the geometry_plane_00 row
                if 0 < point_span:
                    for m in range(point_span):
                        s = m
                        d = row_start + m
                        for d_off, s_off in zip(FN_D, FN_S):
                            if d + d_off == 0x2711:  # plane elem 10001 = cell 0x2687180
                                _t352b("phd", row=row, m=m, d=d, d_off=d_off,
                                       s=s, s_off=s_off,
                                       val=_bits(packed_record_scratch[s + s_off]))
                            geometry_plane_00[d + d_off] = \
                                packed_record_scratch[s + s_off]
            row += 1
            rows_left -= 1
            if not (0 < rows_left):
                break
    return


FUN_004352b7 = smooth_row_records  # legacy alias (FUN_00427070 caller)
