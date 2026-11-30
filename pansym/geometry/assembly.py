"""assembly (geometry_input_assembly_driver, FUN_00432360) — polished translation of
Pansym98.exe code at 0x432360.

Native address range: 0x432360 .. 0x4338c5 (exclusive end), 5477 addresses,
176 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00432360(void)  [cdecl]
Callers:           0x427070 (input_card_dispatch_driver).
Callees:           FUN_00433c84 (0x433c84, pending); FUN_00452960
                   (0x452960, pending); FUN_0044c022 (0x44c022, pending);
                   FUN_00449050 (0x449050, pending); FUN_00452cd0
                   (0x452cd0, pending); FUN_00434713 (0x434713, pending);
                   FUN_0044c790 (0x44c790, pending); FUN_0044a58c
                   (0x44a58c, pending); FUN_0044cde0 (0x44cde0, pending);
                   FUN_00433e96 (0x433e96, pending); FUN_00444f80
                   (0x444f80, pending); FUN_004342c8 (0x4342c8, pending);
                   FUN_004495b0 (0x4495b0, pending); FUN_0044c007
                   (0x44c007, pending).

Semantics:
  Reads the geometry card input into the input_{x,y,z,scale}_table family
  and assembles packed 12-field point records, selected by
  |geometry_kind_selector|: 0 = read X rows, 1 = read Y-coordinate input,
  2 = parametric random geometry (FUN_0044c007 / FUN_0044c022 curve
  helpers over an accumulating parameter).  spline_enable_flag runs the
  FUN_004342c8 / FUN_00434713 spline preprocessing; the tail packs the
  assembled records into network_geometry and writes the
  group_size_records flag records.

Translation notes (preserved verbatim from the raw translation):
- VERIFIED DIVERGENCES from Ghidra (translated per assembly):
  (a) pseudo lines 204/348/487 `(&DAT_024ea9d8 + (int)local_c * 2)` and
      siblings: native is `[EBX*8 + 0x24ea9d8]` (EBX = local_c dword) --
      BYTE offset local_c*8, element index local_c. Same for the
      0x24ebc98/0x24ef4d8/0x24f0798/0x24f3fd8/0x24f5298 families.
  (b) pseudo line 700 `(&DAT_02673900 + DAT_026c58e0 * 2)`: native
      `SHL EAX,3; LEA EAX,[EAX + 0x2673900]` -> BYTE offset
      DAT_026c58e0*8, element index DAT_026c58e0.
  (c) pseudo line 76 `(undefined4 *)(iVar13 + 0x602678)` and line 77
      `((int)&DAT_00602b28 + local_8)`: native LEA uses the RAW register
      (iVar13 = 0x190 = 400 bytes; local_8 = 0x320 = 800 bytes) as BYTE
      offsets: dword cursor 400/4 = 100 elements, double cursor
      800/8 = 100 elements per outer step.
- local_c/iVar11 cursor game (X-block 0x42f65-0x42f85, cc-block
  0x42b63-0x42c2b, c8==2 block 0x42f31-0x430cb): if cc == local_40, only
  the packed_lab family runs, at index (local_c + iVar11) - local_34 with
  local_c NOT incremented; otherwise local_c += 1, the packed_front
  family runs at index local_c, and the packed_lab family also runs iff
  local_40 != 1, at index local_c - local_34. Ghidra's bVar20/pdStack_48
  SETNZ renderings are behaviorally equivalent and used here.
- iolist descriptors: 5-dword {1, ptr, 1, max(count,0), itemlen} blocks
  (stack layouts verified at 0x42e58, 0x42c9d, 0x42d3f, 0x42e5c, 0x4318c,
  0x434ea). The {0x50, 0x603488} pair is a (len, addr) token for the
  FUN_0044a58c retry probe: FUN_0044a58c(0x50, 6, 0x603488, 0x47ac14),
  retried with 0x47ac0c; result + 1 kept in local_30.
- c==2 random block: FUN_0044c007/FUN_0044c022 take x87 ST0 arguments
  (iter-4/6 convention). Native 0x42f9a-0x42fc0: first c007 arg =
  (acc-1.0)*step - C_47ABC0, first c022 arg = (acc-1.0)*step; second
  c007 arg = acc*step - C_47ABC0, second c022 arg = acc*step; acc
  starts at 1.0 and += 1.0 per inner step; step = (C_47ABC0 or
  C_47AC58) / (d0-1) selected by 1e-5 < ABS(input_scale_table[0])
  (AND AH,0x41 + JNZ skip idiom at 0x42e8a = Ghidra's `_DAT_0047ab10 <
  ABS(...)`).  dVar2..dVar5 are all input_scale_table[row].
- The |x| > C_47AC78 mismatch report (0x429d1-0x42a6d): the compared
  CONCAT44(pdStack_48, local_4c) pair IS *local_44 (loaded from the same
  cursor at 0x429a5) -- a self-difference; translated literally.
- The 0x24e2e00 record init (0x43738-0x4381a): the global dword at
  0x24e2e00 is a COUNT mirroring the cursor (native EDI = count*4 +
  0x24e2e00); unrolled body increments it by 4 per group, scalar tail by
  1 per step -> net count += cc-1. Fields per record k = 1..cc-1:
  [cursor+k] = d0-1, [cursor+k+0x168] = f0, [cursor+k+0xb4] = 0,
  [cursor+k+0x21c] = f0 (0x5a4/4 - 1 = 0x168, 0x2d4/4 - 1 = 0xb4,
  0x874/4 - 1 = 0x21c relative to the [cursor+k+1] base used by Ghidra).
- The two 0x602808 init loops use DIFFERENT second-field offsets: d8
  block stores [j] = 1, [j+200] = d0 (0x320/4); dc block stores [j] = 1,
  [j+0xc9] = d0 (0x324/4) -- per assembly, translated literally.
- FUN_004342c8/FUN_00434713 take raw dword addresses for table params
  (per their translations); out-params as one-element lists. local_3c is
  a _Pair8 (lo, hi): (d0, cc) or (d0, |c8|); "(int)&local_3c + 4" is the
  hi dword cell ([cc]).
- Constants: 0x47ab50/54 = 0.0, 0x47ab40/44 = 1.0 (prior bank),
  0x47ab10 = 1e-5 (prior bank). 0x47abc0, 0x47ac58, 0x47ac78 are
  runtime-set .data -> UNRESOLVED named constants.
- float10 modelled as binary64; unrolled-by-4 loops as plain loops with
  per-step indices verified against the pseudo unrolled bodies.
- UNRESOLVED: C_47ABC0, C_47AC58, C_47AC78.


Moved from the flat ``port_sync/FUN_00432360.py`` to
``pansym/geometry/assembly.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00432360.py``
is now a module-alias transition shim resolving to this
module object."""
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050    # native 0x449050 (pending 125)
except ImportError:
    FUN_00449050 = None
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0    # native 0x4495b0 (pending 126)
except ImportError:
    FUN_004495b0 = None
try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80    # native 0x444f80 (pending)
except ImportError:
    FUN_00444f80 = None
try:
    from pansym.geometry.column_pack_resample_emit import FUN_00434713    # native 0x434713 (pending)
except ImportError:
    FUN_00434713 = None
try:
    from pansym.geometry.query_bracket_interpolate_emit import FUN_004342c8    # native 0x4342c8 (pending)
except ImportError:
    FUN_004342c8 = None
try:
    from pansym.geometry.rotate_assembled_records import FUN_00433e96    # native 0x433e96 (pending)
except ImportError:
    FUN_00433e96 = None
try:
    from pansym.geometry.scale_assembled_records import FUN_00433c84    # native 0x433c84 (pending)
except ImportError:
    FUN_00433c84 = None
try:
    from pansym.native.substring_search import FUN_0044a58c    # native 0x44a58c (pending)
except ImportError:
    FUN_0044a58c = None
try:
    from pansym.runtime.forrtl.wseq_write_acquire import FUN_00452960    # native 0x452960 (pending)
except ImportError:
    FUN_00452960 = None
try:
    from pansym.runtime.forrtl.wseq_record_emit_engine import FUN_00452cd0    # native 0x452cd0 (pending)
except ImportError:
    FUN_00452cd0 = None
try:
    from pansym.runtime.forrtl.wseq_lis_acquire import FUN_0044c790    # native 0x44c790 (pending)
except ImportError:
    FUN_0044c790 = None
try:
    from pansym.runtime.forrtl.wseq_lis_write_engine import FUN_0044cde0    # native 0x44cde0 (pending)
except ImportError:
    FUN_0044cde0 = None
try:
    from pansym.native.crtmath import FUN_0044c007    # native 0x44c007 (pending)
except ImportError:
    FUN_0044c007 = None
try:
    from pansym.native.crtmath import FUN_0044c022    # native 0x44c022 (pending)
except ImportError:
    FUN_0044c022 = None


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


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
class _I32Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


class _Pair8:
    """One 8-byte cell as two dwords (lo, hi) -- (value, ptr) tokens."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = lo
        self.hi = hi


# ---------------------------------------------------------------- constants
C_ZERO = 0.0          # double @ 0x47ab50 (prior bank; hi dword 0x47ab54)
C_ONE = 1.0           # double @ 0x47ab40 (prior bank; hi dword 0x47ab44)
C_1EM5 = 1e-5         # double @ 0x47ab10 (prior bank)
C_47ABC0 = 0.0        # double @ 0x47abc0  UNRESOLVED (runtime-set)
C_47AC58 = 0.0        # double @ 0x47ac58  UNRESOLVED (runtime-set)
C_47AC78 = 0.0        # double @ 0x47ac78  UNRESOLVED (runtime-set)

# ---------------------------------------------------------------- globals
zeroing_count = _SI32(0x26C58E0)            # @ 0x26c58e0 (arena-backed: shared native cell)
segment_total_count = _SI32(0x26C58E8)      # @ 0x26c58e8 (arena-backed: shared native cell)
dispatch_selector = _SI32(0x6754C0)        # @ 0x6754c0 (arena-backed: shared native cell)
dispatch_kind = _SI32(0x6754C4)            # @ 0x6754c4 (arena-backed: shared native cell)
geometry_kind_selector = _SI32(0x6754C8)   # @ 0x6754c8 (arena-backed: shared native cell)
point_row_count = _SI32(0x6754CC)          # @ 0x6754cc (arena-backed: shared native cell)
grid_point_count = _SI32(0x6754D0)         # @ 0x6754d0 (arena-backed: shared native cell)
spline_enable_flag = _SI32(0x6754D4)       # @ 0x6754d4 (arena-backed: shared native cell)
spline_param_d8 = _SI32(0x6754D8)          # @ 0x6754d8 (arena-backed: shared native cell)
spline_param_dc = _SI32(0x6754DC)          # @ 0x6754dc (arena-backed: shared native cell)
row_subdivision_flag = _SI32(0x6754E0)     # @ 0x6754e0 (arena-backed: shared native cell)
debug_report_flag = _SI32(0x6754E4)        # @ 0x6754e4 (arena-backed: shared native cell)
aux_pass_flag_e8 = _SI32(0x6754E8)         # @ 0x6754e8 (arena-backed: shared native cell)
aux_pass_flag_ec = _SI32(0x6754EC)         # @ 0x6754ec (arena-backed: shared native cell)
row_merge_mode = _SI32(0x6754F0)           # @ 0x6754f0 (defaulted to 3 if 0) (arena-backed: shared native cell)
aux_field_f4 = _SI32(0x6754F4)             # @ 0x6754f4 (arena-backed: shared native cell)
aux_field_f8 = _SI32(0x6754F8)             # @ 0x6754f8 (arena-backed: shared native cell)
aux_field_fc = _SI32(0x6754FC)             # @ 0x6754fc (arena-backed: shared native cell)
aux_field_500 = _SI32(0x675500)            # @ 0x675500 (arena-backed: shared native cell)
group_size_records = _SI32Arr(0x24E2E00)   # @ 0x24e2e00 ([0] = count) (arena-backed: shared native array)
segment_total_table = _SI32Arr(0x26C58E8)  # @ 0x26c58e8 (arena-backed: shared native array)
row_point_start_table = _SI32Arr(0x26C5A18)  # @ 0x26c5a18 (arena-backed: shared native array)
row_record_start_table = _SI32Arr(0x26C5B48)  # @ 0x26c5b48 (arena-backed: shared native array)
row_total_points_table = _SI32Arr(0x26C5980)  # @ 0x26c5980 (arena-backed: shared native array)
row_point_end_table = _SI32Arr(0x26C5AB0)   # @ 0x26c5ab0 (arena-backed: shared native array)
row_spline_param_table = _SI32Arr(0x63C81C)  # @ 0x63c81c (arena-backed: shared native array)
spline_aux_table_a = _SI32Arr(0x602678)   # @ 0x602678 (dwords; (arena-backed: shared native array)
#                                    +200 second field)
spline_aux_table_b = _SI32Arr(0x602808)   # @ 0x602808 (dwords; (arena-backed: shared native array)
#                                    +200 / +0xc9 second field)
spline_result_table = _SF64Arr(0x602B28)  # @ 0x602b28 (arena-backed: shared native array)
spline_input_table = _SF64Arr(0x602E48)   # @ 0x602e48 (arena-backed: shared native array)
input_x_table = _SF64Arr(0x6521C0)     # @ 0x6521c0 (X table) (arena-backed: shared native array)
input_y_table = _SF64Arr(0x6524E0)     # @ 0x6524e0 (Y table) (arena-backed: shared native array)
input_z_table = _SF64Arr(0x652800)     # @ 0x652800 (Z table) (arena-backed: shared native array)
input_scale_table = _SF64Arr(0x652B20)  # @ 0x652b20 (scale table) (arena-backed: shared native array)
assembled_records_m1 = _SF64Arr(0x24EA9D8)   # @ 0x24ea9d8 (packed column) (arena-backed: shared native array)
packed_records = _SF64Arr(0x24EBC98)   # @ 0x24ebc98 (arena-backed: shared native array)
packed_front_e = _SF64Arr(0x24F0798)   # @ 0x24f0798 (arena-backed: shared native array)
packed_front_b = _SF64Arr(0x24EF4D8)   # @ 0x24ef4d8 (arena-backed: shared native array)
packed_front_f = _SF64Arr(0x24F5298)   # @ 0x24f5298 (arena-backed: shared native array)
packed_front_c = _SF64Arr(0x24F3FD8)   # @ 0x24f3fd8 (arena-backed: shared native array)
packed_lab_a = _SF64Arr(0x24ECF58)       # @ 0x24ecf58 (LAB column) (arena-backed: shared native array)
packed_lab_b = _SF64Arr(0x24F1A58)       # @ 0x24f1a58 (arena-backed: shared native array)
packed_lab_c = _SF64Arr(0x24F6558)       # @ 0x24f6558 (arena-backed: shared native array)
packed_lab_d = _SF64Arr(0x24EE218)       # @ 0x24ee218 (arena-backed: shared native array)
packed_lab_e = _SF64Arr(0x24F2D18)       # @ 0x24f2d18 (arena-backed: shared native array)
packed_lab_f = _SF64Arr(0x24F7818)       # @ 0x24f7818 (arena-backed: shared native array)
assembled_records = _SF64Arr(0x24EA9E0)  # @ 0x24ea9e0 (arena-backed: shared native array)
random_mode_z_cell = _SF64(0x24F3FE0)                  # @ 0x24f3fe0 (scalar) (arena-backed: shared native cell)
pack_source_records = _SF64Arr(0x24EBCA0)  # @ 0x24ebca0 (arena-backed: shared native array)
network_geometry = _SF64Arr(0x2673900)  # @ 0x2673900 (pack dest) (arena-backed: shared native array)
c0_flag_table_a = _SF64Arr(0x66D4F8)  # @ 0x66d4f8 (per-c0 cell) (arena-backed: shared native array)
c0_flag_table_b = _SF64Arr(0x66D628)  # @ 0x66d628 (arena-backed: shared native array)
c0_flag_table_c = _SF64Arr(0x66D758)  # @ 0x66d758 (arena-backed: shared native array)
c0_flag_table_d = _SF64Arr(0x66D888)  # @ 0x66d888 (arena-backed: shared native array)
c0_flag_table_e = _SF64Arr(0x66D9B8)  # @ 0x66d9b8 (arena-backed: shared native array)
c0_flag_table_f = _SF64Arr(0x66DAE8)  # @ 0x66dae8 (arena-backed: shared native array)
aux_flag_table_a = _SI32Arr(0xD69BFC)  # @ 0xd69bfc (arena-backed: shared native array)
aux_flag_table_b = _SI32Arr(0xD69C94)  # @ 0xd69c94 (arena-backed: shared native array)
aux_flag_table_c = _SI32Arr(0xD69D2C)  # @ 0xd69d2c (arena-backed: shared native array)
aux_flag_table_d = _SI32Arr(0xD69DC4)  # @ 0xd69dc4 (arena-backed: shared native array)
aux_flag_table_e = _SI32Arr(0xD69E5C)  # @ 0xd69e5c (arena-backed: shared native array)
runtime_cell_47ac50 = [0]                # int cell @ 0x47ac50 (UNRESOLVED
#                                    runtime value; passed by address to
#                                    FUN_004342c8 as param_6 and to
#                                    FUN_00434713 as param_7)


def _iolist(ptr, count, itemlen):
    # 5-dword list-directed-I/O descriptor {1, ptr, 1, max(count,0), itemlen}
    return [1, ptr, 1, count if 0 <= count else 0, itemlen]


def geometry_input_assembly_driver() -> None:
    # ---- 0x43237d-0x4323d7: zero-init spline_aux_table_a and
    # spline_result_table: native EBX = 0x602678 + raw 400*oi bytes;
    # EDI = 0x602b28 + raw 800*oi bytes; 100 steps, dword cursor +4 /
    # double cursor +32 per group of 4 (unrolled); per step:
    # spline_aux_table_a[c+j] = 0, [c+j+200] = 0,
    # spline_result_table[c2+j] = 0.0  (c = 100*oi, c2 = 100*oi)
    for oi in range(2):
        c = 100 * oi
        for j in range(100):
            spline_aux_table_a[c + j] = 0
            spline_aux_table_a[c + j + 200] = 0
            spline_result_table[c + j] = C_ZERO

    # ---- 0x4323d7-0x43240d: |dispatch_selector| ----
    if dispatch_selector.value < 0:
        dispatch_selector.value = -dispatch_selector.value

    # ---- 0x43240d-0x432434: read the 0x603488 record ----
    local_2c = [0]
    FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB80, [0x50, 0x603488],
                 0x483068)
    # ---- probe: FUN_0044a58c(0x50, 6, 0x603488, 0x47ac14), retry 0x47ac0c
    iVar11 = FUN_0044a58c(0x50, 6, 0x603488, 0x47AC14)
    local_30 = iVar11 + 1
    if local_30 == 0:
        iVar11 = FUN_0044a58c(0x50, 6, 0x603488, 0x47AC0C)
        local_30 = iVar11 + 1
    local_2c[0] = 0
    local_3c = _Pair8(dispatch_selector.value, 0)
    FUN_00444f80(local_2c, 0x42, 0x784FF00, 0x47AB18, local_3c, 0x48301C)

    # ---- 0x4344c-0x434e0: header stores ----
    idx = segment_total_count.value
    iVar11 = geometry_kind_selector.value
    local_c = 0
    if row_merge_mode.value == 0:
        row_merge_mode.value = 3
    local_34 = grid_point_count.value + -1
    segment_total_table[idx] = zeroing_count.value + 1   # [0x26c58e8 + idx*4]
    row_point_start_table[idx] = 0                       # [0x26c5a18 + idx*4]
    row_record_start_table[idx] = group_size_records[0] + 1  # [0x26c5b48]
    row_spline_param_table[idx] = spline_param_dc.value  # [0x63c81c + idx*4]
    if iVar11 < 0:
        iVar11 = -iVar11
    local_3c = _Pair8(local_3c.lo, iVar11)          # hi dword = |c8|
    if iVar11 == 0:
        # ============ |c8| == 0: read X rows from stdin ============
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB60, 0, 0x483074)
        local_3c = _Pair8(point_row_count.value, local_3c.hi)
        local_40 = 1
        n_outer = point_row_count.value
        while 0 < n_outer:
            # read d0 doubles into input_x_table / input_y_table / input_z_table
            for base in (0x6521C0, 0x6524E0, 0x652800):
                mx = grid_point_count.value if 0 <= grid_point_count.value else 0
                io = _iolist(base, mx, 8)
                local_2c[0] = 0
                FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47ABA8, io,
                             0x482FD4)
            iVar11 = 1
            if 0 < local_34:
                bVar20 = point_row_count.value != local_40   # SETNZ
                puVar12 = 0                    # element into input_x_table
                n_inner = local_34
                while True:
                    if not bVar20:
                        # cc == local_40: packed_lab family only, local_c unchanged
                        iVar13 = (local_c + iVar11) - local_34
                        packed_lab_a[iVar13] = input_x_table[puVar12]
                        packed_lab_b[iVar13] = input_x_table[puVar12 + 100]
                        packed_lab_c[iVar13] = input_x_table[puVar12 + 200]
                        packed_lab_d[iVar13] = input_x_table[puVar12 + 1]
                        packed_lab_e[iVar13] = input_x_table[puVar12 + 0x65]
                        packed_lab_f[iVar13] = input_x_table[puVar12 + 0xc9]
                    else:
                        local_c = local_c + 1
                        assembled_records_m1[local_c] = input_x_table[puVar12]
                        packed_front_b[local_c] = input_x_table[puVar12 + 100]
                        packed_front_c[local_c] = input_x_table[puVar12 + 200]
                        packed_records[local_c] = input_x_table[puVar12 + 1]
                        packed_front_e[local_c] = input_x_table[puVar12 + 0x65]
                        packed_front_f[local_c] = input_x_table[puVar12 + 0xc9]
                        if local_40 != 1:
                            iVar13 = local_c - local_34
                            packed_lab_a[iVar13] = input_x_table[puVar12]
                            packed_lab_b[iVar13] = input_x_table[puVar12 + 100]
                            packed_lab_c[iVar13] = input_x_table[puVar12 + 200]
                            packed_lab_d[iVar13] = input_x_table[puVar12 + 1]
                            packed_lab_e[iVar13] = input_x_table[puVar12 + 0x65]
                            packed_lab_f[iVar13] = input_x_table[puVar12 + 0xc9]
                    iVar11 = iVar11 + 1
                    puVar12 = puVar12 + 1
                    n_inner = n_inner + -1
                    if not (0 < n_inner):
                        break
            local_40 = local_40 + 1
            n_outer = n_outer + -1

    if local_3c.hi == 1:
        # ============ |c8| == 1: Y-coordinate input ============
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB80, [0x50, 0x603488],
                     0x483080)
        if local_30 == 0:
            mx = point_row_count.value if 0 <= point_row_count.value else 0
            io = _iolist(0x6521C0, mx, 8)
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47ABA8, io, 0x48308C)
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB80,
                         [0x50, 0x603488], 0x4830A0)
        local_3c = _Pair8(point_row_count.value, local_3c.hi)
        local_40 = 1
        if 0 < point_row_count.value:
            local_44 = 0                     # element into input_x_table
            n_outer = point_row_count.value
            while True:
                if local_30 == 0:
                    # read d0 doubles into input_y_table / input_z_table
                    for base in (0x6524E0, 0x652800):
                        mx = grid_point_count.value \
                            if 0 <= grid_point_count.value else 0
                        io = _iolist(base, mx, 8)
                        local_2c[0] = 0
                        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47ABA8,
                                     io, 0x4830AC if base == 0x6524E0
                                     else 0x4830C0)
                else:
                    iVar11 = 1
                    xval = input_x_table[local_44]   # pair loaded on iVar11 == 1
                    if 0 < grid_point_count.value:
                        puVar12 = 0            # element into input_y_table
                        n_inner = grid_point_count.value
                        while True:
                            local_54 = _Pair8(8, 0x6521C0 + local_44 * 8)
                            local_2c[0] = 0
                            FUN_00452960(local_2c, 0x21, 0x784FF00,
                                         0x47AC00, local_54)
                            local_54 = _Pair8(8, 0x6524E0 + puVar12 * 8)
                            FUN_00452cd0(local_2c, 0x47AC00, local_54)
                            local_54 = _Pair8(8, 0x6524E0 +
                                              (puVar12 + 100) * 8)
                            FUN_00452cd0(local_2c, 0x47AC80, local_54)
                            if C_47AC78 < abs(xval - input_x_table[local_44]):
                                # the compared pair IS *local_44 (loaded
                                # from the same cursor): a self-difference
                                ls = _Pair8(5, 0x47AC70)
                                local_2c[0] = 0
                                FUN_0044c790(local_2c, 0xFFFFFFFF, 0x784FF00,
                                             0x47AC68, ls)
                                ls = [input_x_table[local_44]]
                                FUN_0044cde0(local_2c, 0x47ABB8, ls)
                                # native overwrites only the LOW dword with
                                # 7; the hi dword stays stale (xval bits) --
                                # modelled per Ghidra as the (7, 0x47ac60)
                                # token.
                                ls = _Pair8(7, 0x47AC60)
                                FUN_0044cde0(local_2c, 0x47AC68, ls)
                                ls = _Pair8(grid_point_count.value, 0x47AC60)
                                FUN_0044cde0(local_2c, 0x47AB20, ls)
                                ls = _Pair8(iVar11, 0x47AC60)
                                FUN_0044cde0(local_2c, 0x47AB18, ls)
                            iVar11 = iVar11 + 1
                            puVar12 = puVar12 + 1
                            n_inner = n_inner + -1
                            if not (0 < n_inner):
                                break
                # copy row into packed columns
                iVar11 = 1
                if 0 < local_34:
                    puVar12 = 0                # element into input_y_table
                    neq = point_row_count.value != local_40   # SETNZ
                    n_inner = local_34
                    while True:
                        if not neq:
                            # cc == local_40: packed_lab family only
                            iVar13 = (local_c + iVar11) - local_34
                            packed_lab_a[iVar13] = input_x_table[local_44]
                            packed_lab_b[iVar13] = input_y_table[puVar12]
                            packed_lab_c[iVar13] = input_y_table[puVar12 + 100]
                            packed_lab_d[iVar13] = input_x_table[local_44]
                            packed_lab_e[iVar13] = input_y_table[puVar12 + 1]
                            packed_lab_f[iVar13] = input_y_table[puVar12 + 0x65]
                        else:
                            local_c = local_c + 1
                            assembled_records_m1[local_c] = input_x_table[local_44]
                            packed_front_b[local_c] = input_y_table[puVar12]
                            packed_front_c[local_c] = input_y_table[puVar12 + 100]
                            packed_records[local_c] = input_x_table[local_44]
                            packed_front_e[local_c] = input_y_table[puVar12 + 1]
                            packed_front_f[local_c] = input_y_table[puVar12 + 0x65]
                            if local_40 != 1:
                                iVar13 = local_c - local_34
                                packed_lab_a[iVar13] = input_x_table[local_44]
                                packed_lab_b[iVar13] = input_y_table[puVar12]
                                packed_lab_c[iVar13] = input_y_table[puVar12 + 100]
                                packed_lab_d[iVar13] = input_x_table[local_44]
                                packed_lab_e[iVar13] = input_y_table[puVar12 + 1]
                                packed_lab_f[iVar13] = input_y_table[puVar12 + 0x65]
                        iVar11 = iVar11 + 1
                        puVar12 = puVar12 + 1
                        n_inner = n_inner + -1
                        if not (0 < n_inner):
                            break
                local_40 = local_40 + 1
                local_44 = local_44 + 1
                n_outer = n_outer + -1
                if not (0 < n_outer):
                    break

    if local_3c.hi == 2:
        # ============ |c8| == 2: parametric random geometry ============
        random_mode_z_cell.value = C_ZERO
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB60, 0, 0x4830D4)
        local_40 = point_row_count.value \
            if 0 <= point_row_count.value else 0
        io = _iolist(0x6521C0, local_40, 8)
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47ABA8, io, 0x482FD4)
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB60, 0, 0x4830E0)
        local_40 = point_row_count.value \
            if 0 <= point_row_count.value else 0
        io = _iolist(0x6524E0, local_40, 8)
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47ABA8, io, 0x482FD4)
        if -1 < geometry_kind_selector.value:
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB60, 0, 0x4830EC)
            local_40 = point_row_count.value \
                if 0 <= point_row_count.value else 0
            io = _iolist(0x652800, local_40, 8)
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47ABA8, io, 0x482FD4)
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB60, 0, 0x4830F8)
        local_40 = point_row_count.value \
            if 0 <= point_row_count.value else 0
        io = _iolist(0x652B20, local_40, 8)
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47ABA8, io, 0x482FD4)

        fVar23 = input_z_table[0]
        dVar2 = C_47ABC0
        if C_1EM5 < abs(fVar23):
            dVar2 = C_47AC58
        fVar22 = dVar2
        local_30 = point_row_count.value
        step = fVar22 / local_34
        local_40 = point_row_count.value
        local_44 = 1
        if 0 < point_row_count.value:
            puVar12 = 0                     # element into input_z_table
            n_outer = local_40
            while True:
                if geometry_kind_selector.value < 0:
                    input_z_table[puVar12] = C_ZERO
                xrow = input_x_table[local_44 - 1]          # pair double value
                yrow = input_y_table[puVar12]               # local_54
                zrow = input_z_table[puVar12]               # pair double
                dvar = input_scale_table[puVar12]           # dVar2..dVar5
                acc = C_ONE                             # [EBP-0x68] pair
                iVar11 = 1
                if 0 < local_34:
                    bVar20 = local_44 != local_30       # SETNZ
                    bVar21 = local_44 == local_30       # SETZ
                    n_inner = local_34
                    while True:
                        if bVar20:
                            local_c = local_c + 1
                        t1 = (acc - C_ONE) * step
                        fVar22 = FUN_0044c007(t1 - C_47ABC0)   # ST0 arg
                        fVar24 = FUN_0044c022(t1)              # ST0 arg
                        t2 = acc * step
                        fVar25 = FUN_0044c007(t2 - C_47ABC0)
                        fVar26 = FUN_0044c022(t2)
                        fVar23 = dvar * fVar22 + yrow
                        in_ST2 = dvar * fVar24 + zrow
                        in_ST3 = dvar * fVar25 + yrow
                        fVar22 = dvar * fVar26 + zrow
                        if bVar21:
                            iVar13 = (local_c + iVar11) - local_34
                            packed_lab_a[iVar13] = xrow
                            packed_lab_b[iVar13] = fVar23
                            packed_lab_c[iVar13] = in_ST2
                            packed_lab_d[iVar13] = xrow
                            packed_lab_e[iVar13] = in_ST3
                            packed_lab_f[iVar13] = fVar22
                        else:
                            assembled_records_m1[local_c] = xrow
                            packed_front_b[local_c] = fVar23
                            packed_front_c[local_c] = in_ST2
                            packed_records[local_c] = xrow
                            packed_front_e[local_c] = in_ST3
                            packed_front_f[local_c] = fVar22
                            if local_44 != 1:
                                iVar13 = local_c - local_34
                                packed_lab_a[iVar13] = xrow
                                packed_lab_b[iVar13] = fVar23
                                packed_lab_c[iVar13] = in_ST2
                                packed_lab_d[iVar13] = xrow
                                packed_lab_e[iVar13] = in_ST3
                                packed_lab_f[iVar13] = fVar22
                        iVar11 = iVar11 + 1
                        n_inner = n_inner + -1
                        acc = acc + C_ONE
                        if not (0 < n_inner):
                            break
                local_44 = local_44 + 1
                puVar12 = puVar12 + 1
                n_outer = n_outer + -1
                if not (0 < n_outer):
                    break

    # ============ 0x4330e8: spline_enable_flag preprocessing ============
    pdVar14 = spline_param_d8.value       # original d8 (before abs)
    if spline_enable_flag.value != 0:
        local_30 = 0
        if row_subdivision_flag.value == 0:
            row_subdivision_flag.value = grid_point_count.value
        if spline_param_d8.value != 0:
            if spline_param_d8.value < 0:
                spline_param_d8.value = -spline_param_d8.value
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB60, 0, 0x483104)
            local_40 = spline_param_d8.value \
                if 0 <= spline_param_d8.value else 0
            io = _iolist(0x602E48, local_40, 8)
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47ABA8, io, 0x482FD4)
            local_34 = spline_param_d8.value
            fVar22 = assembled_records[0]         # 0x24ea9e0
            fVar23 = packed_lab_d[local_c] - fVar22
            if pdVar14 < 1 and 0 < spline_param_d8.value:
                # scale spline_input_table[k] = fVar23 * old + fVar22
                for k in range(spline_param_d8.value):
                    spline_input_table[k] = fVar23 * spline_input_table[k] + fVar22
            if 0 < local_34:
                # init spline_aux_table_b: [j] = 1, [j+200] = d0
                for j in range(local_34):
                    spline_aux_table_b[j] = 1
                    spline_aux_table_b[j + 200] = grid_point_count.value
            local_3c = _Pair8(grid_point_count.value, point_row_count.value)
            cell_hi = [point_row_count.value]       # (int)&local_3c + 4
            local_30c = [0]
            FUN_004342c8(0x602E48, [local_34], cell_hi, 0x602808, 0x602B28,
                         runtime_cell_47ac50,
                         [grid_point_count.value, point_row_count.value],
                         local_30c)
            local_30 = local_30c[0]
            point_row_count.value = spline_param_d8.value
            local_c = local_30
        if spline_param_dc.value != 0:
            if row_subdivision_flag.value == 0:
                row_subdivision_flag.value = grid_point_count.value
            local_30 = 0
            local_3c = _Pair8(grid_point_count.value, point_row_count.value)
            local_34 = row_subdivision_flag.value
            local_40 = spline_param_dc.value
            if 0 < point_row_count.value:
                # init spline_aux_table_b: [j] = 1, [j+0xc9] = d0
                for j in range(point_row_count.value):
                    spline_aux_table_b[j] = 1
                    spline_aux_table_b[j + 0xc9] = grid_point_count.value
            cell_hi = [point_row_count.value]
            local_30c = [0]
            FUN_00434713(cell_hi, [grid_point_count.value, point_row_count.value],
                         [local_34], [local_40],
                         0x602808, 0x602B28, runtime_cell_47ac50, local_30c)
            grid_point_count.value = row_subdivision_flag.value
            local_c = local_30c[0]

    # ============ 0x433620: per-c0 constant cells + e4 report ============
    iVar11 = dispatch_selector.value
    c0 = dispatch_selector.value
    c0_flag_table_a[c0] = C_ONE
    c0_flag_table_b[iVar11] = C_ONE
    c0_flag_table_c[iVar11] = C_ONE
    c0_flag_table_d[c0] = C_ZERO
    c0_flag_table_e[c0] = C_ZERO
    c0_flag_table_f[iVar11] = C_ZERO
    if debug_report_flag.value != 0:
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AB60, 0, 0x483110)
        # read back / rewrite the six cells via the runtime
        local_30 = 0x66D4F8 + c0 * 8
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, 0x47AC00,
                     [8, 0x66D4F8 + c0 * 8], 0x482FD4)
        for base in (0x66D628, 0x66D758, 0x66D888, 0x66D9B8):
            FUN_004495b0(local_2c, 0x47AC00, [8, base + c0 * 8])
        FUN_004495b0(local_2c, 0x47AC80, [8, 0x66DAE8 + c0 * 8])

    if aux_pass_flag_e8.value != 0:
        cell = [local_c]
        FUN_00433c84(cell)
        local_c = cell[0]
    if aux_pass_flag_ec.value != 0:
        FUN_00433e96()

    # ============ 0x433660-0x43372f: pack columns into network_geometry ===
    if 0 < local_c:
        d = zeroing_count.value          # dest element (native *8 bytes)
        s = 0                            # source element into pack_source_records
        n = local_c
        while True:
            network_geometry[d] = pack_source_records[s]
            network_geometry[d + 0x1f3c] = pack_source_records[s + 0x960]
            network_geometry[d + 0x3e78] = pack_source_records[s + 0x12c0]
            network_geometry[d + 1999] = pack_source_records[s + -600]
            network_geometry[d + 0x270b] = pack_source_records[s + 0x708]
            network_geometry[d + 0x4647] = pack_source_records[s + 0x1068]
            network_geometry[d + 0xf9e] = pack_source_records[s + 0x4b0]
            network_geometry[d + 0x2eda] = pack_source_records[s + 0xe10]
            network_geometry[d + 0x4e16] = pack_source_records[s + 6000]
            network_geometry[d + 0x176d] = pack_source_records[s + 600]
            network_geometry[d + 0x36a9] = pack_source_records[s + 3000]
            network_geometry[d + 0x55e5] = pack_source_records[s + 0x1518]
            d = d + 1
            s = s + 1
            n = n + -1
            if not (0 < n):
                break

    # ============ 0x43372f-0x433845: 0x24e2e00 record init ============
    iVar13 = point_row_count.value + -1
    iVar11 = grid_point_count.value + -1
    if 0 < iVar13:
        cursor = group_size_records[0]   # count dword mirrors the cursor
        n = iVar13
        k = 1
        while True:
            group_size_records[cursor + k] = iVar11
            group_size_records[cursor + k + 0x168] = row_merge_mode.value
            group_size_records[cursor + k + 0xb4] = 0
            group_size_records[cursor + k + 0x21c] = row_merge_mode.value
            k = k + 1
            n = n + -1
            if not (0 < n):
                break
        group_size_records[0] = cursor + iVar13    # count += cc-1

    # ============ 0x433845-0x4338c5: final header stores ============
    zeroing_count.value = local_c + zeroing_count.value
    idx = segment_total_count.value
    row_total_points_table[idx] = zeroing_count.value
    row_point_end_table[idx] = 0
    aux_flag_table_a[idx] = dispatch_kind.value
    aux_flag_table_b[idx] = aux_field_f4.value
    aux_flag_table_c[idx] = aux_field_f8.value
    aux_flag_table_d[idx] = aux_field_fc.value
    aux_flag_table_e[idx] = aux_field_500.value
    return


FUN_00432360 = geometry_input_assembly_driver  # legacy alias (FUN_00427070)
