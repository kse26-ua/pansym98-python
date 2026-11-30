"""geometry_record_writer (FUN_0042e065) — polished translation of
Pansym98.exe code at 0x42e065.

Native address range: 0x42e065 .. 0x42f99e (exclusive end), 6457 addresses,
167 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042e065(void)  [cdecl]
Callers:           0x427070 (input_card_dispatch_driver).
Callees:           FUN_00444f80 (0x444f80, pending); FUN_004495b0
                   (0x4495b0, pending); FUN_00449050 (0x449050, pending);
                   FUN_004455e0 (0x4455e0, pending).

Semantics:
  Appends one geometry record (record_status_table[c] header + the
  0x2658500 300-double record block, optionally the 0x25d4500 342-double
  spline block) built from card input.  geometry_kind_selector != 0 builds
  a circular ring (cos/sin walk, step halved when row_subdivision_flag ==
  1); == 0 fills the record from the source_window_6034e8 card window.
  The shared tail adds z-level carries, per-row interpolation, the
  debug-level-gated record report, and the spline accumulation.

Translation notes (preserved verbatim from the raw translation):
- Record byte strides: the per-record block at 0x2658500 strides
  0x960 bytes = 300 doubles (native computes iVar6*0x960 by shifts and
  uses it as a raw BYTE offset: LEA ESI,[ESI + 0x2658500]); the spline
  block at 0x25d4500 strides 0xab0 bytes = 342 doubles, row stride
  0x48 bytes = 9 doubles. Ghidra's `&DAT_02658500 + iVar6 * 0x960`
  renderings are BYTE arithmetic; all Python indices below are element
  indices with the /8 conversion shown at each site. One dict-backed
  array per physical region (REC @ 0x2658500, SPL @ 0x25d4500) keeps
  every aliased base (0x265d960 = REC+0xa8c, 0x25d4548 = SPL+9, ...)
  consistent.
- iolist blocks: the `local_4c = 7.21...e-307` Ghidra tokens are 5-dword
  list-directed-I/O descriptors on the stack: {1, ptr, 1, count, itemlen}
  (native 0x42e33c: [EBP-0x48]=1, [EBP-0x44]=ptr, [EBP-0x40]=1,
  [EBP-0x3c]=count, [EBP-0x38]=8). Modelled as plain 5-int lists passed
  by reference. count = max(n,0) via TEST/JGE clamping (verified at
  0x42e37e, 0x42eb1d, 0x42eb77, 0x42ec1b, 0x42f869, ...).
- ABS gates (0x42e065/0x42e094): FLD x; FABS; FCOMP c; AND AH,0x5; JP
  skip -> store iff |x| < c (JP taken iff C0=C2=0 i.e. ST>=op, skipping
  the store), matching Ghidra's `ABS(x) < c` rendering (same idiom as
  FUN_004223f8 iter-5).
- C truncating division for `(local_10 + cc - 1) / cc` (CDQ; IDIV) is
  modelled with _idiv (truncation toward zero) -- all sites verified
  (0x42e54d, 0x42ee83, 0x42f0fd).
- FSINCOS: cos = ST0, sin = ST1 (iter-6 convention); fcos/fsin ->
  math.cos/math.sin, float10 modelled as binary64.
- Geometry block 1 (geometry_kind_selector != 0): local_3c = dbl(0x47ac98)
  / (d0-1), halved iff row_subdivision_flag == 1 (FDIVR then FMUL 0x47ab38,
  0x42e53f-0x42e545). Store layout verified against 0x42e5c8-0x42e62a:
  REC[e]=REC[e+0xa8c]=0x603798; REC[e+900]=fVar14; REC[e+0xe10]=fVar15;
  REC[e+0x708]=in_ST4; REC[e+0x1194]=fVar16; cursor e += iVar5
  (point_row_count elements).
- Geometry block 2 (spline_enable_flag != 0): verified 0x42e63e-0x42e70a;
  fVar15 = float(0x47ac88)/(dc-1) -- NOTE: native FDIVR is FLOAT ptr
  (32-bit source), Ghidra renders a double; 0x47ac88 = 1.0f per the
  FUN_0042b357 constant bank.
- The interpolation/report unrolled-by-4 loops are modelled as plain
  loops; store indices verified against the pseudo unrolled bodies
  (window advance +4 elements per group in 0x42eed3-0x42ef89 and
  +1 element per step in 0x42efec-0x42f07f; spline accumulation in
  0x42f70b-0x42f7a7 is sequential new[k] = in_ST2 + new[k-1]).
- Inner interpolation gate: body executes iff element-index ECX != 1
  (CMP ECX,1; JZ skip, 0x42f176) -- first element of each row skipped;
  iVar4 (EDI) is a running element counter NOT reset per row (INC EDI
  0x42f164). pdVar11 elem = row_base + iVar4 - 1 where row_base =
  rec*300 (native LEA [ESI+EDI*8+0x26584f0] then ADD ESI,8).
- Debug gates: `1 < iteration_complete_flag` (CMP [0x26c5dc8],2; JL skip).
- Debug report rows: elem = rec*300 + local_c + coloff with coloff
  {-1, 0xa8b, 0x1517, 0x1f3b, 0xec3, 0xd8f, 0x181b, 0x22e7, 0x707,
  0x1193, 0x1c1f, 0x26ab} for bases {0x26584f8, 0x265d958, 0x2662db8,
  0x2668218, 0x265a118, 0x265f578, 0x26649d8, 0x2669e38, 0x265bd38,
  0x2661198, 0x26665f8, 0x266ba58} (last call uses fmt 0x47abd0, the
  other eleven 0x47abb8) -- addresses verified at 0x42f2cd-0x42f60d.
- Constants: 0x47ab38 = 0.5, 0x47ab40 = 1.0 (prior bank). 0x47ac90
  (double, rotation angle), 0x47ac98 (double, step), 0x47aca0 (double,
  ABS gate) are runtime-initialized .data (zero-fill in the image) --
  UNRESOLVED values, modelled as named module constants.
- Dead x87 artifacts (ffree of in_ST*/fVar*, the FST ST1 keep-copies and
  local_4c = CONCAT44(iVar1,iVar6) register-pair spills) are omitted or
  modelled as plain locals per the established keep-copy idiom.
- UNRESOLVED: C_47AC90, C_47AC98, C_47ACA0 (runtime-set .data values).


Moved from the flat ``port_sync/FUN_0042e065.py`` to
``pansym/geometry/geometry_record_writer.py`` (deep-refactor step 21,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042e065.py``
is now a module-alias transition shim resolving to this
module object."""

import math
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80    # native 0x444f80 (pending)
except ImportError:
    FUN_00444f80 = None
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0    # native 0x4455e0 (pending)
except ImportError:
    FUN_004455e0 = None
try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050    # native 0x449050 (pending 125)
except ImportError:
    FUN_00449050 = None
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0    # native 0x4495b0 (pending 126)
except ImportError:
    FUN_004495b0 = None


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _idiv(a: int, b: int) -> int:
    # x86 IDIV: truncation toward zero
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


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


class _OffsetArr:
    """Element-shifted view of an _F64Arr (aliased memory)."""

    __slots__ = ("base", "off")

    def __init__(self, base, off: int):
        self.base = base
        self.off = off

    def __getitem__(self, idx: int) -> float:
        return self.base[idx + self.off]

    def __setitem__(self, idx: int, v: float) -> None:
        self.base[idx + self.off] = v


class _Pair8:
    """One 8-byte cell viewed as two dwords (lo, hi) -- (value, ptr)
    tokens passed to the Fortran runtime by address."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = lo
        self.hi = hi


# ---------------------------------------------------------------- constants
C_HALF = 0.5          # double @ 0x47ab38 (prior bank)
C_ONE = 1.0           # double @ 0x47ab40 (prior bank)
F_1_0 = 1.0           # float  @ 0x47ac88 (FUN_0042b357 bank)
C_47AC90 = 0.0        # double @ 0x47ac90  UNRESOLVED (runtime-set)
C_47AC98 = 0.0        # double @ 0x47ac98  UNRESOLVED (runtime-set)
C_47ACA0 = 0.0        # double @ 0x47aca0  UNRESOLVED (runtime-set)

# ---------------------------------------------------------------- globals
# scalar dwords
segment_total_count = _SI32(0x26C58E8)        # @ 0x26c58e8 (record index) (arena-backed: shared native cell)
carry_copy_row_count = _SI32(0x26C5DA0)       # @ 0x26c5da0 (record write cursor) (arena-backed: shared 0x26c5d block)
iteration_complete_flag = _SI32(0x26C5DC8)    # @ 0x26c5dc8 (debug-report level) (arena-backed: shared 0x26c5d block)
dispatch_selector = _SI32(0x6754C0)          # @ 0x6754c0 (arena-backed: shared native cell)
dispatch_kind = _SI32(0x6754C4)              # @ 0x6754c4 (arena-backed: shared native cell)
geometry_kind_selector = _SI32(0x6754C8)     # @ 0x6754c8 (0 straight / !=0 circular) (arena-backed: shared native cell)
point_row_count = _SI32(0x6754CC)            # @ 0x6754cc (arena-backed: shared native cell)
grid_point_count = _SI32(0x6754D0)           # @ 0x6754d0 (arena-backed: shared native cell)
spline_enable_flag = _SI32(0x6754D4)         # @ 0x6754d4 (arena-backed: shared native cell)
spline_param_d8 = _SI32(0x6754D8)            # @ 0x6754d8 (arena-backed: shared native cell)
spline_param_dc = _SI32(0x6754DC)            # @ 0x6754dc (arena-backed: shared native cell)
row_subdivision_flag = _SI32(0x6754E0)       # @ 0x6754e0 (defaulted to 1 if 0) (arena-backed: shared native cell)
debug_report_flag = _SI32(0x6754E4)          # @ 0x6754e4 (arena-backed: shared native cell)
aux_pass_flag_e8 = _SI32(0x6754E8)           # @ 0x6754e8 (arena-backed: shared native cell)
aux_pass_flag_ec = _SI32(0x6754EC)           # @ 0x6754ec (arena-backed: shared native cell)
# scalar doubles
state_scale_divisor = _SF64(0x26C5D40)        # @ 0x26c5d40 (arena-backed: shared 0x26c5d block)
pass_count_total = _SF64(0x26C5D48)           # @ 0x26c5d48 (arena-backed: shared 0x26c5d block)
# record geometry block (doubles, stride 0x960 bytes = 300 elements)
geometry_records = _SF64Arr(0x2658500)   # @ 0x2658500 (arena-backed: shared native array)
# spline block (doubles, record stride 0xab0 bytes = 342 elem, row 9 elem)
spline_records = _SF64Arr(0x25D4500)       # @ 0x25d4500 (arena-backed: shared native array)
# per-record small doubles at 0x2607fe0..0x2608028 (elem offsets 0,3,6,8,9)
per_record_cells = _SF64Arr(0x2607FE0)   # @ 0x2607fe0 (arena-backed: shared native array)
# consecutive config doubles 0x603750..0x6037a8 (12 elements)
circle_config_block = _SF64Arr(0x603750)  # @ 0x603750 (arena-backed: shared native array)
# source window for the LAB_0042ee7f fill
source_window_6034e8 = _SF64Arr(0x6034E8)  # @ 0x6034e8 (arena-backed: shared native array)
# per-record dword status tables (index = carry_copy_row_count, stride 1 dword)
record_status_table = _SI32Arr(0x265381C)  # @ 0x265381c (arena-backed: shared native array)
#     (+0x26538c4=+42, +0x2653834=+6, +0x2653864=+18, +0x2653840=+9,
#      +0x2653828=+3, +0x2653870=+21, +0x265384c=+12 elements)
# scratch dword tables
aux_flag_table_a = _SI32Arr(0xD69BFC)  # @ 0xd69bfc (index 0x26c58e8) (arena-backed: shared native array)
aux_flag_table_b = _SI32Arr(0xD69C94)  # @ 0xd69c94 (index |c0|) (arena-backed: shared native array)
aux_flag_table_c = _SI32Arr(0xD69D2C)  # @ 0xd69d2c (index |c0|) (arena-backed: shared native array)
aux_field_fc = _SI32(0x6754FC)            # @ 0x6754fc (copied into aux_flag_table_b/c) (arena-backed: shared native cell)

# token addresses used raw inside iolist descriptors / pair cells:
# 0x6034f0, 0x603620, 0x6037a0 (== circle_config_block elem 10), 0x482e74,
# 0x482e60, 0x482e1c, 0x482de0, 0x482da8, 0x482d30, 0x482d64, 0x47ab60,
# 0x47aba8, 0x47abf8, 0x47abf0, 0x47ac00, 0x47ac80, 0x47ab18, 0x47ab20,
# 0x47abb8, 0x47abd0, 0x784ff00

REC_ELEM = 300           # 0x960 bytes / 8
SPL_ELEM = 342           # 0xab0 bytes / 8


def _iolist(ptr, count, itemlen):
    # 5-dword list-directed-I/O descriptor {1, ptr, 1, max(count,0), itemlen}
    return [1, ptr, 1, count if 0 <= count else 0, itemlen]


def geometry_record_writer() -> None:
    # ---- 0x42e065-0x42e0bc: zero-clamp the two angle globals ----
    # FLD [pass_count_total]; FABS; FCOMP [0x47aca0]; AND AH,5; JP skip
    if abs(pass_count_total.value) < C_47ACA0:
        pass_count_total.value = C_ONE          # 0x47ab40
    if abs(state_scale_divisor.value) < C_47ACA0:
        state_scale_divisor.value = C_ONE       # 0x47ab40

    # ---- 0x42e0bc-0x42e179: record header stores ----
    carry_copy_row_count.value = carry_copy_row_count.value + 1   # INC
    rec = carry_copy_row_count.value
    aux_flag_table_a[segment_total_count.value] = dispatch_kind.value
    iVar6 = point_row_count.value
    record_status_table[rec + 42] = row_subdivision_flag.value   # 0x26538c4
    if iVar6 < 0:
        iVar6 = -iVar6                                   # NEG EDX
    record_status_table[rec + 6] = iVar6                 # 0x2653834
    local_8 = 0
    local_c = 0
    if point_row_count.value < 0:
        local_c = iVar6 + 1                              # MOV ESI,EBX (INC'd)
    record_status_table[rec + 0] = spline_enable_flag.value  # 0x265381c
    iVar5 = grid_point_count.value
    local_10 = (grid_point_count.value + -1) * iVar6     # IMUL EAX,EDX
    point_row_count.value = iVar6
    record_status_table[rec + 18] = spline_param_dc.value    # 0x2653864
    bVar13 = debug_report_flag.value != 0
    record_status_table[rec + 9] = spline_param_d8.value     # 0x2653840
    record_status_table[rec + 3] = iVar5 + -1              # 0x2653828
    record_status_table[rec + 21] = row_subdivision_flag.value  # 0x2653870
    if bVar13:
        t = dispatch_selector.value
        if t < 0:
            t = -t
        aux_flag_table_b[t] = aux_field_fc.value
        t = dispatch_selector.value
        if t < 0:
            t = -t
        aux_flag_table_c[t] = aux_field_fc.value
        record_status_table[rec + 12] = aux_field_fc.value   # 0x265384c

    # ---- big branch: geometry_kind_selector != 0 -> circular geometry ----
    if geometry_kind_selector.value != 0:
        local_30 = [0]
        # write blank, blank, then read two angles
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
        local_30[0] = 0
        io = _iolist(per_record_cells_offset(3), 1, 8)  # {1, &0x2607ff8+rec*8, 1, 1, 8}
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AC00, io, 0x482E60)
        local_3c = _Pair8(8, per_record_cells_offset(6))  # &0x2608010+rec*8
        FUN_004495b0(local_30, 0x47AC00, local_3c)
        local_3c.lo = circle_config_celladdr(9)          # &0x603798
        FUN_004495b0(local_30, 0x47ABF8, local_3c)
        local_3c.lo = circle_config_celladdr(8)          # &0x603790
        FUN_004495b0(local_30, 0x47ABF8, local_3c)
        local_3c.lo = circle_config_celladdr(7)          # &0x603788
        FUN_004495b0(local_30, 0x47ABF8, local_3c)
        local_3c.lo = circle_config_celladdr(6)          # &0x603780
        FUN_004495b0(local_30, 0x47ABF8, local_3c)
        local_3c.lo = circle_config_celladdr(5)          # &0x603778
        FUN_004495b0(local_30, 0x47ABF0, local_3c)
        if local_c != 0:
            local_30[0] = 0
            FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
            # {1, 0x6037a0, 1, max(local_c,0), 8}
            io = _iolist(circle_config_celladdr(10), local_c, 8)
            local_30[0] = 0
            FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABA8, io, 0x482E60)
        if spline_enable_flag.value != 0:
            local_30[0] = 0
            FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
            io = _iolist(circle_config_celladdr(4), 1, 8)  # {1, &0x603770, 1, 1, 8}
            local_30[0] = 0
            FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABF8, io, 0x482E60)
            local_3c.lo = circle_config_celladdr(3)      # &0x603768
            FUN_004495b0(local_30, 0x47ABF8, local_3c)
            local_3c.lo = circle_config_celladdr(2)      # &0x603760
            FUN_004495b0(local_30, 0x47ABF8, local_3c)
            local_3c.lo = circle_config_celladdr(1)      # &0x603758
            FUN_004495b0(local_30, 0x47ABF8, local_3c)
            local_3c = _Pair8(circle_config_celladdr(0), local_3c.hi)  # &0x603750
            FUN_004495b0(local_30, 0x47ABF8, local_3c)
            local_3c = _Pair8(8, per_record_cells_offset(0))  # &0x2607fe0+rec*8
            FUN_004495b0(local_30, 0x47AC80, local_3c)

        # ---- 0x42e52c-0x42e63e: circle point generation ----
        iVar6 = rec
        iVar4 = grid_point_count.value
        per_record_cells[rec + 9] = circle_config_block[5]  # *(0x2608028+rec*8) = 0x603778
        iVar5 = point_row_count.value
        local_8 = iVar4 + -1
        local_3d = C_47AC98 / local_8        # FDIVR: 0x47ac98/(d0-1)
        if row_subdivision_flag.value == 1:
            local_3d = local_3d * C_HALF     # FMUL [0x47ab38]
        in_ST2 = C_47AC90
        iVar1 = _idiv(local_10 + point_row_count.value + -1, point_row_count.value)
        if 0 < iVar1:
            fVar14 = math.cos(C_47AC90)      # FSINCOS: cos=ST0
            fVar15 = math.sin(C_47AC90)      #              sin=ST1
            e = iVar6 * REC_ELEM + 0         # &0x2658500 + iVar6*0x960 bytes
            fVar16 = fVar14 * circle_config_block[6] + circle_config_block[7]
            fVar15 = fVar15 * circle_config_block[6] + circle_config_block[8]
            while True:
                geometry_records[e] = circle_config_block[9]   # 0x603798
                geometry_records[e + 0xa8c] = circle_config_block[9]
                in_ST2 = local_3d + in_ST2
                in_ST6 = math.cos(in_ST2)
                in_ST5 = math.sin(in_ST2)
                fVar14 = circle_config_block[6] * in_ST5 + circle_config_block[8]
                geometry_records[e + 900] = fVar14
                geometry_records[e + 0xe10] = fVar15
                in_ST4 = circle_config_block[6] * in_ST6 + circle_config_block[7]
                geometry_records[e + 0x708] = in_ST4
                geometry_records[e + 0x1194] = fVar16
                e = e + iVar5
                iVar1 = iVar1 + -1
                fVar15 = fVar14
                fVar16 = in_ST4
                if not (0 < iVar1):
                    break

        # ---- 0x42e63e-0x42e70a: copy ring into spline table ----
        if spline_enable_flag.value != 0:
            local_44 = record_status_table[rec + 3]      # [0x2653828 + rec*4]
            rec_ab0 = rec * (0xab0 // 8)     # iVar1 = rec*0xab0 bytes
            rec_960 = rec * REC_ELEM         # iVar6 = rec*0x960 bytes
            fVar14 = C_47AC90
            if 0 < local_44:
                pe = rec_960 + 0xa8c         # &0x265d960 + rec*0x960
                qe = 9 + spline_param_dc.value + rec_ab0  # &0x25d4548 + dc*8
                re_ = 10 + rec_ab0           # &0x25d4550 + rec*0xab0
                iVar9 = local_44
                while True:
                    spline_records[re_] = circle_config_block[4]   # 0x603770
                    in_ST4 = math.cos(fVar14)
                    in_ST2 = math.sin(fVar14)
                    spline_records[re_ + 0x402] = circle_config_block[0] * in_ST2 + circle_config_block[3]
                    spline_records[re_ + 0x804] = circle_config_block[0] * in_ST4 + circle_config_block[2]
                    spline_records[qe] = geometry_records[pe]
                    spline_records[qe + 0x402] = geometry_records[pe + 900]
                    spline_records[qe + 0x804] = geometry_records[pe + 0x708]
                    iVar9 = iVar9 + -1
                    fVar14 = local_3d + fVar14
                    pe = pe + iVar5
                    qe = qe + 9
                    re_ = re_ + 9
                    if not (0 < iVar9):
                        break
            dc = spline_param_dc.value
            tail = 10 + iVar4 * 9 + rec_ab0  # &0x25d4508 + iVar4*0x48 + rec*0xab0
            spline_records[tail] = circle_config_block[4]    # 0x603770
            src = rec_960 + (local_44 + -1) * iVar5  # &0x2658500 + (local_44-1)*iVar5*8 + rec_960
            spline_records[tail + 0x402] = circle_config_block[3] - circle_config_block[0]
            spline_records[tail + 0x804] = circle_config_block[2]
            spline_records[8 + dc + rec_ab0] = geometry_records[src]  # &0x25d4500 + dc*8
            spline_records[8 + dc + rec_ab0 + 0x402] = geometry_records[src + 0xec4]   # &0x265a120
            spline_records[8 + dc + rec_ab0 + 0x804] = geometry_records[src + 0x1248]  # &0x265bd40
        # goto LAB_0042f039 (shared tail below)
        _tail(rec, local_c, local_10, iVar5)
        return

    # ---- else branch (geometry_kind_selector == 0): straight-line geometry
    local_30 = [0]
    FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
    local_30[0] = 0
    FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
    local_30[0] = 0
    io = _iolist(per_record_cells_offset(3), 1, 8)
    FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AC00, io, 0x482E60)
    local_3c = _Pair8(8, per_record_cells_offset(6))
    FUN_004495b0(local_30, 0x47AC00, local_3c)
    local_3c.lo = circle_config_celladdr(9)
    FUN_004495b0(local_30, 0x47ABF8, local_3c)
    local_3c.lo = circle_config_celladdr(8)
    FUN_004495b0(local_30, 0x47ABF8, local_3c)
    local_3c.lo = circle_config_celladdr(7)
    FUN_004495b0(local_30, 0x47ABF8, local_3c)
    local_3c.lo = circle_config_celladdr(6)
    FUN_004495b0(local_30, 0x47ABF8, local_3c)
    local_3c.lo = circle_config_celladdr(5)
    FUN_004495b0(local_30, 0x47ABF0, local_3c)
    if local_c != 0:
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
        io = _iolist(circle_config_celladdr(10), local_c, 8)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABA8, io, 0x482E60)
    if spline_enable_flag.value != 0:
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
        io = _iolist(circle_config_celladdr(4), 1, 8)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABF8, io, 0x482E60)
        local_3c.lo = circle_config_celladdr(3)
        FUN_004495b0(local_30, 0x47ABF8, local_3c)
        local_3c.lo = circle_config_celladdr(2)
        FUN_004495b0(local_30, 0x47ABF8, local_3c)
        local_3c.lo = circle_config_celladdr(1)
        FUN_004495b0(local_30, 0x47ABF8, local_3c)
        local_3c = _Pair8(circle_config_celladdr(0), local_3c.hi)
        FUN_004495b0(local_30, 0x47ABF8, local_3c)
        local_3c = _Pair8(8, per_record_cells_offset(0))
        FUN_004495b0(local_30, 0x47AC80, local_3c)
    # two count records (iolist ptrs 0x6034f0 / 0x603620)
    local_30[0] = 0
    io = _iolist(0x6034F0, grid_point_count.value, 8)
    FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABA8, io, 0x482E60)
    local_30[0] = 0
    io = _iolist(0x603620, grid_point_count.value, 8)
    FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABA8, io, 0x482E60)

    if spline_enable_flag.value != 0:
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
        io = _iolist(0x25D6558 + spline_param_dc.value * 8 + rec * 0xab0,
                     grid_point_count.value, 0x48)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABA8, io, 0x482E60)
        io = _iolist(0x25D8568 + spline_param_dc.value * 8 + rec * 0xab0,
                     grid_point_count.value, 0x48)
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABA8, io, 0x482E60)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47AB60, 0, 0x482E74)
        io = _iolist(0x25D6560 + rec * 0xab0, grid_point_count.value, 0x48)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABA8, io, 0x482E60)
        io = _iolist(0x25D8570 + rec * 0xab0, grid_point_count.value, 0x48)
        FUN_00449050(local_30, 0x21, 0x784FF00, 0x47ABA8, io, 0x482E60)
        if 0 < grid_point_count.value:
            # zero-fill spline_records row tables (unrolled-by-4 in native;
            # per-step +9 elements, both cursors, 0x42edfa-0x42ee64)
            for k in range(grid_point_count.value):
                spline_records[10 + rec * SPL_ELEM + k * 9] = circle_config_block[4]
                spline_records[9 + spline_param_dc.value + rec * SPL_ELEM + k * 9] = circle_config_block[4]

    # ---- LAB_0042ee7f: fill REC ring from the 0x6034e8 window ----
    local_34 = _idiv(local_10 + point_row_count.value + -1, point_row_count.value)
    if 0 < local_34:
        e = rec * REC_ELEM + 0xa8c        # &0x265d960 + rec*0x960
        w = 0                             # element offset into source_window_6034e8
        n = local_34
        while True:
            # per-step body (indices verified vs the unrolled pseudo body)
            geometry_records[e] = circle_config_block[9]
            geometry_records[e + -0xa8c] = circle_config_block[9]
            geometry_records[e + 900] = source_window_6034e8[w + 1]
            geometry_records[e + -0x708] = source_window_6034e8[w + 2]
            geometry_records[e + 0x708] = source_window_6034e8[w + 0x27]
            geometry_records[e + -900] = source_window_6034e8[w + 0x28]
            e = e + point_row_count.value
            n = n + -1
            w = w + 1
            if not (0 < n):
                break

    _tail(rec, local_c, local_10, point_row_count.value)


def _tail(rec, local_c, local_10, cc):
    """LAB_0042f039 .. end: shared straight-line/circular tail."""
    # ---- 0x42f039-0x42f0fd: z-level fill + carries ----
    fVar15 = circle_config_block[5] / cc   # FDIVR: 0x603778 / cc
    iVar4 = _idiv(local_10 + cc + -1, cc)
    if 0 < iVar4:
        e = rec * REC_ELEM                # &0x2658500 + rec*0x960
        n = iVar4
        while True:
            fVar14 = fVar15 + geometry_records[e]
            if local_c != 0:
                fVar14 = circle_config_block[11]      # 0x6037a8
            geometry_records[e + 0x1518] = fVar14
            fVar14 = fVar15 + geometry_records[e + 0xa8c]
            if local_c == 0:
                fVar16 = fVar14
            else:
                fVar16 = circle_config_block[11]
            geometry_records[e + 0x1fa4] = fVar16
            geometry_records[e + 0x189c] = geometry_records[e + 900]
            geometry_records[e + 9000] = geometry_records[e + 0xe10]   # 9000 == 0x2328
            geometry_records[e + 0x1c20] = geometry_records[e + 0x708]
            geometry_records[e + 0x26ac] = geometry_records[e + 0x1194]
            e = e + cc
            n = n + -1
            if not (0 < n):
                break

    # ---- 0x42f12a-0x42f23a: inner interpolation over rows ----
    rows = record_status_table[rec + 3]   # [0x2653828 + rec*4]
    iVar4 = 0                             # running element counter (EDI)
    if 0 < rows:
        row_base = rec * REC_ELEM         # rec*0x960 bytes
        n_rows = rows
        while True:
            iVar6 = 1                     # MOV ECX,1 (per-row element index)
            if 0 < cc:
                p7 = 10                   # &0x6037a0 (circle_config_block)
                n = cc
                while True:
                    iVar4 = iVar4 + 1     # INC EDI
                    e = row_base + iVar4 - 1
                    if iVar6 != 1:        # CMP ECX,1 ; JZ skip
                        geometry_records[e + 2] = fVar15 + geometry_records[e + 1]
                        geometry_records[e + 0xa8e] = fVar15 + geometry_records[e + 0xa8d]
                        geometry_records[e + 0x151a] = fVar15 + geometry_records[e + 0x1519]
                        geometry_records[e + 0x1fa6] = fVar15 + geometry_records[e + 0x1fa5]
                        if local_c != 0:
                            geometry_records[e + 2] = circle_config_block[p7]
                            geometry_records[e + 0xa8e] = circle_config_block[p7]
                            geometry_records[e + 0x151a] = circle_config_block[p7 + 1]
                            geometry_records[e + 0x1fa6] = circle_config_block[p7 + 1]
                        geometry_records[e + 0x386] = geometry_records[e + 0x385]
                        geometry_records[e + 0xe12] = geometry_records[e + 0xe11]
                        geometry_records[e + 0x189e] = geometry_records[e + 0x189d]
                        geometry_records[e + 0x232a] = geometry_records[e + 0x2329]
                        geometry_records[e + 0x70a] = geometry_records[e + 0x709]
                        geometry_records[e + 0x1196] = geometry_records[e + 0x1195]
                        geometry_records[e + 0x1c22] = geometry_records[e + 0x1c21]
                        geometry_records[e + 0x26ae] = geometry_records[e + 0x26ad]
                    iVar6 = iVar6 + 1
                    p7 = p7 + 1
                    n = n + -1
                    if not (0 < n):
                        break
            n_rows = n_rows + -1
            if not (0 < n_rows):
                break

    # ---- 0x42f23a-0x42f637: debug report (1 < iteration_complete_flag) ----
    if 1 < iteration_complete_flag.value:
        local_30 = [0]
        tok = _Pair8(rec, 0)              # CONCAT44(hi, rec)
        FUN_00444f80(local_30, 0x42, 0x784FF00, 0x47AB18, tok, 0x482E1C)
        local_30[0] = 0
        FUN_00444f80(local_30, 0x42, 0x784FF00, 0x47AB60, 0, 0x482DE0)
        local_c = 1
        if 0 < local_10:
            iVar6 = 8                     # byte offset into the record
            n = local_10
            while True:
                tok = _Pair8(local_c, tok.hi)
                local_30[0] = 0
                FUN_00444f80(local_30, 0x42, 0x784FF00, 0x47AB20, tok, 0x482DA8)
                row = rec * REC_ELEM + local_c
                for coloff in (-1, 0xa8b, 0x1517, 0x1f3b, 0xec3, 0xd8f,
                               0x181b, 0x22e7, 0x707, 0x1193, 0x1c1f):
                    cell = [geometry_records[row + coloff]]
                    FUN_004455e0(local_30, 0x47ABB8, cell)
                cell = [geometry_records[row + 0x26ab]]
                FUN_004455e0(local_30, 0x47ABD0, cell)
                local_c = local_c + 1
                iVar6 = iVar6 + 8
                n = n + -1
                if not (0 < n):
                    break

    # ---- 0x42f637-0x42f7e7: spline interpolation (spline_enable_flag != 0)
    if spline_enable_flag.value != 0:
        iVar6 = 1
        if 0 < grid_point_count.value:
            local_34 = spline_param_dc.value + -2
            rec_ab0 = rec * SPL_ELEM
            le = 10 + rec_ab0             # &0x25d4550 + rec*0xab0
            fVar15 = F_1_0 / (spline_param_dc.value + -1)   # FDIVR FLOAT 0x47ac88
            pe2 = 9 + spline_param_dc.value + rec_ab0       # pdVar11
            iVar5 = grid_point_count.value
            while True:
                in_ST2 = fVar15 * (spline_records[pe2] - spline_records[le])
                in_ST3 = fVar15 * (spline_records[pe2 + 0x402] - spline_records[le + 0x402])
                in_ST4 = fVar15 * (spline_records[pe2 + 0x804] - spline_records[le + 0x804])
                if 0 < local_34:
                    iVar1 = local_34
                    e = 1 + iVar6 * 9 + rec_ab0   # &0x25d4508 + iVar6*0x48
                    n = iVar1
                    while True:
                        spline_records[e + 1] = in_ST2 + spline_records[e]
                        spline_records[e + 0x403] = in_ST3 + spline_records[e + 0x402]
                        spline_records[e + 0x805] = in_ST4 + spline_records[e + 0x804]
                        e = e + 1
                        n = n + -1
                        if not (0 < n):
                            break
                iVar6 = iVar6 + 1
                le = le + 9
                pe2 = pe2 + 9
                iVar5 = iVar5 + -1
                if not (0 < iVar5):
                    break

        # ---- 0x42f7e7-0x42f989: spline debug dump ----
        if 1 < iteration_complete_flag.value:
            local_30 = [0]
            cell = [rec]
            FUN_00444f80(local_30, 0x42, 0x784FF00, 0x47AB18, cell, 0x482D64)
            if 0 < grid_point_count.value:
                iVar5 = 0x48              # byte offset into the record
                iVar6 = grid_point_count.value
                while True:
                    mx = spline_param_dc.value if 0 <= spline_param_dc.value else 0
                    io = _iolist(0x25D4508 + rec * 0xab0 + iVar5, mx, 8)
                    local_30[0] = 0
                    FUN_00444f80(local_30, 0x42, 0x784FF00, 0x47ABA8, io, 0x482D30)
                    io = _iolist(0x25D6518 + rec * 0xab0 + iVar5, mx, 8)
                    local_30[0] = 0
                    FUN_00444f80(local_30, 0x42, 0x784FF00, 0x47ABA8, io, 0x482D30)
                    io = _iolist(0x25D8528 + rec * 0xab0 + iVar5, mx, 8)
                    local_30[0] = 0
                    FUN_00444f80(local_30, 0x42, 0x784FF00, 0x47ABA8, io, 0x482D30)
                    iVar5 = iVar5 + 0x48
                    iVar6 = iVar6 + -1
                    if not (0 < iVar6):
                        break
    return


def per_record_cells_offset(k):
    # byte address 0x2607fe0 + k*8 as an opaque token for iolist descriptors
    return 0x2607FE0 + k * 8


def circle_config_celladdr(k):
    # byte address 0x603750 + k*8 as an opaque token for pair cells/iolists
    return 0x603750 + k * 8


FUN_0042e065 = geometry_record_writer  # legacy alias used by FUN_00427070
