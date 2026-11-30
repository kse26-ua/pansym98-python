"""panel_geometry_process (FUN_0043b8a1) — panel geometry driver
(strip copies, block intersection scans, min search, panel emission with
guarded interpolation, least-squares fill, table writeback, report),
literal-readable translation of Pansym98.exe code at 0x43b8a1.

Native address range: 0x43b8a1 .. 0x43e5b2 (exclusive end), 11537 addresses,
252 basic blocks (Ghidra 12.2).
Native signature:  void panel_geometry_process()  [unknown; body shows
                   void panel_geometry_process(int *param_1,int *param_2)  [cdecl,
                   RET 0x8]]
Callers:           0x43a7d9.
Callees:           block_candidate_pack_normals (0x443caf, clean), ray_block_intersect_scan (0x44400f,
                   clean), even_arc_resample_curve (0x434cc3, clean),
                   guarded_linear_interpolate (0x4346ae, clean), formatted_write
                   (0x444f80, clean, lazy), x87_sqrt (0x44c058, clean,
                   ST0 arg), decimate_and_resample_curve (0x42acaa, clean),
                   write_record_value (0x4455e0, clean, lazy), emit_grid_interpolate
                   (0x440def, clean).

Constants (banked in prior iterations): double@0x47ab10 = 1e-5,
double@0x47ab40 = 1.0, double@0x47ab50 = 0.0, double@0x47abd8 = 100.0.
UNRESOLVED runtime values: double@0x47ac40 (strip fill constant),
double@0x47ac38/0x47ac3c (initial best value CONCAT44(0x47ac3c,0x47ac38)),
tokens @0x47ab20, @0x47ab18, @0x483384.

VERIFIED DIVERGENCES from Ghidra pseudo (all translated per assembly;
evidence: capstone disassembly of the PE image at 0x43c2a0/0x43c5a0/
0x43ca30/0x43d170/0x43d2f0/0x43d580, saved in evidence/s1_iter12_*.txt):
D1. Panel-1 interp#1 accept gate (0x43c668): FCOMP [EBP-0x90]; AND AH,0x41;
    JNP 0x43c7e4 (target = dec ebx, skipping the whole emit for this
    element). JNP is taken iff out <= d2 ordered, so the emit block runs
    iff out > d2 (ordered) OR NaN. Ghidra renders the emit iff
    out <= d2 or NaN -- inverted on the ordered case.
D2. Second collection loop (0x43ca51): FCOMP [EAX+0x320]; AND AH,0x41;
    JNP 0x43ca6a (loop latch). Collect iff elem > pivot (strictly,
    ordered) or NaN. Ghidra renders collect iff elem <= pivot or NaN --
    inverted.
D3. Emit-region copy-back (loop top 0x43cde2): native EAX is LEA'd ONCE
    before the loop (EAX = 0x24f8ae0 + (local_3c+1)*8) and NEVER advanced;
    only the destination EDX slides. The six EAX-relative source fields
    are the FIXED row local_3c at elements {0,2400,4800,600,3000,5400}.
    Ghidra's puVar22 advances +1 per iteration -- translated per
    assembly (fixed source row).
D4. x87_sqrt ST0 argument in the min-search loop (0x43c3c9..0x43c3f4):
    the native x87 sequence (FST/FSTP ST1..ST4 shuffle) computes a SUM OF
    THREE SQUARES: (STRIP_B1[k-1] - NEAREST_CELL)^2 + (STRIP_B1[k-1-2400] -
    CAND_PACK_MERGE[0])^2 + (STRIP_B1[k-1+2400] - bits(NEAREST_PTR_BITS ptr))^2. Ghidra
    renders only the first two squares plus a dead in_ST2 third term.
D5. Merge once-latch: native overwrites [EBP-0x48] (the SETNZ
    local_38!=1 flag) with 1 after the first merge, so the merge runs at
    most once. Ghidra models this with a separate bVar5 bool; translated
    with the native flag38 slot semantics (functionally identical).
D6. Keep-min update gate (0x43c3f4): native updates iff NOT(fVar26 >
    best) strictly ordered -- <= or unordered/NaN also updates. Ghidra
    renders plain <=. Translated with the not-greater idiom (NaN-safe).
Verified matches (spot-checked store-by-store against the annotated
listing): all of sections 1-3, 6, 8's panel gates (0x43c56e JP = ordered
<= body; 0x43c58d JNZ body = dVar1 <= elem+1200), the panel-exit gates
(0x43c80f JNP: exit iff c0 < lo ordered; 0x43c828 JE: exit iff c0 > hi
ordered), both plain-store offset sets ({0,2400,4800} pass 1 and
{1200,2400,4800} pass 2), the merge gate (0x43c30b JNE to latch: extra
store iff fVar26 > dVar2 strictly) and merge gate 1 (0x43c0fd JNP: store
iff fVar26 < CAND_PACK_MERGE[0] ordered), the merge-entry gate (found==1 &&
flag38==0 && CAND_PACK_MERGE[0] <= fVar26 ordered, SETZ semantics include
equality), the interp#2/interp#4 stores (UNCONDITIONAL; the je targets
skip only the out=d2/d3 clamp -- Ghidra correct), all four guarded_linear_interpolate
call field mappings in both panels, both collection-loop-1 gates, the
panel-2 break gate (break iff dVar2 <= out), the found-collection gates
(0x43c85c JNP: exit iff c0 < lo; 0x43c875 JE: exit iff c0 > hi), the
section-12 int-table copies (incl. the two different SLOT_TABLE base
cursors: STRIDE_TABLE[0]-based descending in the iVar17<0 arm, iVar19-based
ascending in the else arm), and every unrolled copy loop in sections
10-18. The (x, v) interp pairs: panel 1: (0,1800)/(1200,3000),
(0,2400)/(1200,3600), (0,4200)/(1200,5400), (0,4800)/(1200,6000);
panel 2: (0,2400)/(1200,3600), (0,4800)/(1200,6000), (0,1800)/(1200,3000),
(0,4200)/(1200,5400) -- all vs PANEL_SOURCE element local_a4.

Region model: one sparse double array per named native base; fixed-byte
aliases are documented (0x24fb058 = STRIP_B elem 1200, 0x24ffb58 = +2400,
0x2504658 = +4800, 0x24ea9e0 = STRIP_A elem 1, 0x24ecf58 = STRIP_A1
elem 1519, 0x24f8ae0 = STRIP_B elem 1, 0x6524d8/0x6527f8 = CAND_PACK
elems 100/200, 0x6524e0/0x652800 = CAND_PACK_MERGE elems 100/200, 0x652e38 =
MERGED_PACK elem 101, 0x653478 = MERGED_PACK elem 301, 0x654420 = KEEP_POINTS elem 1,
0x654738/0x654740 = KEEP_POINTS elems 100/101, 0x24ef4d8 = STRIP_B1 elem -1,
0x63c8b8..0x63cea8 knot table = 38-elem stride views of T63CEF0_knots).
float10 modelled as binary64. C IDIV truncates toward zero (_idiv).
- x87_sqrt ST0 return: the min-search loop consumes the FSQRT result from
  ST0; the clean sqrt_wait_stub models the ST0 argument but returns None
  (tree-wide convention) -- the harness injects the double (e.g. math.sqrt
  of the argument) before exercising this loop. UNRESOLVED until the x87
  ST0 return channel is modelled.


Moved from the flat ``port_sync/FUN_0043b8a1.py`` to
``pansym/geometry/panel_geometry_process.py`` (deep-refactor step 22,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043b8a1.py``
is now a module-alias transition shim resolving to this
module object."""

import math
import struct

from pansym.geometry.decimate_and_resample_curve import decimate_and_resample_curve   # native 0x42acaa (clean)
from pansym.geometry.interpolation import even_arc_resample_curve       # native 0x434cc3 (clean)
from pansym.geometry.interpolation import guarded_linear_interpolate    # native 0x4346ae (clean)
from pansym.geometry.emit_grid_interpolate import emit_grid_interpolate         # native 0x440def (clean)
# formatted_write (FUN_00444f80) and write_record_value (FUN_004455e0) are
# imported lazily in the epilogue: their top-level chains run through the
# pre-existing FUN_00478970 missing-alias seam (another stream's range);
# lazy imports keep this module importable out of order.
from pansym.geometry.block_candidate_pack_normals import block_candidate_pack_normals  # native 0x443caf (clean)
from pansym.geometry.ray_block_intersect_scan import ray_block_intersect_scan      # native 0x44400f (clean)
from pansym.native.crtmath import sqrt_wait_stub as x87_sqrt    # native 0x44c058 (clean; ST0 arg, sqrt)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

C_ZERO = 0.0               # double @ 0x47ab50
C_ONE = 1.0                # double @ 0x47ab40
C_100 = 100.0              # double @ 0x47abd8
STRIP_FILL_CONSTANT = 0.0             # double @ 0x47ac40 (UNRESOLVED runtime value)
INITIAL_BEST = 0.0              # double @ 0x47ac38 (UNRESOLVED; hi dword INITIAL_BEST_HI)
INITIAL_BEST_HI = 0             # dword @ 0x47ac3c

TOKEN_47AB20 = object()      # @ 0x47ab20
TOKEN_47AB18 = object()      # @ 0x47ab18
TOKEN_483384 = object()      # @ 0x483384
TOKEN_6009CC = object()      # @ 0x6009cc (opaque context token for 443caf/44400f)


def _i32(x):
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _idiv(a, b):
    # x86 IDIV: truncation toward zero
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def _bits2dbl(lo, hi):
    return struct.unpack('<d', struct.pack('<II', lo & 0xFFFFFFFF,
                                           hi & 0xFFFFFFFF))[0]


class _F64:
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        self.cells[idx] = float(v)


class _IArr:
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0)

    def __setitem__(self, idx, v):
        self.cells[idx] = _i32(v)


class _Pair32:
    """Two-dword cell (CONCAT44(hi, lo) slots / raw pointer bits)."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo=0, hi=0):
        self.lo = lo
        self.hi = hi


class _View:
    """Offset view of an _F64Arr (aliases a fixed-element shifted base)."""

    __slots__ = ("base", "off")

    def __init__(self, base, off):
        self.base = base
        self.off = off

    def __getitem__(self, idx):
        return self.base[self.off + idx]

    def __setitem__(self, idx, v):
        self.base[self.off + idx] = v


# ---- double regions ------------------------------------------------------
SRC_RECORDS_12F = _SF64Arr(0x26738F8)     # @ 0x26738f8 (12-field source records) (arena-backed: shared native array)
SRC_RECORDS_7F = _SF64Arr(0x26A2698)       # @ 0x26a2698 (7-field records) (arena-backed: shared native array)
PANEL_RECORDS_7F = _SF64Arr(0x6344D8)       # @ 0x6344d8 (7 fields {1,601,...,3601}) (arena-backed: shared native array)
STRIP_A = _SF64Arr(0x24EA9D8)     # @ 0x24ea9d8 (12-field strip {1+600j}) (arena-backed: shared native array)
STRIP_A1 = _SF64Arr(0x24EA9E0)     # @ 0x24ea9e0 (== STRIP_A element 1) (arena-backed: shared native array)
STRIP_A_TAIL = _SF64Arr(0x24ECF58)     # @ 0x24ecf58 (== STRIP_A1 element 1519) (arena-backed: shared native array)
PANEL_SOURCE = _SF64Arr(0x24EBCA0)     # @ 0x24ebca0 (panel source records) (arena-backed: shared native array)
STRIP_B1 = _SF64Arr(0x24EF4E0)     # @ 0x24ef4e0 (== STRIP_A1 element 2400) (arena-backed: shared native array)
STRIP_B0 = _View(STRIP_B1, -1)     # @ 0x24ef4d8
STRIP_B = _SF64Arr(0x24F8AD8)     # @ 0x24f8ad8 (12-field strip {1+600j}) (arena-backed: shared native array)
STRIP_B1V = _View(STRIP_B, 1)      # @ 0x24f8ae0
EMIT_STRIP = _SF64Arr(0x24F9D98)     # @ 0x24f9d98 (panel-2 emit strip) (arena-backed: shared native array)
INTERSECT_Y = _SF64Arr(0x24FD5D8)     # @ 0x24fd5d8 (intersect y values) (arena-backed: shared native array)

CAND_PACK = _SF64Arr(0x6521B8)       # @ 0x6521b8 (fields {0,100,200}) (arena-backed: shared native array)
CAND_PACK_MERGE = _SF64Arr(0x6521C0)       # @ 0x6521c0 (fields {0,100,200}) (arena-backed: shared native array)
NEAREST_CELL = _SF64(0x6524E0)                   # @ 0x6524e0 (double cell) (arena-backed: shared native cell)
NEAREST_PTR_BITS = _Pair32()                # @ 0x652800 (raw pointer bits)
MERGED_PACK = _SF64Arr(0x652B18)       # @ 0x652b18 (fields {0,100,...,500}) (arena-backed: shared native array)
CAND_PACK_HI = _View(CAND_PACK, 200)      # @ 0x6527f8
MERGED_PACK_LO = _View(MERGED_PACK, 101)      # @ 0x652e38
MERGED_PACK_HI = _View(MERGED_PACK, 301)      # @ 0x653478
PIVOT_RECORD = _SF64Arr(0x653160)       # @ 0x653160 (per-pass pivot record) (arena-backed: shared native array)
KEEP_POINTS = _SF64Arr(0x654418)       # @ 0x654418 (fields {0,100}) (arena-backed: shared native array)
LEAD_FILL_SRC = _SF64Arr(0x653DE0)       # @ 0x653de0 (fields {0,100,200}) (arena-backed: shared native array)
KNOT_SCRATCH = _SF64Arr(0x654A60)       # @ 0x654a60 (arena-backed: shared native array)
KEEP_POINTS_LO = _View(KEEP_POINTS, 1)        # @ 0x654420 (callee array base)
KEEP_POINTS_HI = _View(KEEP_POINTS, 101)      # @ 0x654740

KEEP_POINTS_LO_CELL = _SF64(0x654420)             # @ 0x654420 scalar view (arena-backed: shared native cell)
KEEP_POINTS_HI_CELL = _SF64(0x654740)             # @ 0x654740 scalar view (arena-backed: shared native cell)
KNOT_OUT_0 = _SF64(0x63F380)                   # @ 0x63f380 (arena-backed: shared native cell)
KNOT_OUT_1 = _SF64(0x63F388)                   # @ 0x63f388 (arena-backed: shared native cell)
KNOT_OUT_2 = _SF64(0x63F390)                   # @ 0x63f390 (arena-backed: shared native cell)
KNOT_OUT_3 = _SF64(0x63F398)                   # @ 0x63f398 (arena-backed: shared native cell)
KNOT_OUT_4 = _SF64(0x63F3A0)                   # @ 0x63f3a0 (arena-backed: shared native cell)
KNOT_OUT_5 = _SF64(0x63F3A8)                   # @ 0x63f3a8 (arena-backed: shared native cell)
KNOT_RECORDS = _SF64Arr(0x63CEF0)       # @ 0x63cef0 (30-elem records) (arena-backed: shared native array)
KNOT_TABLE = _SF64Arr(0x63C8B8)       # @ 0x63c8b8 (knot table, 38-elem stride) (arena-backed: shared native array)
PANEL_TABLE = _SF64Arr(0x1DC3C18)     # @ 0x1dc3c18 (arena-backed: shared native array)
FILL_TABLE = _SF64Arr(0x1DC6198)     # @ 0x1dc6198 (arena-backed: shared native array)

SCAN_SCRATCH = _SF64Arr(0x24E4800)     # @ 0x24e4800 (ray_block_intersect_scan scratch block; (arena-backed: shared native array)
                                   #  0x24e4818 = elem 3, 0x24e4820 = elem 4,
                                   #  0x24e4808 = elem 1, 0x24e4828 = elem 5,
                                   #  0x24e4810 = elem 2)
INTERP_OUT = _SF64(0x6009B8)                   # @ 0x6009b8 (interp out cell) (arena-backed: shared native cell)
INTERP_X = _SF64(0x6009C0)                   # @ 0x6009c0 (interp x cell) (arena-backed: shared native cell)
HIT_V0 = _SF64(0x675520)                   # @ 0x675520 (arena-backed: shared native cell)
HIT_V1 = _SF64(0x675528)                   # @ 0x675528 (arena-backed: shared native cell)
HIT_V2 = _SF64(0x675530)                   # @ 0x675530 (arena-backed: shared native cell)

# ---- int regions ---------------------------------------------------------
BLOCK_START = _SI32Arr(0x26C58E8)       # @ 0x26c58e8 (arena-backed: shared native array)
BLOCK_END = _SI32Arr(0x26C5980)       # @ 0x26c5980 (arena-backed: shared native array)
BLOCK_KIND = _SI32Arr(0x26C5B48)       # @ 0x26c5b48 (arena-backed: shared native array)
BLOCK_LOCAL_KIND = _SI32Arr(0x63C81C)         # @ 0x63c81c (arena-backed: shared native array)
STRIDE_TABLE = _SI32Arr(0x24E2E00)       # @ 0x24e2e00 (arena-backed: shared native array)
KIND_FLAG_TABLE = _SI32Arr(0x24E30D0)       # @ 0x24e30d0 (arena-backed: shared native array)
STRIDE_KIND_TABLE = _SI32Arr(0x24E33A0)       # @ 0x24e33a0 (arena-backed: shared native array)
AUX_TABLE = _SI32Arr(0x24E3670)       # @ 0x24e3670 (arena-backed: shared native array)
SPAN_TABLE = _SI32Arr(0x24E41B0)       # @ 0x24e41b0 (arena-backed: shared native array)
SLOT_TABLE = _SI32Arr(0x1E05B00)       # @ 0x1e05b00 (arena-backed: shared native array)
RECORD_COUNT = [0]                 # @ 0x26c58e0 (int scalar)
SLOT_SCALAR = [0]                 # @ 0x26c5be4 (int scalar; [idx] view below)
FILL_CURSOR = [0]                 # @ 0x26c5c80 (int scalar)
PASS_SCAN_CURSOR = [0]                 # @ 0x6009c8 (int scratch)
HIT_FLAG = [0]                     # @ 0x24e47f8 (int flag)


def _interp(v0, x0, v1, x1, q):
    """One guarded_linear_interpolate call with the 0x6009b8 out cell (native
    args p1..p6 = &v0 &x0 &v1 &x1 &q &0x6009b8 pushed right-to-left)."""
    out = [INTERP_OUT.value]
    guarded_linear_interpolate([v0], [x0], [v1], [x1], [q], out)
    INTERP_OUT.value = out[0]
    return out[0]


def _collect_gate_le(a, b):
    # first collection gate: collect iff a <= b ordered OR NaN
    # (native: JE-skip iff a > b strictly ordered)
    if math.isnan(a) or math.isnan(b):
        return True
    return a <= b


def panel_geometry_process(param_1, param_2):
    local_14 = param_1[0]
    local_10 = 0
    local_18 = BLOCK_START[local_14]
    local_1c = BLOCK_END[local_14]
    local_20 = BLOCK_LOCAL_KIND[local_14]
    iVar12 = (local_1c - local_18) + 1
    # ---- section 1: 12-field copy SRC_RECORDS_12F -> STRIP_A (0x43b903)
    if 0 < iVar12:
        for _k in range(iVar12):
            local_10 = local_10 + 1
            _s = local_18 + _k
            STRIP_A[1 + _k] = SRC_RECORDS_12F[_s]
            STRIP_A[1 + _k + 2401] = SRC_RECORDS_12F[_s + 7996]
            STRIP_A[1 + _k + 4801] = SRC_RECORDS_12F[_s + 15992]
            STRIP_A[1 + _k + 601] = SRC_RECORDS_12F[_s + 1999]
            STRIP_A[1 + _k + 3001] = SRC_RECORDS_12F[_s + 9995]
            STRIP_A[1 + _k + 5401] = SRC_RECORDS_12F[_s + 17991]
            STRIP_A[1 + _k + 1201] = SRC_RECORDS_12F[_s + 3998]
            STRIP_A[1 + _k + 3601] = SRC_RECORDS_12F[_s + 11994]
            STRIP_A[1 + _k + 6001] = SRC_RECORDS_12F[_s + 19990]
            STRIP_A[1 + _k + 1801] = SRC_RECORDS_12F[_s + 5997]
            STRIP_A[1 + _k + 4201] = SRC_RECORDS_12F[_s + 13993]
            STRIP_A[1 + _k + 6601] = SRC_RECORDS_12F[_s + 21989]
    # ---- section 2: 7-field copy SRC_RECORDS_7F -> PANEL_RECORDS_7F (0x43b9c5/0x43bb11)
    if 0 < iVar12:
        for _k in range(iVar12):
            _s = local_18 + _k
            PANEL_RECORDS_7F[1 + _k] = SRC_RECORDS_7F[_s]
            PANEL_RECORDS_7F[1 + _k + 600] = SRC_RECORDS_7F[_s + 1999]
            PANEL_RECORDS_7F[1 + _k + 1200] = SRC_RECORDS_7F[_s + 3998]
            PANEL_RECORDS_7F[1 + _k + 1800] = SRC_RECORDS_7F[_s + 5997]
            PANEL_RECORDS_7F[1 + _k + 2400] = SRC_RECORDS_7F[_s + 7996]
            PANEL_RECORDS_7F[1 + _k + 3000] = SRC_RECORDS_7F[_s + 9995]
            PANEL_RECORDS_7F[1 + _k + 3600] = SRC_RECORDS_7F[_s + 11994]
    # ---- section 3: 12-field copy SRC_RECORDS_12F -> STRIP_B (0x43bba4)
    iVar18 = 0
    local_24 = param_2[0]
    local_28 = local_24 + 1            # &DAT_026c58ec + local_24 (int units)
    iVar12 = (BLOCK_END[local_24] - BLOCK_START[local_24]) + 1
    if 0 < iVar12:
        _base = BLOCK_START[local_24]
        for _k in range(iVar12):
            iVar18 = iVar18 + 1
            _s = _base + _k
            STRIP_B[1 + _k] = SRC_RECORDS_12F[_s]
            STRIP_B[1 + _k + 2401] = SRC_RECORDS_12F[_s + 7996]
            STRIP_B[1 + _k + 4801] = SRC_RECORDS_12F[_s + 15992]
            STRIP_B[1 + _k + 601] = SRC_RECORDS_12F[_s + 1999]
            STRIP_B[1 + _k + 3001] = SRC_RECORDS_12F[_s + 9995]
            STRIP_B[1 + _k + 5401] = SRC_RECORDS_12F[_s + 17991]
            STRIP_B[1 + _k + 1201] = SRC_RECORDS_12F[_s + 3998]
            STRIP_B[1 + _k + 3601] = SRC_RECORDS_12F[_s + 11994]
            STRIP_B[1 + _k + 6001] = SRC_RECORDS_12F[_s + 19990]
            STRIP_B[1 + _k + 1801] = SRC_RECORDS_12F[_s + 5997]
            STRIP_B[1 + _k + 4201] = SRC_RECORDS_12F[_s + 13993]
            STRIP_B[1 + _k + 6601] = SRC_RECORDS_12F[_s + 21989]
    # ---- section 4: block_candidate_pack_normals + panel geometry (0x43bc43..0x43bcf5)
    local_2c = iVar18
    _h10 = [local_10]
    block_candidate_pack_normals(_h10, TOKEN_6009CC)
    local_10 = _h10[0]
    iVar12 = BLOCK_KIND[local_24]
    local_30 = STRIDE_TABLE[iVar12]
    if KIND_FLAG_TABLE[iVar12] == 0:
        local_30 = STRIDE_TABLE[iVar12 + 1]
    local_38 = STRIDE_KIND_TABLE[iVar12]
    local_34 = _idiv(iVar18, local_30)
    iStack_60 = 1
    local_3c = (local_30 + (1 if local_30 < 0 else 0)) >> 1
    local_40 = 0
    flag38 = 1 if local_38 != 1 else 0          # [EBP-0x48] (SETNZ)
    found_flag = 0                              # [EBP-0x44]
    local_50 = local_30
    if flag38 == 0:
        local_50 = local_3c
    local_54 = 1 if local_34 < 1 else 0         # SETLE
    # ---- section 5: two ray_block_intersect_scan passes (0x43bcf5..0x43bf66)
    local_44 = 0
    while True:
        local_5c = (local_50 - iStack_60) + 1
        if 0 < local_5c:
            local_64 = iStack_60               # elem cursor into STRIP_B
            for _ in range(local_5c):
                found1 = False
                if local_54 == 0:
                    puVar22 = local_64
                    iVar12 = local_34
                    while 0 < iVar12:
                        _s = puVar22
                        SCAN_SCRATCH[3] = STRIP_B[_s]
                        SCAN_SCRATCH[0] = STRIP_B[_s + 600]
                        SCAN_SCRATCH[4] = STRIP_B[_s + 2400]
                        SCAN_SCRATCH[1] = STRIP_B[_s + 3000]
                        SCAN_SCRATCH[5] = STRIP_B[_s + 4800]
                        SCAN_SCRATCH[2] = STRIP_B[_s + 5400]
                        ray_block_intersect_scan(TOKEN_6009CC)
                        if HIT_FLAG[0] != 0:
                            local_40 = local_40 + 1
                            found_flag = 1
                            CAND_PACK[local_40] = HIT_V0.value
                            CAND_PACK[local_40 + 100] = HIT_V1.value
                            CAND_PACK[local_40 + 200] = HIT_V2.value
                            found1 = True
                            break              # goto LAB_0043be19
                        puVar22 = puVar22 + local_30
                        iVar12 = iVar12 - 1
                if not found1:
                    local_40 = local_40 + 1
                    CAND_PACK[local_40] = STRIP_B[local_64]
                    CAND_PACK[local_40 + 100] = STRIP_B[local_64 + 2400]
                    CAND_PACK[local_40 + 200] = STRIP_B[local_64 + 4800]
                # LAB_0043be19: loop tail
                local_64 = local_64 + 1
                PASS_SCAN_CURSOR[0] = iStack_60
                iStack_60 = iStack_60 + 1
        # pass 2 scan (0x43be5f): from STRIP_B element 1200 + G009c8
        found2 = False
        if local_54 == 0:
            puVar22 = 1200 + PASS_SCAN_CURSOR[0]
            iVar18 = local_34
            while 0 < iVar18:
                _s = puVar22
                SCAN_SCRATCH[3] = STRIP_B[_s]
                SCAN_SCRATCH[0] = STRIP_B[_s + 600]
                SCAN_SCRATCH[4] = STRIP_B[_s + 2400]
                SCAN_SCRATCH[1] = STRIP_B[_s + 3000]
                SCAN_SCRATCH[5] = STRIP_B[_s + 4800]
                SCAN_SCRATCH[2] = STRIP_B[_s + 5400]
                ray_block_intersect_scan(TOKEN_6009CC)
                if HIT_FLAG[0] != 0:
                    local_40 = local_40 + 1
                    found_flag = 1
                    CAND_PACK[local_40] = HIT_V0.value
                    CAND_PACK[local_40 + 100] = HIT_V1.value
                    CAND_PACK[local_40 + 200] = HIT_V2.value
                    found2 = True
                    break                      # goto LAB_0043bf44
                puVar22 = puVar22 + local_30
                iVar18 = iVar18 - 1
            if not found2:
                local_40 = local_40 + 1
                CAND_PACK[local_40] = STRIP_B[1200 + iStack_60]
                CAND_PACK[local_40 + 100] = STRIP_B[2400 + iStack_60]
                CAND_PACK[local_40 + 200] = STRIP_B[4800 + iStack_60]
        # LAB_0043bf44
        if flag38 != 0:
            break
        local_44 = local_44 + 1
        iStack_60 = local_50 + 1
        local_50 = local_30
        if not (local_44 < 2):
            break
    if found_flag == 0:
        return
    # ---- section 6: CAND_PACK_MERGE record memmove (0x43bf66..0x43c051)
    iVar12 = local_30 + 1
    if flag38 != 0 and 0 < iVar12:
        for _k in range(iVar12):
            CAND_PACK_MERGE[iVar12 + _k] = CAND_PACK_MERGE[_k]
            CAND_PACK_MERGE[iVar12 + _k + 100] = CAND_PACK_MERGE[_k + 100]
            CAND_PACK_MERGE[iVar12 + _k + 200] = CAND_PACK_MERGE[_k + 200]
    if flag38 == 0:
        iVar12 = local_3c + 1
    # ---- section 7: scan/merge loop (0x43c051..0x43c37a)
    local_3c = STRIDE_TABLE[BLOCK_KIND[local_14]]
    local_40 = _idiv(local_10, local_3c)
    bVar5 = False                            # D5 once-latch (flag38 slot)
    local_50 = 0
    dVar2 = CAND_PACK[iVar12]                  # local_64/iStack_60 dwords pair
    iVar18 = local_40 + 1
    local_6c = 1
    if 0 < iVar18:
        pdStack_70 = 0                       # elem cursor into STRIP_A1
        local_74 = 1520 + (1 - local_3c)     # elem cursor (0x24ecf58 alias)
        iVar19 = iVar18
        while True:
            dVar1 = STRIP_A1[pdStack_70]
            if local_6c == iVar18:
                dVar1 = STRIP_A_TAIL[(1 - local_3c) + (local_6c - 1) * local_3c]
            fVar26 = dVar1
            store_block = False
            if fVar26 < CAND_PACK_MERGE[0]:          # 0x43c0fd JNP: ordered <
                store_block = True
            else:
                # merge gate (0x43c113): once; iff found==1 && flag38==0
                if found_flag == 1 and (not bVar5) and \
                        CAND_PACK_MERGE[0] <= fVar26:
                    bVar5 = True
                    flag38 = 1               # D5: native latches [EBP-0x48]
                    if 0 < iVar12:
                        for _k in range(iVar12):
                            local_50 = local_50 + 1
                            MERGED_PACK[local_50] = CAND_PACK_MERGE[iVar12 + _k]
                            MERGED_PACK_LO[local_50] = CAND_PACK_MERGE[_k]
                            MERGED_PACK[local_50 + 100] = \
                                CAND_PACK_MERGE[iVar12 + _k + 100]
                            MERGED_PACK_LO[local_50 + 100] = CAND_PACK_MERGE[_k + 100]
                            MERGED_PACK[local_50 + 200] = \
                                CAND_PACK_MERGE[iVar12 + _k + 200]
                            MERGED_PACK_LO[local_50 + 200] = CAND_PACK_MERGE[_k + 200]
                # LAB_0043c2fc (0x43c30b JNE to latch)
                if dVar2 < fVar26:
                    store_block = True
            if store_block:
                local_50 = local_50 + 1
                MERGED_PACK[local_50] = dVar1
                MERGED_PACK_LO[local_50] = dVar1
                MERGED_PACK[local_50 + 100] = STRIP_FILL_CONSTANT
                MERGED_PACK_LO[local_50 + 100] = STRIP_FILL_CONSTANT
                MERGED_PACK[local_50 + 200] = C_ZERO
                MERGED_PACK_LO[local_50 + 200] = C_ZERO
            # loop latch (0x43c358)
            local_6c = local_6c + 1
            pdStack_70 = pdStack_70 + local_3c
            iVar19 = iVar19 - 1
            if iVar19 <= 0:
                break
    # ---- section 8: min search over STRIP_B1 (0x43c37a..0x43c43a)
    local_4c = _bits2dbl(struct.unpack('<II', struct.pack('<d', INITIAL_BEST))[0],
                         INITIAL_BEST_HI)
    local_30 = 0
    iVar12 = 1
    if 0 < local_10:
        pdVar24 = 0
        iVar18 = local_10
        while True:
            # D4: native ST0 arg is a SUM OF THREE SQUARES
            d_g28 = _bits2dbl(NEAREST_PTR_BITS.lo, NEAREST_PTR_BITS.hi)
            _x = STRIP_B1[pdVar24]
            _arg = (_x - NEAREST_CELL.value) ** 2 \
                + (STRIP_B1[pdVar24 - 2400] - CAND_PACK_MERGE[0]) ** 2 \
                + (STRIP_B1[pdVar24 + 2400] - d_g28) ** 2
            fVar26 = x87_sqrt(_arg)
            if not (fVar26 > local_4c):      # D6: <= or unordered updates
                local_4c = fVar26
                local_30 = iVar12
            iVar12 = iVar12 + 1
            pdVar24 = pdVar24 + 1
            iVar18 = iVar18 - 1
            if iVar18 <= 0:
                break
    local_30 = local_30 - _idiv(local_30, local_3c) * local_3c
    if local_30 == 0:
        local_30 = local_3c
    local_44 = local_3c - local_30           # trailing record count
    cnt = local_50                           # local_4c pair: lo = count
    emit_cur = 0                             # local_4c pair: hi = cursor
    # ---- section 9: panel emit loop (0x43c43a..0x43cdc5)
    if 0 < cnt:
        local_6c = local_3c                    # element row step
        pdStack_68 = 0                         # elem cursor into PIVOT_RECORD
        pdStack_70f = 1 if local_38 != 3 else 0
        byte_off = 8                           # [EBP-0x4c] byte offset
        small_30 = 1 if local_30 <= 3 else 0
        small_44 = 1 if local_44 <= 3 else 0
        while True:                            # outer pass
            local_78 = emit_cur                # cursor at pass start
            local_7c = 1
            while True:                        # LAB_0043c4c8 panel loop
                _e = (local_7c * 800 + byte_off) // 8
                dVar1 = CAND_PACK_HI[_e]
                dVar2 = MERGED_PACK_LO[_e]
                dVar3 = MERGED_PACK_HI[_e]
                if 0 < local_40:
                    local_a0 = 0               # elem cursor STRIP_A1
                    local_a4 = 0               # elem cursor PANEL_SOURCE
                    local_84 = local_40
                    restart_panel = False
                    while True:                # row loop
                        dd = STRIP_A1[local_a0]
                        in_body = False
                        if not math.isnan(dd) and not math.isnan(dVar1):
                            if dd <= dVar1 and \
                                    dVar1 <= STRIP_A1[local_a0 + 1200]:
                                in_body = True
                        if in_body:
                            if local_7c != 2:
                                # ---- LAB_0043cf66 panel-2 (0x43cf66)
                                if 0 < local_3c:
                                    puVar22 = local_a4
                                    uVar16 = local_3c
                                    while 0 < uVar16:
                                        INTERP_X.value = dVar1
                                        out1 = _interp(
                                            PANEL_SOURCE[puVar22 + 2400],
                                            PANEL_SOURCE[puVar22],
                                            PANEL_SOURCE[puVar22 + 3600],
                                            PANEL_SOURCE[puVar22 + 1200],
                                            INTERP_X.value)
                                        if dVar2 <= out1:
                                            break
                                        _cur = emit_cur + 1
                                        EMIT_STRIP[_cur] = INTERP_X.value
                                        STRIP_B1V[_cur - 1] = INTERP_X.value
                                        EMIT_STRIP[_cur + 2400] = out1
                                        out2 = _interp(
                                            PANEL_SOURCE[puVar22 + 4800],
                                            PANEL_SOURCE[puVar22],
                                            PANEL_SOURCE[puVar22 + 6000],
                                            PANEL_SOURCE[puVar22 + 1200],
                                            INTERP_X.value)
                                        EMIT_STRIP[_cur + 4800] = out2
                                        out3 = _interp(
                                            PANEL_SOURCE[puVar22 + 1800],
                                            PANEL_SOURCE[puVar22],
                                            PANEL_SOURCE[puVar22 + 3000],
                                            PANEL_SOURCE[puVar22 + 1200],
                                            INTERP_X.value)
                                        local_84f = 1 if dVar2 < out3 else 0
                                        if local_84f != 0:
                                            out3 = dVar2
                                        EMIT_STRIP[_cur + 1800] = out3
                                        out4 = _interp(
                                            PANEL_SOURCE[puVar22 + 4200],
                                            PANEL_SOURCE[puVar22],
                                            PANEL_SOURCE[puVar22 + 5400],
                                            PANEL_SOURCE[puVar22 + 1200],
                                            INTERP_X.value)
                                        if local_84f != 0:
                                            out4 = dVar3
                                        EMIT_STRIP[_cur + 2100] = out4
                                        emit_cur = _cur
                                        uVar16 = uVar16 - 1
                                        puVar22 = puVar22 + 1
                                local_7c = 2
                                restart_panel = True   # goto LAB_0043c4c8
                                break
                            # ---- panel-1 inner (local_7c == 2, 0x43c5b4)
                            if pdStack_70f != 0 and 0 < local_3c:
                                puVar22 = local_a4
                                uVar16 = local_3c
                                while 0 < uVar16:
                                    INTERP_X.value = dVar1
                                    out1 = _interp(
                                        PANEL_SOURCE[puVar22 + 1800],
                                        PANEL_SOURCE[puVar22],
                                        PANEL_SOURCE[puVar22 + 3000],
                                        PANEL_SOURCE[puVar22 + 1200],
                                        INTERP_X.value)
                                    # D1: emit iff out1 > dVar2 or NaN
                                    if (out1 > dVar2) or math.isnan(out1) \
                                            or math.isnan(dVar2):
                                        _cur = emit_cur + 1
                                        STRIP_B[_cur] = INTERP_X.value
                                        EMIT_STRIP[_cur] = INTERP_X.value
                                        INTERSECT_Y[_cur] = out1
                                        out2 = _interp(
                                            PANEL_SOURCE[puVar22 + 2400],
                                            PANEL_SOURCE[puVar22],
                                            PANEL_SOURCE[puVar22 + 3600],
                                            PANEL_SOURCE[puVar22 + 1200],
                                            INTERP_X.value)
                                        local_c8 = 1 if out2 < dVar2 else 0
                                        if local_c8 != 0:
                                            out2 = dVar2
                                        STRIP_A1[_cur + 10200] = out2
                                        out3 = _interp(
                                            PANEL_SOURCE[puVar22 + 4200],
                                            PANEL_SOURCE[puVar22],
                                            PANEL_SOURCE[puVar22 + 5400],
                                            PANEL_SOURCE[puVar22 + 1200],
                                            INTERP_X.value)
                                        STRIP_A1[_cur + 12000] = out3
                                        out4 = _interp(
                                            PANEL_SOURCE[puVar22 + 4800],
                                            PANEL_SOURCE[puVar22],
                                            PANEL_SOURCE[puVar22 + 6000],
                                            PANEL_SOURCE[puVar22 + 1200],
                                            INTERP_X.value)
                                        if local_c8 != 0:
                                            out4 = dVar3
                                        STRIP_A1[_cur + 12600] = out4
                                        emit_cur = _cur
                                    uVar16 = uVar16 - 1
                                    puVar22 = puVar22 + 1
                            # panel-exit gates (0x43c7f0)
                            c0 = INTERP_X.value
                            if _panel_exit_left(c0) or _panel_exit_right(c0, dVar2):
                                pass                                   # next row
                            else:
                                # accepted row: collect + filter (0x43c82e)
                                _post = emit_cur                     # post-panel
                                KEEP_POINTS_LO_CELL.value = STRIP_A1[local_78 + 10200]
                                iVar18 = local_78 + 1
                                emit_cur = local_78
                                local_c = [1]
                                KEEP_POINTS_HI_CELL.value = STRIP_A1[local_78 + 12600]
                                iVar12b = (_post - iVar18) + 1
                                local_c8 = 1 if iVar12b < 1 else 0
                                if local_c8 == 0:
                                    pdVar24 = iVar18
                                    iVar19 = iVar12b
                                    while 0 < iVar19:
                                        if _collect_gate_le(INTERSECT_Y[pdVar24],
                                                   PIVOT_RECORD[pdStack_68]):
                                            local_c[0] = local_c[0] + 1
                                            KEEP_POINTS[local_c[0]] = \
                                                INTERSECT_Y[pdVar24]
                                            KEEP_POINTS[local_c[0] + 100] = \
                                                INTERSECT_Y[pdVar24 + 2400]
                                        iVar19 = iVar19 - 1
                                        pdVar24 = pdVar24 + 1
                                local_c[0] = local_c[0] + 1
                                KEEP_POINTS[local_c[0]] = PIVOT_RECORD[pdStack_68]
                                KEEP_POINTS[local_c[0] + 100] = \
                                    PIVOT_RECORD[pdStack_68 + 200]
                                # local_20 sign normalisation (0x43c8b7)
                                iVar19 = abs(local_20)
                                if iVar19 == 0:
                                    local_20 = 1
                                iVar19 = abs(local_20)
                                iVar8 = 1
                                if iVar19 < 3:
                                    iVar8 = local_20
                                local_cc = local_30 + 1
                                local_20 = iVar8
                                if iVar8 == 2:
                                    _hc = local_c
                                    decimate_and_resample_curve(KEEP_POINTS_LO, KEEP_POINTS_HI, _hc,
                                                 [local_cc])
                                    local_c = _hc
                                if local_20 == 1:
                                    _hc = local_c
                                    even_arc_resample_curve(KEEP_POINTS_LO, KEEP_POINTS_HI, _hc,
                                                 [local_cc])
                                    local_c = _hc
                                # copy kept points down (0x43c961)
                                if 0 < local_cc:
                                    for _k in range(local_cc):
                                        KEEP_POINTS_LO[_k - 200] = KEEP_POINTS_LO[_k]
                                        KEEP_POINTS_LO[_k - 100] = KEEP_POINTS_LO[_k + 100]
                                # trailing panel (0x43ca0f): collect > pivot
                                if pdStack_70f != 0:
                                    KEEP_POINTS_LO_CELL.value = \
                                        PIVOT_RECORD[pdStack_68 + 100]
                                    local_c[0] = 1
                                    KEEP_POINTS_HI_CELL.value = \
                                        PIVOT_RECORD[pdStack_68 + 300]
                                    if local_c8 == 0:
                                        pdVar24 = iVar18
                                        while 0 < iVar12b:
                                            dd = INTERSECT_Y[pdVar24]
                                            dv = PIVOT_RECORD[pdStack_68 + 100]
                                            # D2: collect iff dd > dv or NaN
                                            if (dd > dv) or math.isnan(dd) \
                                                    or math.isnan(dv):
                                                local_c[0] = local_c[0] + 1
                                                KEEP_POINTS[local_c[0]] = dd
                                                KEEP_POINTS[local_c[0] + 100] = \
                                                    INTERSECT_Y[pdVar24 + 2400]
                                            iVar12b = iVar12b - 1
                                            pdVar24 = pdVar24 + 1
                                    _hc = local_c
                                    even_arc_resample_curve(KEEP_POINTS_LO, KEEP_POINTS_HI, _hc,
                                                 [local_44 + 1])
                                    local_c = _hc
                                # leading fill (0x43caab): local_30 records
                                if 0 < local_30:
                                    dVar2b = PIVOT_RECORD[pdStack_68 - 200]
                                    _fill_leading_records(local_78, local_30, dVar2b)
                                # trailing fill (0x43cc0d)
                                if pdStack_70f != 0 and 0 < local_44:
                                    dVar2c = PIVOT_RECORD[pdStack_68 - 100]
                                    _fill_trailing_records(emit_cur, local_44, dVar2c)
                        # row latch (0x43cd77)
                        local_a0 = local_a0 + local_6c
                        local_a4 = local_a4 + local_3c
                        local_84 = local_84 - 1
                        if local_84 < 1:
                            break
                    if restart_panel:
                        continue               # goto LAB_0043c4c8
                # pass tail (0x43cda4)
                cnt = cnt - 1
                if cnt < 1:
                    break
                byte_off = byte_off + 8
                pdStack_68 = pdStack_68 + 1
                break                                  # next outer pass
            if cnt < 1:
                break
    # ---- section 10: emit-region copy-back (0x43cdc5..0x43ce7a)
    if 0 < emit_cur:
        for _k in range(emit_cur):
            STRIP_B1V[_k - 7200] = STRIP_B1V[_k]
            STRIP_B1V[_k - 4800] = STRIP_B1V[_k + 2400]
            STRIP_B1V[_k - 2400] = STRIP_B1V[_k + 4800]
            STRIP_B1V[_k - 6600] = STRIP_B1V[_k + 600]
            STRIP_B1V[_k - 4200] = STRIP_B1V[_k + 3000]
            STRIP_B1V[_k - 1800] = STRIP_B1V[_k + 5400]
            # D3: EAX-relative six fields -- source row FIXED at local_3c
            STRIP_B1V[_k - 6000] = STRIP_B1V[local_3c]
            STRIP_B1V[_k - 3600] = STRIP_B1V[local_3c + 2400]
            STRIP_B1V[_k - 1200] = STRIP_B1V[local_3c + 4800]
            STRIP_B1V[_k - 5400] = STRIP_B1V[local_3c + 600]
            STRIP_B1V[_k - 3000] = STRIP_B1V[local_3c + 3000]
            STRIP_B1V[_k - 600] = STRIP_B1V[local_3c + 5400]
    # ---- section 11: shift SRC_RECORDS_12F records (0x43ce7a..0x43d244)
    iVar12 = emit_cur - local_3c
    iVar18 = iVar12 - local_10
    local_1c = local_1c + 1
    bVar5 = local_1c <= RECORD_COUNT[0]
    if bVar5:
        if iVar18 < 0:
            iVar19 = (RECORD_COUNT[0] - local_1c) + 1
            if 0 < iVar19:
                _d = iVar18
                for _r in range(iVar19):
                    SRC_RECORDS_12F[local_1c + _r + _d] = SRC_RECORDS_12F[local_1c + _r]
                    SRC_RECORDS_12F[local_1c + _r + _d + 1999] = \
                        SRC_RECORDS_12F[local_1c + _r + 1999]
                    SRC_RECORDS_12F[local_1c + _r + _d + 3998] = \
                        SRC_RECORDS_12F[local_1c + _r + 3998]
                    SRC_RECORDS_12F[local_1c + _r + _d + 5997] = \
                        SRC_RECORDS_12F[local_1c + _r + 5997]
                    SRC_RECORDS_12F[local_1c + _r + _d + 7996] = \
                        SRC_RECORDS_12F[local_1c + _r + 7996]
                    SRC_RECORDS_12F[local_1c + _r + _d + 9995] = \
                        SRC_RECORDS_12F[local_1c + _r + 9995]
                    SRC_RECORDS_12F[local_1c + _r + _d + 11994] = \
                        SRC_RECORDS_12F[local_1c + _r + 11994]
                    SRC_RECORDS_12F[local_1c + _r + _d + 13993] = \
                        SRC_RECORDS_12F[local_1c + _r + 13993]
                    SRC_RECORDS_12F[local_1c + _r + _d + 15992] = \
                        SRC_RECORDS_12F[local_1c + _r + 15992]
                    SRC_RECORDS_12F[local_1c + _r + _d + 17991] = \
                        SRC_RECORDS_12F[local_1c + _r + 17991]
                    SRC_RECORDS_12F[local_1c + _r + _d + 19990] = \
                        SRC_RECORDS_12F[local_1c + _r + 19990]
                    SRC_RECORDS_12F[local_1c + _r + _d + 21989] = \
                        SRC_RECORDS_12F[local_1c + _r + 21989]
        else:
            iVar19 = (RECORD_COUNT[0] - local_1c) + 1
            if 0 < iVar19:
                _d = iVar18
                for _r in range(iVar19):
                    _s = RECORD_COUNT[0] - _r
                    SRC_RECORDS_12F[_s + _d] = SRC_RECORDS_12F[_s]
                    SRC_RECORDS_12F[_s + _d + 1999] = SRC_RECORDS_12F[_s + 1999]
                    SRC_RECORDS_12F[_s + _d + 3998] = SRC_RECORDS_12F[_s + 3998]
                    SRC_RECORDS_12F[_s + _d + 5997] = SRC_RECORDS_12F[_s + 5997]
                    SRC_RECORDS_12F[_s + _d + 7996] = SRC_RECORDS_12F[_s + 7996]
                    SRC_RECORDS_12F[_s + _d + 9995] = SRC_RECORDS_12F[_s + 9995]
                    SRC_RECORDS_12F[_s + _d + 11994] = SRC_RECORDS_12F[_s + 11994]
                    SRC_RECORDS_12F[_s + _d + 13993] = SRC_RECORDS_12F[_s + 13993]
                    SRC_RECORDS_12F[_s + _d + 15992] = SRC_RECORDS_12F[_s + 15992]
                    SRC_RECORDS_12F[_s + _d + 17991] = SRC_RECORDS_12F[_s + 17991]
                    SRC_RECORDS_12F[_s + _d + 19990] = SRC_RECORDS_12F[_s + 19990]
                    SRC_RECORDS_12F[_s + _d + 21989] = SRC_RECORDS_12F[_s + 21989]
    # ---- section 12: index-table updates (0x43d244..0x43d7f2)
    iVar8 = STRIDE_TABLE[0]
    RECORD_COUNT[0] = RECORD_COUNT[0] + iVar18
    iVar19 = BLOCK_KIND[local_14]
    iVar9 = _idiv(iVar12, local_3c)
    iVar17 = iVar9 - local_40
    iVar25 = iVar19 + local_40
    if bVar5:
        if iVar17 < 0:
            iVar8 = (STRIDE_TABLE[0] - iVar25) + 1
            if 0 < iVar8:
                for _r in range(iVar8):
                    STRIDE_TABLE[iVar25 + _r + iVar17] = STRIDE_TABLE[iVar25 + _r]
                    STRIDE_TABLE[iVar25 + _r + iVar17 + 180] = \
                        STRIDE_TABLE[iVar25 + _r + 180]
                    STRIDE_TABLE[iVar25 + _r + iVar17 + 360] = \
                        STRIDE_TABLE[iVar25 + _r + 360]
                    STRIDE_TABLE[iVar25 + _r + iVar17 + 540] = \
                        STRIDE_TABLE[iVar25 + _r + 540]
                    STRIDE_TABLE[iVar25 + _r + iVar17 + 720] = \
                        STRIDE_TABLE[iVar25 + _r + 720]
            iVar8 = (STRIDE_TABLE[0] - iVar19) + 1
            if 0 < iVar8:
                _t24 = STRIDE_TABLE[0]
                for _r in range(iVar8):
                    SLOT_TABLE[_t24 - _r + iVar17] = SLOT_TABLE[_t24 - _r]
        else:
            iVar25 = (STRIDE_TABLE[0] - iVar25) + 1
            if 0 < iVar25:
                for _r in range(iVar25):
                    _s = STRIDE_TABLE[0] - _r
                    STRIDE_TABLE[_s + iVar17] = STRIDE_TABLE[_s]
                    STRIDE_TABLE[_s + iVar17 + 180] = STRIDE_TABLE[_s + 180]
                    STRIDE_TABLE[_s + iVar17 + 360] = STRIDE_TABLE[_s + 360]
                    STRIDE_TABLE[_s + iVar17 + 540] = STRIDE_TABLE[_s + 540]
                    STRIDE_TABLE[_s + iVar17 + 720] = STRIDE_TABLE[_s + 720]
            iVar25 = (STRIDE_TABLE[0] - iVar19) + 1
            if 0 < iVar25:
                for _r in range(iVar25):
                    SLOT_TABLE[iVar19 + _r + iVar17] = SLOT_TABLE[iVar19 + _r]
    # 0x43d5e4
    iVar8 = BLOCK_START[0]
    STRIDE_TABLE[0] = STRIDE_TABLE[0] + iVar17
    iVar25 = 1
    BLOCK_END[local_14] = BLOCK_START[local_14] + iVar12 - 1
    if 0 < iVar8:
        piVar20 = 1                          # int cursor into BLOCK_START
        while 0 < iVar8:
            if local_14 < iVar25:
                BLOCK_START[piVar20] = iVar18 + BLOCK_START[piVar20]
                BLOCK_START[piVar20 + 0x26] = iVar18 + BLOCK_START[piVar20 + 0x26]
                BLOCK_START[piVar20 + 0x98] = BLOCK_START[piVar20 + 0x98] + iVar17
            iVar25 = iVar25 + 1
            piVar20 = piVar20 + 1
            iVar8 = iVar8 - 1
    if 0 < iVar12:
        for _k in range(iVar12):
            SRC_RECORDS_12F[local_18 + _k] = STRIP_A1[_k]
            SRC_RECORDS_12F[local_18 + _k + 1999] = STRIP_A1[_k + 600]
            SRC_RECORDS_12F[local_18 + _k + 3998] = STRIP_A1[_k + 1200]
            SRC_RECORDS_12F[local_18 + _k + 5997] = STRIP_A1[_k + 1800]
            SRC_RECORDS_12F[local_18 + _k + 7996] = STRIP_A1[_k + 2400]
            SRC_RECORDS_12F[local_18 + _k + 9995] = STRIP_A1[_k + 3000]
            SRC_RECORDS_12F[local_18 + _k + 11994] = STRIP_A1[_k + 3600]
            SRC_RECORDS_12F[local_18 + _k + 13993] = STRIP_A1[_k + 4200]
            SRC_RECORDS_12F[local_18 + _k + 15992] = STRIP_A1[_k + 4800]
            SRC_RECORDS_12F[local_18 + _k + 17991] = STRIP_A1[_k + 5400]
            SRC_RECORDS_12F[local_18 + _k + 19990] = STRIP_A1[_k + 6000]
            SRC_RECORDS_12F[local_18 + _k + 21989] = STRIP_A1[_k + 6600]
    if 0 < iVar9:
        piVar20 = iVar19
        iVar12x = iVar19 * 4
        iVar19x = iVar19 * 4
        for _k in range(iVar9):
            STRIDE_TABLE[piVar20] = local_3c
            STRIDE_TABLE[piVar20 + 360] = STRIDE_KIND_TABLE[iVar12x]
            STRIDE_TABLE[piVar20 + 180] = 0
            STRIDE_TABLE[piVar20 + 540] = AUX_TABLE[iVar19x]
            piVar20 = piVar20 + 1
    # ---- section 13: reload strip A rows for param_2 panel (0x43d7f2)
    iVar12 = (BLOCK_END[local_24] - BLOCK_START[local_28 - 1]) + 1
    if 0 < iVar12:
        _base = BLOCK_START[local_28 - 1]
        for _k in range(iVar12):
            STRIP_A[1 + _k] = SRC_RECORDS_12F[_base + _k]
            STRIP_A[1 + _k + 2400] = SRC_RECORDS_12F[_base + _k + 7996]
            STRIP_A[1 + _k + 4800] = SRC_RECORDS_12F[_base + _k + 15992]
            STRIP_A[1 + _k + 600] = SRC_RECORDS_12F[_base + _k + 1999]
            STRIP_A[1 + _k + 3000] = SRC_RECORDS_12F[_base + _k + 9995]
            STRIP_A[1 + _k + 5400] = SRC_RECORDS_12F[_base + _k + 17991]
            STRIP_A[1 + _k + 1200] = SRC_RECORDS_12F[_base + _k + 3998]
            STRIP_A[1 + _k + 3600] = SRC_RECORDS_12F[_base + _k + 11994]
            STRIP_A[1 + _k + 6000] = SRC_RECORDS_12F[_base + _k + 19990]
            STRIP_A[1 + _k + 1800] = SRC_RECORDS_12F[_base + _k + 5997]
            STRIP_A[1 + _k + 4200] = SRC_RECORDS_12F[_base + _k + 13993]
            STRIP_A[1 + _k + 6600] = SRC_RECORDS_12F[_base + _k + 21989]
    # ---- section 14: spline knots + record pack (0x43d8b4..0x43d976)
    KNOT_OUT_0.value = KNOT_TABLE[local_24]
    KNOT_OUT_1.value = KNOT_TABLE[local_24 + 38]
    KNOT_OUT_2.value = KNOT_TABLE[local_24 + 76]
    KNOT_OUT_3.value = KNOT_TABLE[local_24 + 114]
    local_18 = local_34 + 1
    KNOT_OUT_4.value = KNOT_TABLE[local_24 + 152]
    KNOT_OUT_5.value = KNOT_TABLE[local_24 + 190]
    if 0 < local_18:
        for _k in range(local_18):
            KNOT_SCRATCH[_k] = KNOT_RECORDS[local_24 * 30 + _k]
    # ---- section 15: CAND_PACK_MERGE -> strip A/B fill (0x43d976..0x43de22)
    local_1c = BLOCK_KIND[local_24]
    local_20 = STRIDE_TABLE[local_1c]
    local_30 = STRIDE_KIND_TABLE[local_1c]
    if local_30 == 1:
        iVar12 = (local_20 + (1 if local_20 < 0 else 0)) >> 1
        if 0 < iVar12:
            for _k in range(iVar12):
                STRIP_A1[_k] = CAND_PACK_MERGE[_k]
                STRIP_A1[_k + 1200] = CAND_PACK_MERGE[_k + 1]
                STRIP_A1[_k + 2400] = CAND_PACK_MERGE[_k + 100]
                STRIP_A1[_k + 3600] = CAND_PACK_MERGE[_k + 101]
                STRIP_A1[_k + 4800] = CAND_PACK_MERGE[_k + 200]
                STRIP_A1[_k + 6000] = CAND_PACK_MERGE[_k + 201]
        iVar12 = iVar12 + 1
        iVar18 = (local_20 - iVar12) + 1
        if 0 < iVar18:
            for _k in range(iVar18):
                _d = iVar12 + _k
                _s = iVar12 + _k
                STRIP_A[_d] = CAND_PACK_MERGE[_s]
                STRIP_A[_d + 1200] = CAND_PACK_MERGE[_s + 1]
                STRIP_A[_d + 2400] = CAND_PACK_MERGE[_s + 100]
                STRIP_A[_d + 3600] = CAND_PACK_MERGE[_s + 101]
                STRIP_A[_d + 4800] = CAND_PACK_MERGE[_s + 200]
                STRIP_A[_d + 6000] = CAND_PACK_MERGE[_s + 201]
    elif 0 < local_20:
        for _k in range(local_20):
            STRIP_A1[_k] = CAND_PACK_MERGE[_k]
            STRIP_A1[_k + 1200] = CAND_PACK_MERGE[_k + 1]
            STRIP_A1[_k + 2400] = CAND_PACK_MERGE[_k + 100]
            STRIP_A1[_k + 3600] = CAND_PACK_MERGE[_k + 101]
            STRIP_A1[_k + 4800] = CAND_PACK_MERGE[_k + 200]
            STRIP_A1[_k + 6000] = CAND_PACK_MERGE[_k + 201]
    # ---- section 16: least-squares pass over STRIP_B1 (0x43de22..)
    local_38 = 1
    local_3c = 1 if local_20 < 1 else 0
    if local_3c == 0:
        pdVar24 = 0
        iVar12 = local_20
        while 0 < iVar12:
            fVar26 = STRIP_B1[pdVar24] * STRIP_B1[pdVar24]
            local_4c = STRIP_B1[pdVar24 + 2400] * STRIP_B1[pdVar24 + 2400] \
                + fVar26
            fVar27 = STRIP_B1[pdVar24 + 3000] * STRIP_B1[pdVar24 + 3000] \
                + STRIP_B1[pdVar24 + 600] * STRIP_B1[pdVar24 + 600]
            in_ST2 = STRIP_B1[pdVar24 + 3600] * STRIP_B1[pdVar24 + 3600] \
                + STRIP_B1[pdVar24 + 1200] * STRIP_B1[pdVar24 + 1200]
            in_ST3 = STRIP_B1[pdVar24 + 4200] * STRIP_B1[pdVar24 + 4200] \
                + STRIP_B1[pdVar24 + 1800] * STRIP_B1[pdVar24 + 1800]
            if local_54 == 0:
                pdVar15 = -1 + local_38
                iVar18 = local_34
                while 0 < iVar18:
                    in_ST4 = STRIP_B0[pdVar15 + 2400] ** 2 \
                        + STRIP_B0[pdVar15] ** 2
                    in_ST5 = STRIP_B0[pdVar15 + 3000] ** 2 \
                        + STRIP_B0[pdVar15 + 600] ** 2
                    in_ST6 = STRIP_B0[pdVar15 + 3600] ** 2 \
                        + STRIP_B0[pdVar15 + 1200] ** 2
                    fVar26 = STRIP_B0[pdVar15 + 4200] ** 2 \
                        + STRIP_B0[pdVar15 + 1800] ** 2
                    if in_ST4 < local_4c:
                        STRIP_B0[pdVar15 - 2400] = STRIP_B1[pdVar24 - 2400]
                        STRIP_B0[pdVar15] = STRIP_B1[pdVar24]
                        STRIP_B0[pdVar15 + 2400] = STRIP_B1[pdVar24 + 2400]
                    if in_ST5 < fVar27:
                        STRIP_B0[pdVar15 - 1800] = STRIP_B1[pdVar24 - 1800]
                        STRIP_B0[pdVar15 + 600] = STRIP_B1[pdVar24 + 600]
                        STRIP_B0[pdVar15 + 3000] = STRIP_B1[pdVar24 + 3000]
                    if in_ST6 < in_ST2:
                        STRIP_B0[pdVar15 - 1200] = STRIP_B1[pdVar24 - 1200]
                        STRIP_B0[pdVar15 + 1200] = STRIP_B1[pdVar24 + 1200]
                        STRIP_B0[pdVar15 + 3600] = STRIP_B1[pdVar24 + 3600]
                    if fVar26 < in_ST3:
                        STRIP_B0[pdVar15 - 600] = STRIP_B1[pdVar24 - 600]
                        STRIP_B0[pdVar15 + 1800] = STRIP_B1[pdVar24 + 1800]
                        STRIP_B0[pdVar15 + 4200] = STRIP_B1[pdVar24 + 4200]
                    pdVar15 = pdVar15 + local_20
                    iVar18 = iVar18 - 1
            local_38 = local_38 + 1
            pdVar24 = pdVar24 + 1
            iVar12 = iVar12 - 1
    # ---- section 17: report + strip A writeback (0x43e10f..0x43e53a)
    local_34 = local_20 + 1
    _h2c = [local_2c]
    emit_grid_interpolate(_h2c, [local_34], [local_18], [local_18], KNOT_SCRATCH)
    local_2c = _h2c[0]
    if 0 < local_2c:
        _base = BLOCK_START[local_28 - 1]
        for _k in range(local_2c):
            SRC_RECORDS_12F[_base + _k] = STRIP_A1[_k]
            SRC_RECORDS_12F[_base + _k + 1999] = STRIP_A1[_k + 600]
            SRC_RECORDS_12F[_base + _k + 3998] = STRIP_A1[_k + 1200]
            SRC_RECORDS_12F[_base + _k + 5997] = STRIP_A1[_k + 1800]
            SRC_RECORDS_12F[_base + _k + 7996] = STRIP_A1[_k + 2400]
            SRC_RECORDS_12F[_base + _k + 9995] = STRIP_A1[_k + 3000]
            SRC_RECORDS_12F[_base + _k + 11994] = STRIP_A1[_k + 3600]
            SRC_RECORDS_12F[_base + _k + 13993] = STRIP_A1[_k + 4200]
            SRC_RECORDS_12F[_base + _k + 15992] = STRIP_A1[_k + 4800]
            SRC_RECORDS_12F[_base + _k + 17991] = STRIP_A1[_k + 5400]
            SRC_RECORDS_12F[_base + _k + 19990] = STRIP_A1[_k + 6000]
            SRC_RECORDS_12F[_base + _k + 21989] = STRIP_A1[_k + 6600]
    # ---- section 18: panel table append (0x43e53a..0x43e59b)
    if local_30 != 3:
        iVar12 = SLOT_TABLE[0] + 1
        SLOT_TABLE[0] = iVar12
        SLOT_TABLE[local_1c + 1] = 1
        SLOT_SCALAR[0] = iVar12
        _set_slot_cell(local_24, iVar12)
        if local_3c == 0:
            _e = SLOT_SCALAR[0]
            for _k in range(local_20):
                _d = _e + 1 + _k
                PANEL_TABLE[_d] = STRIP_A1[_k]
                PANEL_TABLE[_d + 100] = STRIP_A1[_k]
                PANEL_TABLE[_d + 200] = STRIP_A1[_k + 1200]
                PANEL_TABLE[_d + 300] = STRIP_A1[_k + 1200]
                PANEL_TABLE[_d + 400] = STRIP_A1[_k + 2400]
                PANEL_TABLE[_d + 500] = STRIP_A1[_k + 2400]
                PANEL_TABLE[_d + 600] = C_ZERO
                PANEL_TABLE[_d + 700] = STRIP_A1[_k + 3600]
                PANEL_TABLE[_d + 800] = C_ZERO
                PANEL_TABLE[_d + 900] = STRIP_A1[_k + 4800]
                PANEL_TABLE[_d + 1000] = C_ZERO
                PANEL_TABLE[_d + 1100] = STRIP_A1[_k + 6000]
            SLOT_SCALAR[0] = SLOT_SCALAR[0] + local_20
            fVar26 = STRIP_A_TAIL[local_20]
            local_18 = SPAN_TABLE[local_1c]
            fVar27 = ((fVar26 - STRIP_A1[0]) * C_100) / local_18
            if 0 < local_18:
                puVar13 = FILL_CURSOR[0]
                in_ST2 = C_ONE
                dVar2 = STRIP_A1[local_20 + 5999]
                iVar12 = local_18
                while 0 < iVar12:
                    fVar29 = (in_ST2 - C_ONE) * fVar27 + fVar26
                    FILL_TABLE[puVar13 + 1] = fVar29
                    FILL_TABLE[puVar13 + 39] = fVar29
                    in_ST4 = fVar27 * in_ST2 + fVar26
                    FILL_TABLE[puVar13 + 77] = in_ST4
                    FILL_TABLE[puVar13 + 115] = in_ST4
                    FILL_TABLE[puVar13 + 153] = dVar2
                    FILL_TABLE[puVar13 + 191] = dVar2
                    FILL_TABLE[puVar13 + 229] = dVar2
                    FILL_TABLE[puVar13 + 267] = dVar2
                    FILL_TABLE[puVar13 + 305] = C_ZERO
                    FILL_TABLE[puVar13 + 343] = STRIP_A1[local_20 + 5999]
                    FILL_TABLE[puVar13 + 381] = C_ZERO
                    FILL_TABLE[puVar13 + 419] = STRIP_A1[local_20 + 5999]
                    puVar13 = puVar13 + 1
                    iVar12 = iVar12 - 1
                    in_ST2 = C_ONE + in_ST2
            FILL_CURSOR[0] = FILL_CURSOR[0] + 1
    # ---- epilogue: report writes (0x43e59b path)
    from pansym.runtime.forrtl.formatted_write import formatted_write       # native 0x444f80 (lazy: FUN_00478970 seam)
    from pansym.runtime.forrtl.write_record_value import write_record_value    # native 0x4455e0 (lazy: FUN_00478970 seam)
    local_44 = 0
    local_1c = local_14
    formatted_write([local_44], 0x42, 0x784ff00, TOKEN_47AB20, [local_1c],
                 TOKEN_483384, 0)
    local_1c = local_24
    write_record_value([local_44], TOKEN_47AB18, [local_1c])
    return


def _panel_exit_left(c0):
    # 0x43c80f JNP after AND AH,0x5: exit iff c0 < CAND_PACK_MERGE[0] ordered
    return (not math.isnan(c0)) and (not math.isnan(CAND_PACK_MERGE[0])) \
        and c0 < CAND_PACK_MERGE[0]


def _panel_exit_right(c0, hi):
    # 0x43c828 JE after AND AH,0x41: exit iff c0 > hi strictly ordered
    return (not math.isnan(c0)) and (not math.isnan(hi)) and c0 > hi


def _fill_leading_records(local_78, local_30, dVar2b):
    # 0x43caab loop: puVar23 = local_80 + 0x1c1f (0x24ea9e0 based);
    # per record: 6 stores; src = LEAD_FILL_SRC (0x653de0).
    b = local_78 + 0x1c1f
    for _k in range(local_30):
        STRIP_A1[b + _k + 1] = dVar2b
        STRIP_A1[b + _k + 601] = dVar2b
        STRIP_A1[b + _k + 3001] = LEAD_FILL_SRC[_k]
        STRIP_A1[b + _k + 2401] = LEAD_FILL_SRC[_k + 1]
        STRIP_A1[b + _k + 5401] = LEAD_FILL_SRC[_k + 100]
        STRIP_A1[b + _k + 4801] = LEAD_FILL_SRC[_k + 101]


def _fill_trailing_records(emit_cur, local_44, dVar2c):
    # 0x43cc0d loop: puVar13 = &0x24f8ad8 + emit_cur*8; per record 6
    # stores; src = KEEP_POINTS_LO (0x654420).
    for _k in range(local_44):
        STRIP_B[emit_cur + _k + 1] = dVar2c
        STRIP_B[emit_cur + _k + 601] = dVar2c
        STRIP_B[emit_cur + _k + 3001] = KEEP_POINTS_LO[_k]
        STRIP_B[emit_cur + _k + 2401] = KEEP_POINTS_LO[_k + 1]
        STRIP_B[emit_cur + _k + 5401] = KEEP_POINTS_LO[_k + 100]
        STRIP_B[emit_cur + _k + 4801] = KEEP_POINTS_LO[_k + 101]


def _set_slot_cell(idx, v):
    # (&SLOT_SCALAR)[idx] = v; element 0 aliases the scalar cell
    if idx == 0:
        SLOT_SCALAR[0] = v
    else:
        SLOT_ARRAY[idx] = v


SLOT_ARRAY = _SI32Arr(0x26C5BE4)       # @ 0x26c5be4 elements [1..] (arena-backed: shared native array)


# Backward-compatible native alias.
FUN_0043b8a1 = panel_geometry_process
