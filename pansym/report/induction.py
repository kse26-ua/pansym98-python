"""induction (panel_strip_induction_sweep, FUN_00424732) — readable translation of
Pansym98.exe code at 0x424732.

Native address range: 0x424732 .. 0x42558c (exclusive end), 3674 addresses,
89 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00424732()  [cdecl]
Callers:           0x4018c8, 0x406104.
Callees:           FUN_00444f80 (0x444f80, forrtl WRITE entry, pending
                   export); FUN_004455e0 (0x4455e0, forrtl format engine,
                   pending export); sqrt_wait_stub (0x44c058, polished —
                   ST0-arg passed explicitly per slice convention).
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x7c; PUSH EBX/ESI/EDI.
Semantics:         two-section panel-strip induction sweep.
                   Section 1 walks the group rows: for flagged rows it
                   accumulates the per-strip influence P[cnt+1] from
                   compressibility-scaled squared 3-plane point distances
                   (sqrt((d1^2)*scale^2 + d2^2 + d3^2) pairs, weighted by
                   strip_point_weights*0.5, with a previous-point
                   correction scaled by the same weight*0.5), mirrors the
                   source corner strips into the panel corner slots
                   [cnt+1] (alt set at [cnt+2] when the segment flag is
                   set), and totals per-row sums into strip_row_totals.
                   Section 2 evaluates the 1/(4*pi) Biot-Savart kernel of
                   every source strip (panel_source_strip) against each
                   panel work row (panel_work_strip) over the four
                   mirror/quadrant arms (bVar27/bVar5/bVar6/bVar7 ladder,
                   mirror flips via mirror_plane_offset*2 - x), writes the
                   transformed row back scaled by 2/state_scale_divisor,
                   accumulates the two sweep totals, prints the report
                   (per-row strip_report_strip values, the
                   induction_report_ratio = total_v^2/(total_u*pi) and
                   the derived value) and finally copies the per-row
                   totals into row_carry_array rows.
Globals (native address in comments; registry names reused):
  double cells:
    inv_beta_compressibility @ 0x26735c0  scale; copied to the frame,
                                      squared (registry)
    mirror_plane_offset @ 0x2673538  section-2 flip pivot (registry)
    state_scale_divisor @ 0x26c5d40  panel-transform divisor (registry)
    pass_count_total @ 0x26c5d48     report-value divisor (registry)
    induction_report_ratio @ 0x5f7af8  written; report ratio
    induction_scratch_a..d @ 0x24e2d00/08/20/28  section-2 scratch,
                                      rewritten per iteration
  int32 cells:
    group_size_table @ 0x24e2e00     row count (registry)
    panel_strip_count @ 0x670380     panel-strip element counter
    alt_strip_count @ 0x5f7b00       secondary strip counter
    mirror_pass_selector_a @ 0x26c5dc0  signed; <=0 sets the flip flag
                                      (registry)
    mirror_pass_selector_b @ 0x26c5dc4  !=0 flips the section-2 flag
                                      (registry)
    carry_copy_row_count @ 0x26c5da0 trailing copy-loop row count
  double arrays (element 0 = named address):
    strip_influence_accum @ 0x66f290 strip accumulator ([cnt] at 0x66f298)
    panel_corner_x0/x1/y0/y1 @ 0x66dc10 / 0x66e1b0 / 0x66e750 / 0x66ecf0
    source_corner_x0/x1/y0/y1 @ 0x671350 / 0x671728 / 0x6722b0 / 0x672688
    alt_source_corner_x0/x1/y0/y1 @ 0x1dc6650 / 0x1dc6780 / 0x1dc6b10 /
                                      0x1dc6c40
    strip_point_coords @ 0x268afd0   strip point x/y packed rows
    strip_point_weights @ 0x261cd60  strip weights, one per point
    strip_row_totals @ 0x5f7b08      per-row totals, written section 1
    panel_work_strip @ 0x66e1c0      panel strips: [-0xb4]=x0, [0]=x1,
                                      [0xb4]=y0, [0x168]=y1, [0x21c]=val,
                                      [0x2d0]/[900] accumulators written
                                      back
    panel_source_strip @ 0x66dc20    cursor row: [0],[0xb4],[0x168],
                                      [0x21c],[0x2d0]
    panel_report_strip @ 0x66ed00    report strips, same layout as the
                                      work strip
    row_carry_array @ 0xd7f860       copy destination; row k at index
                                      38*k (registry)
  int32 arrays:
    row_point_counts @ 0x24e2e04     per-row int records; [0x168] flag,
                                      [0x4ec] extra count (registry)
    segment_enable_flags @ 0x1e05b04 per-row selector ints (registry)
    carry_copy_group_counts @ 0x2653850  copy-loop row counts
    carry_copy_index_sums @ 0x24e4754  copy-loop index sums ([-1 + n]
                                      read at &0x24e4750 + n*4)
  Constant bank (read from the image, little-endian):
    double@0x47a938 = 0.0, double@0x47a948 = 1.0,
    double@0x47a950 = float(1e-4f) = 9.999999747378752e-05
    (FCOMP double ptr), double@0x47a9d8 = 0.5,
    double@0x47aa78 = float(0.04f) = 0.03999999910593033,
    double@0x47aa80 = float(pi) = 3.1415927410125732,
    double@0x47aad0 = 2.0, double@0x47aad8 = 0.07957746933150284
    (image bytes = 1/(4*pi_f32) in double, NOT true 1/(4*pi)), float@0x47aac8 = 2.0f, float@0x47aacc = 1.0f,
    float@0x47aae0 = 0.5f (row-count halver).
Translation notes (preserved verbatim from the raw translation):
- x87 modelling: float10 modelled as Python float (binary64); 80-bit
  chains may differ by a few ulp.  The Fortran-compiled FPU idioms
  `FLD a; FSTP ST1` / `FSTP mem` are modelled with the keep-copy data-flow
  convention established for this slice (FUN_00421942 iteration 4): a
  store does not destroy the value the pseudocode consumes next.  The
  dead `ffree(expr)` pushes rendered by Ghidra (single values and partial
  products never consumed by a callee) are omitted, as in prior slices;
  the consumed expression of each sequence (the one live as ST0 at the
  CALL 0x44c058) is passed explicitly as the ST0 argument.
- sqrt_wait_stub ST0 argument at all six callsites in the strip loop
  (0x4248ad, 0x424910, 0x4249c6, 0x424a2a, 0x424ac4, 0x424b28) is the
  full 3-plane squared-distance expression computed immediately before
  each CALL: (d1^2)*scale_sq_sq + d2^2 + d3^2, where the d3 pair uses the
  POSITIVE offsets +0x1f3c/+0xf9e (main pair) or +0x1f3b/+0xf9d
  (previous-point correction pair) — fld [reg+0xf9e0]/[reg+0x7cf0] and
  fld [reg+0xf9d8]/[reg+0x7ce8] respectively; passed explicitly.
- Ghidra pointer rendering: `local_34 + -2` on a (uint *) is, per the
  native LEA EBX,[cnt*8 + 0x66f2a0] / FSTP [EBX-0x8] at 0x4247c9-0x4247d8,
  element [cnt] of the f64 array at 0x66f290 (base+8 = 0x66f298).  All
  pointer arithmetic below is element-index arithmetic on the named
  arrays (offsets converted at a stride of 8 bytes per double / 4 per
  int, matching the native LEA scales).
- Ghidra's `local_44 = 2.6329452158836092e-307` at pseudo line 368 is a
  mis-rendered (length, ptr) format token: native 0x42502e-0x425037 stores
  ESI = 0x47aa88 to [EBP-0x3c] (high dword) and 0x3c to [EBP-0x40] (low
  dword) => token (length = 60, ptr = 0x47aa88), modelled as _Pair8.
- `local_3c = (double)((ulonglong)local_3c & 0xffffffff00000000)` keeps
  the high dword of the double cell (zeroes the low dword); modelled by
  _trunc_hi.
- The row-flag test `row_point_counts[0x168]` is dword index 0x168 = byte
  offset 0x5a0 on the row cursor; `[0x4ec]` = byte offset 0x13b0.
- Branch polarities in section 2 verified against the listing: FCOMP/
  FNSTSW/AND AH,0x5/JNP at 0x424e96-0x424ea6 and 0x424ebe-0x424ece are
  taken iff the squared distance is strictly greater than 1e-4 (ordered),
  i.e. Ghidra's `if (1e-4 <= d2)` divide-then rendering is exact.  The
  flag cascade CMP EDX/EBX/ECX/ESI,1 at 0x424eed/0x424f02/0x424f24/
  0x424f49 matches the bVar27/bVar5/bVar6/bVar7 ladder of the pseudo.
- UNRESOLVED: none.
- Fidelity caveat: native x87 FDIV by 0.0 yields an IEEE inf (no fault);
  the Python `/` raises ZeroDivisionError.  The only at-risk divide is
  `C_ONE / induction_report_ratio` in the trailing report, which native
  reaches with induction_report_ratio == 0 only when local_14 == 0.0
  exactly (then the preceding write is skipped).  The translation keeps
  Python division (literal); the runtime invariant of the original
  program is that this report runs with local_14 != 0.0.


Moved from the flat ``port_sync/FUN_00424732.py`` to
``pansym/report/induction.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00424732.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
from pansym import trace as _trace
import json as _json
import struct

# Env-gated binary64 capture of the section-1/2 induction sweep chain
# (cycle 37: variant04 LAMBDAEF/total_u/total_v residual).  Inert unless
# PANSYM_TRACE_24732 is set; writes JSON lines to stdout.
_TRACE_24732 = _trace.path("PANSYM_TRACE_24732")


def _t247(ev, **kw):
    if _TRACE_24732:
        print(_json.dumps({"ev": ev, **kw}), flush=True)


try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00444f80(*args):
        raise NotImplementedError("FUN_00444f80 (0x444f80) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004455e0(*args):
        raise NotImplementedError("FUN_004455e0 (0x4455e0) is a pending export")

from pansym.native.crtmath import sqrt_wait_stub  # native 0x44c058 (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _x87_div(a: float, b: float) -> float:
    """x87 FDIV with the default masked status word: division by zero
    yields a signed infinity (0/0 and inf/inf yield the quiet NaN);
    the FPU never raises.  Python's `/` raises ZeroDivisionError, so
    FDIV sites that can see a zero divisor route through this model."""
    import math as _m
    try:
        return a / b
    except ZeroDivisionError:
        if a == 0.0 or a != a or b != b:
            return float("nan")
        neg = (_m.copysign(1.0, a) < 0.0) != (_m.copysign(1.0, b) < 0.0)
        return -float("inf") if neg else float("inf")


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _trunc_hi(x) -> float:
    """Model `(double)((ulonglong)x & 0xffffffff00000000)`: zero the low
    dword of the double's bit pattern."""
    bits = struct.unpack("<Q", struct.pack("<d", float(x)))[0]
    return struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFF00000000))[0]


def _hi32_of_double(x) -> int:
    """High dword of the binary64 bit pattern of x (models the stale
    `._4_4_` half of a double cell after a dword overwrite)."""
    bits = struct.unpack("<Q", struct.pack("<d", float(x)))[0]
    return _i32(bits >> 32)


class _F64:
    """One float64 slot; models a double global or stack cell."""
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
class _Pair8:
    """One 8-byte stack slot viewed as two dwords (lo, hi)."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)


class _F64Arr:
    """Sparse float64 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    """Sparse int32 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


# ------------------------------------------------------------------ constants
C_ZERO = 0.0                              # double at 0x47a938
C_ONE = 1.0                               # double at 0x47a948
C_1EM4 = 9.999999747378752e-05            # double at 0x47a950 (float 1e-4f)
C_HALF = 0.5                              # double at 0x47a9d8
C_004F = 0.03999999910593033              # double at 0x47aa78 (float 0.04f)
C_PI_F = 3.1415927410125732               # double at 0x47aa80 (float pi)
C_TWO = 2.0                               # double at 0x47aad0
C_1_4PI = 0.07957746933150284             # double at 0x47aad8 (image bytes
                                          # b4f94664305fb43f = 1/(4*pi_f32)
                                          # in double, NOT true 1/(4*pi);
                                          # cycle-37 evidence)
C_2F = 2.0                                # float  at 0x47aac8
C_1F = 1.0                                # float  at 0x47aacc
C_HALF_F = 0.5                            # float  at 0x47aae0


# --------------------------------------------------------- scalar (f64) globals
inv_beta_compressibility = _SF64(0x26735C0)   # @ 0x26735c0 (scale; copied to the (arena-backed: shared native cell)
                                    # frame, squared)
mirror_plane_offset = _SF64(0x2673538)        # @ 0x2673538 (section-2 flip pivot) (arena-backed: shared native cell)
state_scale_divisor = _SF64(0x26C5D40)        # @ 0x26c5d40 (divisor for the panel (arena-backed: shared 0x26c5d block)
                                    # transform)
pass_count_total = _SF64(0x26C5D48)           # @ 0x26c5d48 (divisor for the report (arena-backed: shared 0x26c5d block)
                                    # values)
induction_report_ratio = _SF64(0x5F7AF8)     # @ 0x5f7af8 (written; report ratio) (arena-backed: shared native cell)
induction_scratch_a = _SF64(0x24E2D00)        # @ 0x24e2d00 (section-2 scratch, (arena-backed: shared native cell)
                                    # rewritten per iter)
induction_scratch_b = _SF64(0x24E2D08)        # @ 0x24e2d08 (arena-backed: shared native cell)
induction_scratch_c = _SF64(0x24E2D20)        # @ 0x24e2d20 (arena-backed: shared native cell)
induction_scratch_d = _SF64(0x24E2D28)        # @ 0x24e2d28 (arena-backed: shared native cell)

# --------------------------------------------------------- scalar (i32) globals
group_size_table = _SI32(0x24E2E00)           # @ 0x24e2e00 (row count) (arena-backed: shared native cell)
panel_strip_count = _SI32(0x670380)          # @ 0x670380 (panel-strip element counter) (arena-backed: shared native cell)
alt_strip_count = _SI32(0x5F7B00)            # @ 0x5f7b00 (secondary strip counter) (arena-backed: shared native cell)
mirror_pass_selector_a = _SI32(0x26C5DC0)     # @ 0x26c5dc0 (signed; <=0 sets the (arena-backed: shared 0x26c5d block)
                                    # section-2 flip flag)
mirror_pass_selector_b = _SI32(0x26C5DC4)     # @ 0x26c5dc4 (!=0 flips section-2 flag) (arena-backed: shared 0x26c5d block)
carry_copy_row_count = _SI32(0x26C5DA0)       # @ 0x26c5da0 (trailing copy-loop row (arena-backed: shared 0x26c5d block)
                                    # count)

# -------------------------------------------------------------- array globals
row_point_counts = _SI32Arr(0x24E2E04)  # @ 0x24e2e04 (per-row int (arena-backed: shared native array)
                                    # records; [0x168] flag, [0x4ec] extra
                                    # count)
segment_enable_flags = _SI32Arr(0x1E05B04)  # @ 0x1e05b04 (arena-backed: shared native array)
                                    # (per-row selector ints)
carry_copy_group_counts = _SI32Arr(0x2653850)  # @ 0x2653850 (arena-backed: shared native array)
carry_copy_index_sums = _SI32Arr(0x24E4754)  # @ 0x24e4754 (arena-backed: shared native array)
                                    # (copy-loop index sums; [-1 + n] read
                                    # at &0x24e4750 + n*4)

strip_influence_accum = _SF64Arr(0x66F290)  # @ 0x66f290 (arena-backed: shared native array)
panel_corner_x0 = _SF64Arr(0x66DC10)  # @ 0x66dc10 ([k] at 0x66dc18) (arena-backed: shared native array)
panel_corner_x1 = _SF64Arr(0x66E1B0)  # @ 0x66e1b0 ([k] at 0x66e1b8) (arena-backed: shared native array)
panel_corner_y0 = _SF64Arr(0x66E750)  # @ 0x66e750 ([k] at 0x66e758) (arena-backed: shared native array)
panel_corner_y1 = _SF64Arr(0x66ECF0)  # @ 0x66ecf0 ([k] at 0x66ecf8) (arena-backed: shared native array)
source_corner_x0 = _SF64Arr(0x671350)  # @ 0x671350 ([k] at 0x671358) (arena-backed: shared native array)
source_corner_x1 = _SF64Arr(0x671728)  # @ 0x671728 ([k] at 0x671730) (arena-backed: shared native array)
source_corner_y0 = _SF64Arr(0x6722B0)  # @ 0x6722b0 ([k] at 0x6722b8) (arena-backed: shared native array)
source_corner_y1 = _SF64Arr(0x672688)  # @ 0x672688 ([k] at 0x672690) (arena-backed: shared native array)
alt_source_corner_x0 = _SF64Arr(0x1DC6650)  # @ 0x1dc6650 (arena-backed: shared native array)
alt_source_corner_x1 = _SF64Arr(0x1DC6780)  # @ 0x1dc6780 (arena-backed: shared native array)
alt_source_corner_y0 = _SF64Arr(0x1DC6B10)  # @ 0x1dc6b10 (arena-backed: shared native array)
alt_source_corner_y1 = _SF64Arr(0x1DC6C40)  # @ 0x1dc6c40 (arena-backed: shared native array)
strip_point_coords = _SF64Arr(0x268AFD0)  # @ 0x268afd0 (strip (arena-backed: shared native array)
                                    # point x/y packed rows)
strip_point_weights = _SF64Arr(0x261CD60)  # @ 0x261cd60 (strip (arena-backed: shared native array)
                                    # weights, one per point)
strip_row_totals = _SF64Arr(0x5F7B08)  # @ 0x5f7b08 (per-row (arena-backed: shared native array)
                                    # totals, written section 1)
panel_work_strip = _SF64Arr(0x66E1C0)  # @ 0x66e1c0 (panel strips) (arena-backed: shared native array)
panel_source_strip = _SF64Arr(0x66DC20)  # @ 0x66dc20 (cursor (arena-backed: shared native array)
                                    # row)
panel_report_strip = _SF64Arr(0x66ED00)  # @ 0x66ed00 (report (arena-backed: shared native array)
                                    # strips, same layout as the work strip)
row_carry_array = _SF64Arr(0xD7F860)  # @ 0xd7f860 (copy (arena-backed: shared native array)
                                    # destination; row k at index 38*k)

# Format-descriptor / string globals: address-only opaque cells (bytes live
# in the 0x47a8d8..0x4825xx constant bank; consumed by the pending-export
# FUN_00444f80 / FUN_004455e0).
class _FmtRef:
    """Address-only opaque token (format descriptor / static cursor).
    Carries `.addr` so the io runtime can materialise the arena bytes."""
    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr

    def __repr__(self):
        return "_FmtRef(0x%08x)" % self.addr


DAT_0047a8e0 = _FmtRef(0x47a8e0)  # @ 0x47a8e0 (address-only token)
DAT_0047a8e8 = _FmtRef(0x47a8e8)  # @ 0x47a8e8 (address-only token)
DAT_0047a8d8 = _FmtRef(0x47a8d8)  # @ 0x47a8d8 (address-only token)
DAT_0047a90c = _FmtRef(0x47a90c)  # @ 0x47a90c (address-only token)
DAT_0047a9d4 = _FmtRef(0x47a9d4)  # @ 0x47a9d4 (address-only token)
DAT_0047aa30 = _FmtRef(0x47aa30)  # @ 0x47aa30 (address-only token)
DAT_004824e4 = _FmtRef(0x4824e4)  # @ 0x4824e4 (address-only token)
DAT_00482520 = _FmtRef(0x482520)  # @ 0x482520 (address-only token)
DAT_004824b8 = _FmtRef(0x4824b8)  # @ 0x4824b8 (address-only token)
DAT_00482488 = _FmtRef(0x482488)  # @ 0x482488 (address-only token)
DAT_004823f8 = _FmtRef(0x4823f8)  # @ 0x4823f8 (address-only token)
DAT_00482538 = _FmtRef(0x482538)  # @ 0x482538 (address-only token)


def panel_strip_induction_sweep() -> None:
    # one shared &local link cell for the report writes (native *(cell+4) = cb)
    _report_link = [0]
    """Mirror of 0x424732..0x425586."""
    # 0x42473c-0x42474e: frame init.
    alt_cursor = 0                    # local_c @ [EBP-0x8] (row-block
                                      # cursor copy)
    point_hi = 0                      # [EBP-0xc]  (local_14.hi; R/S-array
                                      # cursor)
    point_lo = 0                      # [EBP-0x10] (local_14.lo; A/B-array
                                      # cursor)
    panel_strip_count.value = 0       # 0x670380 := 0
    # 0x424750: TEST EAX,EAX; JLE 0x424ca7 -- skip the whole row loop.
    if 0 < group_size_table.value:
        row_i = 0                     # dword index into row_point_counts
                                      # (+1/row)
        total_i = 0                   # element index into strip_row_totals
                                      # (+1/row)
        flag_i = 0                    # dword index into segment_enable_flags
        scale_sq = inv_beta_compressibility.value  # 0x424756: FLD
                                      # [0x26735c0]; FSTP [EBP-0x28]
        row_count = group_size_table.value   # [EBP-0x14]
        while 0 < row_count:          # 0x42477e-0x424c88 outer row loop
            row_points = row_point_counts[row_i]   # local_30 @ [EBP-0x2c]
            strip_row_totals[total_i] = C_ZERO     # FLD [0x47a938];
                                                   # FSTP [ESI]
            # 0x424781: CMP dword ptr [EDX+0x5a0],0x1; JZ 0x4247bc
            if row_point_counts[row_i + 0x168] == 1:
                # 0x4247bc-0x424808: counter bump, round(count * 0.5f).
                cnt = panel_strip_count.value + 1
                panel_strip_count.value = cnt
                # FILD row_points; FMUL float [0x47aae0] (=0.5f); CW OR
                # 0xc00 (round-toward-zero); FISTP dword [EBP-0x4].
                n_left = _i32(int(row_points * C_HALF_F))
                # 0x4247ef-0x42480d: accumulator cell is [EBX-0x8] with
                # EBX = 0x66f2a0 + 8*cnt -> element cnt+1 of the
                # 0x66f290 array.
                strip_influence_accum[cnt + 1] = C_ZERO
                local_8 = n_left                  # EDI = loop count (pseudo
                                                  # line 93 dead store)
                scale_sq_sq = scale_sq * scale_sq  # 0x4247e8-0x4247f7 (x87
                                                  # FLD/FMUL, squared scale)
                if 0 < n_left:
                    run = n_left + point_lo         # [EBP-0x40] (local_44.lo)
                    fixed = run                     # [EBP-0x3c] (never
                                                    # changes)
                    pdVar22 = point_lo              # ESI: element index into
                                                    # strip_point_coords
                    a_idx = run                     # local_4c.hi: index into
                                                    # strip_point_coords
                    b_idx = point_lo                # local_4c.lo: index into
                                                    # strip_point_weights
                    while 0 < n_left:   # 0x424849-0x424b38 strip loop
                        # -- 0x424849-0x4248b6: first sqrt ST0 arg, the
                        #    full 3-plane squared distance
                        #    (dA1^2)*scale_sq_sq + dA2^2 + dA3^2 with
                        #    dA1 = A[a_idx-0x2eda]-A[a_idx-0x1f3c]
                        #    (fld [ebx-0x176d0] - fld [ebx-0xf9e0]),
                        #    dA2 = A[a_idx-0xf9e]-A[a_idx]
                        #    (fld [ebx-0x7cf0] - fld [ebx]),
                        #    dA3 = A[a_idx+0xf9e]-A[a_idx+0x1f3c]
                        #    (fld [ebx+0x7cf0] - fld [ebx+0xf9e0];
                        #    0x424883-0x42489d, squared and fadd'ed into
                        #    the arg before the ffree block).
                        d1 = strip_point_coords[a_idx - 0x2eda] \
                            - strip_point_coords[a_idx - 0x1f3c]
                        d2 = strip_point_coords[a_idx - 0xf9e] \
                            - strip_point_coords[a_idx]
                        d3 = strip_point_coords[a_idx + 0xf9e] \
                            - strip_point_coords[a_idx + 0x1f3c]
                        arg = d1 * d1 * scale_sq_sq + d2 * d2 + d3 * d3
                        local_54 = sqrt_wait_stub(arg)   # FSTP [EBP-0x50]
                        # -- 0x4248c0-0x42497d: second call, pdVar22-based
                        #    (same 3-plane form, fld [esi+0xf9e0] /
                        #    fld [esi+0x7cf0] third pair at 0x4248ec-0x424906).
                        d4 = strip_point_coords[pdVar22 - 0x2eda] \
                            - strip_point_coords[pdVar22 - 0x1f3c]
                        d5 = strip_point_coords[pdVar22 - 0xf9e] \
                            - strip_point_coords[pdVar22]
                        d6 = strip_point_coords[pdVar22 + 0xf9e] \
                            - strip_point_coords[pdVar22 + 0x1f3c]
                        arg2 = d4 * d4 * scale_sq_sq + d5 * d5 + d6 * d6
                        # 0x42497d: CALL 0x44c058; FADD [EBP-0x50];
                        # FSTP ST1 (keep-copy); FLD [EAX](weights[b_idx]);
                        # FMUL [0x47a9d8]; FSTP [EBP-0x50] (the [EBP-0x50]
                        # slot is CLOBBERED with w*0.5 here — the sqrt(arg1)
                        # value is dead from this point); FLD ST0;
                        # FMUL [EBP-0x50]; FSTP [EBP-0x58].
                        w_half = strip_point_weights[b_idx] * C_HALF
                        fVar29 = (sqrt_wait_stub(arg2) + local_54) * w_half
                        # 0x424994-0x4249a1: P[cnt+1] += fVar29 (native
                        #    accumulator cell is [EBX-0x8] with
                        #    EBX = 0x66f2a0 + 8*cnt, i.e. element cnt+1 of
                        #    the 0x66f290 array); bVar27 = (run != fixed).
                        dVar4 = strip_influence_accum[cnt + 1] + fVar29
                        bVar27 = run != fixed
                        strip_influence_accum[cnt + 1] = dVar4
                        _t247("acc", cnt=cnt, b_idx=b_idx,
                              term=struct.pack("<d", fVar29).hex(),
                              wh=struct.pack("<d", w_half).hex(),
                              acc=struct.pack("<d", dVar4).hex())
                        if bVar27:
                            # 0x4249a3-0x424a3c: previous-point correction
                            # of P[cnt+1] (a_idx-based pair, shifted by -1,
                            # plus the +0x1f3b/+0xf9d third plane pair,
                            # fld [ecx+0xf9d8] / fld [edx+0x7ce8]); the
                            # correction sum is scaled by [EBP-0x50] = w*0.5
                            # (fmul [ebp-0x50] at 0x424a35), NOT by
                            # sqrt(arg1).
                            e1 = strip_point_coords[a_idx - 0x2edb] \
                                - strip_point_coords[a_idx - 0x1f3d]
                            e2 = strip_point_coords[a_idx - 0xf9f] \
                                - strip_point_coords[a_idx - 1]
                            e3 = strip_point_coords[a_idx + 0xf9d] \
                                - strip_point_coords[a_idx + 0x1f3b]
                            arg3 = e1 * e1 * scale_sq_sq + e2 * e2 + e3 * e3
                            fVar31 = sqrt_wait_stub(arg3)  # FSTP [EBP-0x68]
                            e4 = strip_point_coords[pdVar22 - 0x2edb] \
                                - strip_point_coords[pdVar22 - 0x1f3d]
                            e5 = strip_point_coords[pdVar22 - 3999] \
                                - strip_point_coords[pdVar22 - 1]
                            e6 = strip_point_coords[pdVar22 + 0xf9d] \
                                - strip_point_coords[pdVar22 + 0x1f3b]
                            arg4 = e4 * e4 * scale_sq_sq + e5 * e5 + e6 * e6
                            fVar28 = sqrt_wait_stub(arg4)
                            strip_influence_accum[cnt + 1] = \
                                (fVar28 + fVar31) * w_half + dVar4
                        # 0x424a3e-0x424a4c: totals[total_i] += fVar29.
                        dVar4 = strip_row_totals[total_i] + fVar29
                        strip_row_totals[total_i] = dVar4
                        if bVar27:
                            # 0x424a4e-0x424b26: same correction for
                            # totals[total_i] (third plane pair
                            # fld [ecx+0xf9d8] / fld [eax+0x7ce8] at
                            # 0x424aa0-0x424aae; scaled by [EBP-0x50] =
                            # w*0.5 at 0x424b33).
                            e1 = strip_point_coords[a_idx - 0x2edb] \
                                - strip_point_coords[a_idx - 0x1f3d]
                            e2 = strip_point_coords[a_idx - 0xf9f] \
                                - strip_point_coords[a_idx - 1]
                            e3 = strip_point_coords[a_idx + 0xf9d] \
                                - strip_point_coords[a_idx + 0x1f3b]
                            arg5 = e1 * e1 * scale_sq_sq + e2 * e2 + e3 * e3
                            fVar29 = sqrt_wait_stub(arg5)  # FSTP [EBP-0x60]
                            e4 = strip_point_coords[pdVar22 - 0x2edb] \
                                - strip_point_coords[pdVar22 - 0x1f3d]
                            e5 = strip_point_coords[pdVar22 - 3999] \
                                - strip_point_coords[pdVar22 - 1]
                            e6 = strip_point_coords[pdVar22 + 0xf9d] \
                                - strip_point_coords[pdVar22 + 0x1f3b]
                            arg6 = e4 * e4 * scale_sq_sq + e5 * e5 + e6 * e6
                            fVar31 = sqrt_wait_stub(arg6)
                            strip_row_totals[total_i] = \
                                (fVar31 + fVar29) * w_half + dVar4
                        # 0x424b28-0x424b36: advance all three cursors.
                        pdVar22 += 1
                        n_left -= 1
                        run += 1
                        a_idx += 1
                        b_idx += 1
                # 0x424b62-0x424bd9: copy the four source strips into the
                # panel slots [cnt+1] of panel_corner_* (native stores
                # [reg*8 + base+8] with reg = cnt -> element cnt+1) from
                # the source rows [point_hi+2] (native loads
                # [edx*8 + srcbase+8] with edx = point_hi+1).
                cnt = panel_strip_count.value
                i14 = point_hi + 2
                panel_corner_x0[cnt + 1] = source_corner_x0[i14]
                panel_corner_x1[cnt + 1] = source_corner_x1[i14]
                panel_corner_y0[cnt + 1] = source_corner_y0[i14]
                panel_corner_y1[cnt + 1] = source_corner_y1[i14]
                # 0x424bac: CMP dword ptr [flag_i],0x0; JZ 0x424c5b
                if segment_enable_flags[flag_i] != 0:
                    # 0x424bc5-0x424c54: psc/alt bumped first; the alt
                    # corners land at element psc_new+1 = cnt+2 from the
                    # alt source rows [alt_new+1]; the strength copy is
                    # P[cnt+2] = P[cnt+1] (fld [ebx*8+0x66f290] /
                    # fstp [eax*8+0x66f298], both regs = psc_new).
                    alt_strip_count.value = alt_cursor + 1
                    panel_strip_count.value = cnt + 1
                    panel_corner_x0[cnt + 2] = \
                        alt_source_corner_x0[alt_strip_count.value + 1]
                    panel_corner_x1[cnt + 2] = \
                        alt_source_corner_x1[alt_strip_count.value + 1]
                    panel_corner_y0[cnt + 2] = \
                        alt_source_corner_y0[alt_strip_count.value + 1]
                    panel_corner_y1[cnt + 2] = \
                        alt_source_corner_y1[alt_strip_count.value + 1]
                    strip_influence_accum[cnt + 2] = strip_influence_accum[cnt + 1]
                alt_cursor = alt_strip_count.value - 1
                point_hi += row_point_counts[row_i + 0x4ec]
                point_lo += row_points
            else:
                # 0x4247ae-0x4247b1: accumulate the row count only.
                point_lo += row_points
            # 0x424c7d-0x424c88: advance row cursors; DEC row_count; JG.
            row_i += 1
            total_i += 1
            flag_i += 1
            row_count -= 1

    # 0x424ca7-0x424ccc: second section entry.
    strip_count_copy = panel_strip_count.value   # puVar23
    total_u = 0.0                     # local_14 @ [EBP-0x10/-0xc] pair
    total_v = 0.0                     # local_1c @ [EBP-0x18/-0x14] pair
    _t247("s2_entry", strip_count=panel_strip_count.value,
          sel_a=mirror_pass_selector_a.value,
          sel_b=mirror_pass_selector_b.value)
    alt_cursor = panel_strip_count.value
    # 0x424cc6: TEST EDI,EDI; JZ 0x425308 -- skip to the trailing report.
    if panel_strip_count.value != 0:
        remaining_rows = panel_strip_count.value   # [EBP-0x1c]
        # 0x424ccd-0x424cd8: SETLE BL on mirror_pass_selector_a (signed
        # <= 0).
        flip_a = 1 if mirror_pass_selector_a.value < 1 else 0   # local_24
        # 0x424cdd: TEST EDI,EDI; JLE 0x4250e4 -- skip straight to report.
        if 0 < panel_strip_count.value:
            # 0x424ce6-0x424cf8: flag2 = (mirror_pass_selector_b != 0) ^ 1.
            flag2 = (1 if mirror_pass_selector_b.value != 0 else 0) ^ 1
            mirror_mode = flag2 | flip_a         # local_30 @ [EBP-0x2c]
            work_i = 0                   # element index into panel_work_strip
                                         # (the hi word of local_2c, +1 per
                                         # row)
            # ---- row loop, entered at LAB_00424d19 ----------------------
            while True:                  # 0x424d19..0x4250d6
                # 0x424d19-0x424d77: per-row setup on the work strip.
                center_x = (panel_work_strip[work_i - 0xb4]
                            + panel_work_strip[work_i]) * C_HALF   # local_3c
                inner_left = strip_count_copy   # local_34; decrements at
                                                # merge
                acc_u = 0.0              # local_5c
                source_i = 0             # element index into
                                         # panel_source_strip
                center_y = (panel_work_strip[work_i + 0xb4]
                            + panel_work_strip[work_i + 0x168]) * C_HALF
                                                             # local_4c
                panel_work_strip[work_i + 0x2d0] = C_ZERO
                panel_work_strip[work_i + 900] = C_ZERO
                acc_v = 0.0              # local_64
                # ---- inner restart block, LAB_00424da8 ------------------
                while True:              # 0x424da8..0x424ff3 (re-entered
                                         # per remaining source row)
                    # 0x424da8-0x424dea: flag/accumulator reset.
                    in_ST6 = C_ZERO      # x87 stack slots modelled as
                    bVar27 = True        # plain locals (dead initializers
                    local_74 = 0.0       # per Ghidra lines 262-272).
                    bVar5 = False
                    bVar6 = False
                    bVar7 = False
                    bVar10 = False
                    bVar8 = False
                    bVar9 = False
                    local_54 = center_y
                    local_44 = center_x
                    # ---- difference loop, LAB_00424deb ------------------
                    while True:          # 0x424deb..0x424fc1
                        # 0x424deb-0x424e4a: the four signed differences.
                        induction_scratch_a.value = local_44 \
                            - panel_source_strip[source_i]
                        induction_scratch_b.value = local_44 \
                            - panel_source_strip[source_i + 0xb4]
                        induction_scratch_c.value = local_54 \
                            - panel_source_strip[source_i + 0x168]
                        induction_scratch_d.value = local_54 \
                            - panel_source_strip[source_i + 0x21c]
                        _t247("diff", src=source_i,
                              cx=struct.pack("<d", local_44).hex(),
                              cy=struct.pack("<d", local_54).hex(),
                              a=struct.pack("<d", induction_scratch_a.value).hex(),
                              b=struct.pack("<d", induction_scratch_b.value).hex(),
                              c=struct.pack("<d", induction_scratch_c.value).hex(),
                              d=struct.pack("<d", induction_scratch_d.value).hex())
                        in_ST5 = induction_scratch_a.value \
                            * induction_scratch_a.value \
                            + induction_scratch_c.value \
                            * induction_scratch_c.value
                        fVar31 = induction_scratch_b.value \
                            * induction_scratch_b.value \
                            + induction_scratch_d.value \
                            * induction_scratch_d.value
                        in_ST2 = C_ZERO  # 0x424e7a-0x424e8d: zero pushes
                        fVar29 = C_ZERO  # (kept per Ghidra lines 283-286).
                        in_ST4 = C_ZERO
                        in_ST3 = C_ZERO
                        # 0x424e96-0x424ea6: FCOMP/FNSTSW/AND AH,0x5/JNP ->
                        # divide iff 1e-4 <= in_ST5 (ordered, note float
                        # compare against the double slot 0x47a950).
                        if C_1EM4 <= in_ST5:
                            in_ST2 = induction_scratch_a.value / in_ST5
                            fVar29 = induction_scratch_c.value / in_ST5
                        # 0x424ebe-0x424ece: same for fVar31.
                        if C_1EM4 <= fVar31:
                            in_ST4 = induction_scratch_b.value / fVar31
                            in_ST3 = induction_scratch_d.value / fVar31
                        # 0x424eed-0x424f49: the four-way flag ladder.
                        if bVar27:
                            # 0x424eed-0x424f07 arm (EDX == 1).
                            in_ST6 = (-fVar29 + in_ST3) * C_1_4PI
                            fVar29 = (in_ST2 - in_ST4) * C_1_4PI
                            local_74 = fVar29          # LAB_00424f46
                        elif bVar5:
                            # 0x424f0a-0x424f19 arm (EBX == 1).
                            in_ST6 = (-fVar29 + in_ST3) * C_1_4PI + in_ST6
                            fVar29 = local_74 - (in_ST2 - in_ST4) * C_1_4PI
                            local_74 = fVar29          # LAB_00424f46
                        elif bVar6:
                            # 0x424f1c-0x424f2b arm (ECX == 1).
                            in_ST6 = in_ST6 - (-fVar29 + in_ST3) * C_1_4PI
                            fVar29 = (in_ST2 - in_ST4) * C_1_4PI + local_74
                            local_74 = fVar29          # LAB_00424f46
                        elif bVar7:
                            # 0x424f2e-0x424f46 arm (ESI == 1).
                            in_ST6 = in_ST6 - (-fVar29 + in_ST3) * C_1_4PI
                            fVar29 = local_74 - (in_ST2 - in_ST4) * C_1_4PI
                            local_74 = fVar29          # LAB_00424f46
                        # 0x424f49-0x424f6f: (!bVar10 && flip_a == 0)
                        # arm -- negate local_54, switch to bVar5.
                        if (not bVar10) and flip_a == 0:
                            bVar27 = False
                            bVar5 = True
                            local_54 = -local_54
                            bVar10 = True
                            bVar6 = False
                            bVar7 = False
                            continue       # goto LAB_00424deb
                        # 0x424f6f-0x424faa: (!bVar8 && flag2 == 0) arm --
                        # switch to bVar6, maybe negate, flip local_44.
                        if (not bVar8) and flag2 == 0:
                            bVar27 = False
                            bVar5 = False
                            bVar6 = True
                            bVar7 = False
                            bVar8 = True
                            if flip_a == 0:
                                local_54 = -local_54
                            local_44 = mirror_plane_offset.value * C_TWO \
                                - local_44
                            continue       # goto LAB_00424deb
                        # 0x424faa-0x424fc1: (bVar9 || mirror_mode != 0) ->
                        # merge; else fall to the bVar7 arm and loop.
                        if bVar9 or mirror_mode != 0:
                            break          # goto LAB_00424ff3
                        bVar27 = False
                        bVar5 = False
                        local_54 = -local_54
                        bVar6 = False
                        bVar7 = True
                        bVar9 = True
                        continue           # do-while true -> LAB_00424deb
                    # ---- merge block, LAB_00424ff3 ----------------------
                    # 0x424ff3-0x425055: accumulate into acc_u/acc_v and
                    # advance the source row.
                    inner_left -= 1
                    acc_u = in_ST6 * panel_source_strip[source_i + 0x2d0] \
                        + acc_u
                    acc_v = local_74 * panel_source_strip[source_i + 0x2d0] \
                        + acc_v
                    _t247("merge", src=source_i,
                          st6=struct.pack("<d", in_ST6).hex(),
                          l74=struct.pack("<d", local_74).hex(),
                          gam=struct.pack("<d", panel_source_strip[source_i + 0x2d0]).hex(),
                          au=struct.pack("<d", acc_u).hex(),
                          av=struct.pack("<d", acc_v).hex())
                    source_i += 1
                    if inner_left < 1:
                        break              # goto code_r0x00425055
                    continue               # goto LAB_00424da8 (reset flags)
                # ---- code_r0x00425055: row transform --------------------
                # 0x425055-0x4250d6: cross products and write-back on the
                # current work row (pdVar22 = old work_i).
                pdVar1 = panel_work_strip[work_i + 0x168]
                pdVar2 = panel_work_strip[work_i + 0xb4]
                fVar29 = (acc_u * (pdVar1 - pdVar2)
                          - acc_v * (panel_work_strip[work_i]
                                     - panel_work_strip[work_i - 0xb4])) \
                    * panel_work_strip[work_i + 0x21c]
                work_i += 1                # local_2c hi word advances 1 row
                remaining_rows -= 1
                in_ST1 = panel_work_strip[work_i - 1 + 0x21c] \
                    * (pdVar1 - pdVar2)
                total_u += fVar29
                total_v += in_ST1
                panel_work_strip[work_i - 1 + 0x2d0] = \
                    -(fVar29 / state_scale_divisor.value) * C_TWO
                panel_work_strip[work_i - 1 + 900] = \
                    (in_ST1 / state_scale_divisor.value) * C_TWO
                _t247("rowtot", row=work_i - 1,
                      fv29=struct.pack("<d", fVar29).hex(),
                      st1=struct.pack("<d", in_ST1).hex(),
                      tu=struct.pack("<d", total_u).hex(),
                      tv=struct.pack("<d", total_v).hex(),
                      w2d0=struct.pack("<d", panel_work_strip[work_i - 1 + 0x2d0]).hex(),
                      w900=struct.pack("<d", panel_work_strip[work_i - 1 + 900]).hex())
                local_54 = center_y
                local_44 = center_x
                if remaining_rows < 1:
                    break                  # goto LAB_004250e4
                strip_count_copy = alt_cursor  # reloaded for the next
                                               # row's inner_left (Ghidra
                                               # keeps strip_count_copy as
                                               # the row-count copy)
                # continue -> LAB_00424d19
        # ---- LAB_004250e4: panel totals + report ------------------------
        # 0x4250e4-0x4250f9: fVar29 = ((cnt+1)*1)/cnt  (FILD int cnt,
        # FADD/FMUL float consts, FDIVP).
        fVar29 = ((strip_count_copy + C_1F) * C_1F) / strip_count_copy
        if flip_a == 0:
            # 0x4250fb-0x425113: fVar29 = (cnt*2+1)/(cnt*2).
            fVar29 = ((strip_count_copy * C_2F) + C_1F) \
                / (strip_count_copy * C_2F)
        # 0x425113-0x42512b: scale the two accumulators (FCHS on total_u).
        local_3c = _trunc_hi(center_x)
        total_u = -((total_u * fVar29 * C_TWO) / state_scale_divisor.value)
        total_v = (total_v * C_TWO) / state_scale_divisor.value
        _t247("scaled", tu=struct.pack("<d", total_u).hex(),
              tv=struct.pack("<d", total_v).hex(),
              f29=struct.pack("<d", fVar29).hex())
        # ffree(in_ST6..fVar29) -- stack housekeeping.
        FUN_00444f80(_report_link, 0x42, 0x784FF00, DAT_0047a9d4, 0, DAT_004824e4)
        local_3c = _trunc_hi(local_3c)
        # 0x42502e-0x425037: format token (length = 60, ptr = 0x47aa88);
        # Ghidra mis-renders the 8-byte cell as 2.6329452158836092e-307.
        _tok = _Pair8(0x3C, 0x47AA88)
        FUN_00444f80(_report_link, 0x42, 0x784FF00, DAT_0047aa30, _tok,
                     DAT_00482520)
        # 0x425039-0x425055: local_44 pair lo := panel_strip_count (element
        # no.), then the format-engine header line.
        local_44 = _Pair8(panel_strip_count.value, 0)
        FUN_004455e0(_report_link, DAT_0047a8e0, local_44)
        iVar25 = 1
        if 0 < panel_strip_count.value:
            report_i = 0               # element index into panel_report_strip
            left = panel_strip_count.value
            while 0 < left:            # 0x425177-0x4252f3 report row loop
                # local_54 pair lo := iVar25; hi dword is the stale upper
                # half of the previous local_54 double (native overwrites
                # only [EBP-0x50]).
                local_54 = _Pair8(iVar25, _hi32_of_double(local_54))
                local_44 = (panel_report_strip[report_i - 0xb4]
                            + panel_report_strip[report_i]) * C_HALF
                local_4c = (panel_report_strip[report_i - 0x21c]
                            + panel_report_strip[report_i - 0x168]) * C_HALF
                FUN_00444f80(_report_link, 0x42, 0x784FF00, DAT_0047a8e8,
                             local_54, DAT_004824b8)
                local_54 = local_44
                FUN_004455e0(_report_link, DAT_0047a90c, local_54)
                local_44 = local_4c
                FUN_004455e0(_report_link, DAT_0047a90c, local_44)
                local_44 = panel_report_strip[report_i + 0xb4] \
                    / (pass_count_total.value * C_TWO)
                FUN_004455e0(_report_link, DAT_0047a90c, local_44)
                local_44 = panel_report_strip[report_i + 0x168]
                FUN_004455e0(_report_link, DAT_0047a90c, local_44)
                local_44 = panel_report_strip[report_i + 0x21c]
                FUN_004455e0(_report_link, DAT_0047a8d8, local_44)
                iVar25 += 1
                report_i += 1
                left -= 1

    # ---- 0x425308 onwards: trailing report + copy loop --------------------
    FUN_00444f80(_report_link, 0x42, 0x784FF00, DAT_0047a9d4, 0, DAT_00482488)
    local_44 = total_v * total_v
    # 0x425330-0x425342: FCOMP/FNSTSW/TEST AH,0x40/JNZ -- skip iff
    # total_u == 0.0 (parity: C3 set means equal).
    if total_u != C_ZERO:
        induction_report_ratio.value = local_44 / (total_u * C_PI_F)
    _t247("ratio", vv=struct.pack("<d", local_44).hex(),
          tu=struct.pack("<d", total_u).hex(),
          tv=struct.pack("<d", total_v).hex(),
          ratio=struct.pack("<d", induction_report_ratio.value).hex())
    local_4c = total_u
    FUN_00444f80(_report_link, 0x42, 0x784FF00, DAT_0047a90c, local_4c,
                 DAT_004823f8)
    local_4c = total_v
    FUN_004455e0(_report_link, DAT_0047a90c, local_4c)
    local_4c = induction_report_ratio.value
    FUN_004455e0(_report_link, DAT_0047a90c, local_4c)
    fVar29 = local_44
    local_44 = ((_x87_div(C_ONE, induction_report_ratio.value) + C_004F)
                * (fVar29 / C_PI_F))
    # ffree(fVar29 / C_PI_F) -- dead push, omitted.
    FUN_004455e0(_report_link, DAT_0047a8d8, local_44)
    local_44 = total_u
    FUN_00444f80(_report_link, 0x25, 0x784FF00, DAT_0047a90c, local_44,
                 DAT_00482538)
    total_u = total_v
    FUN_004455e0(_report_link, DAT_0047a90c, total_u)
    total_u = induction_report_ratio.value
    FUN_004455e0(_report_link, DAT_0047a8d8, total_u)   # Var30 = result (unused)

    # ---- 0x4254a5-0x425575: trailing copy loop over carry_copy_row_count
    #      rows ---------------------------------------------------------
    if 0 < carry_copy_row_count.value:
        piVar24 = 0                    # dword index into
                                       # carry_copy_group_counts
        w_row = 0                      # element index into row_carry_array
                                       # (0x130 bytes = 38 elements per row)
        iVar25 = carry_copy_row_count.value
        while 0 < iVar25:
            iVar14 = carry_copy_group_counts[piVar24]
            if iVar14 != 0:
                iVar16 = 0
                if 0 < iVar14:
                    # 0x254f3-0x254fd: sum the iVar14 ints at
                    # carry_copy_index_sums (4-wide unroll + scalar tail).
                    piVar15 = 0        # dword index into
                                       # carry_copy_index_sums
                    iVar26 = iVar14
                    if 3 < iVar14:
                        while 3 < iVar26:
                            iVar16 += carry_copy_index_sums[piVar15] \
                                + carry_copy_index_sums[piVar15 + 1] \
                                + carry_copy_index_sums[piVar15 + 2] \
                                + carry_copy_index_sums[piVar15 + 3]
                            piVar15 += 4
                            iVar26 -= 4
                    while 0 < iVar26:
                        iVar16 += carry_copy_index_sums[piVar15]
                        piVar15 += 1
                        iVar26 -= 1
                # LAB_004254ff.
                iVar26 = carry_copy_group_counts[piVar24 - 9]
                if 0 < iVar26:
                    # src element index into strip_row_totals:
                    # iVar16 - sum[-1 + iVar14].
                    src = iVar16 - carry_copy_index_sums[iVar14 - 1]
                    dst = w_row        # element index into row_carry_array
                    # 0x2551f-0x2555f: copy iVar26 doubles (4-wide unroll +
                    # scalar tail), strip_row_totals[src + j] ->
                    # row_carry_array[w_row + j].
                    while 3 < iVar26:
                        row_carry_array[dst] = strip_row_totals[src]
                        row_carry_array[dst + 1] = strip_row_totals[src + 1]
                        row_carry_array[dst + 2] = strip_row_totals[src + 2]
                        row_carry_array[dst + 3] = strip_row_totals[src + 3]
                        src += 4
                        dst += 4
                        iVar26 -= 4
                    while 0 < iVar26:
                        row_carry_array[dst] = strip_row_totals[src]
                        src += 1
                        dst += 1
                        iVar26 -= 1
            # LAB_0042555f.
            piVar24 += 1
            w_row += 38                # 0x130 bytes / 8 per row
            iVar25 -= 1
    # 0x425577: ffree / POP / RET.
    return


FUN_00424732 = panel_strip_induction_sweep  # legacy alias for callers
