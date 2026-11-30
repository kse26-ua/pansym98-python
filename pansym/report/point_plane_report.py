"""point_plane_report (FUN_004267a4) — readable translation of Pansym98.exe
code at 0x4267a4.

Native address range: 0x4267a4 .. 0x426c35 (exclusive end), 1169 addresses,
38 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004267a4()  [cdecl]
Callers:           0x4018c8.
Callees:           formatted_write (0x444f80, forrtl WRITE entry, pending
                   export); write_record_value (0x4455e0, forrtl format
                   engine, pending export); influence_column_average
                   (0x40598f, plane-fit helper, polished); sqrt_wait_stub
                   (0x44c058, polished); math_wait_stub_op1b (0x44c0ac,
                   acos/atan-like, polished); math_wait_stub_op24 (0x4504ff,
                   rand-like, polished); wseq_write_acquire (0x452960,
                   forrtl READ entry, polished); wseq_record_emit_engine
                   (0x452cd0, forrtl reader helper, polished).
Constants (image-verified):  double@0x47a918 = 57.29577951308232 (rad->deg,
                   exact 180/pi), double@0x47a920 = 0.699999988079071
                   (0.7f upcast), double@0x47a928 = 3.5, double@0x47a930 =
                   1.4285714626312256 ((10/7)f upcast), double@0x47a940 =
                   0.20000000298023224 (0.2f upcast), double@0x47a948 = 1.0,
                   double@0x47a950 = 9.999999747378752e-05, double@0x47a938
                   = 0.0, token (107, 0x47a968) via dwords at 0x47a968.
Semantics:         per-record probe report: reads report_record_count
                   (x,y,z) probe points, plane-fits each through
                   influence_column_average, evaluates the load factor from
                   mach_number^2 (random-draw fallback), and prints the
                   12-field record including the three direction angles
                   (math_wait_stub_op1b component/length ratio * rad->deg).
ST0-arg conventions (per slice rules, passed explicitly):
  math_wait_stub_op24: 3.5 (FLD [0x47a928] at 0x4269e5 before the CALL).
  sqrt_wait_stub: the 3-term sum of squares (FLD [EBP-0x48] at 0x426a0c).
  math_wait_stub_op1b: the component/length ratio (FLD comp; FDIV [EBP-0x48]
                before each CALL at 0x426b39/0x426b63/0x426b8d).
Translation notes (preserved verbatim from the raw translation):
- FSINCOS: local_c = cos(flow_alpha_rad), local_14 = sin(flow_alpha_rad)
  (Ghidra's fcos/fsin split of the single FSINCOS at 0x4267b6).
- Branch polarities verified against the listing: outer guard
  (SETLE/SETNZ AND at 0x42680a-0x42681d), per-record status exit
  (0x426912-0x426923: stay iff iVar2 <= 0 && iVar2 != -1), the length
  compare (AND AH,0x41; JP at 0x42698a: then-branch iff local_1c > 1e-4
  or unordered -> Ghidra's `x<c == (x==c)` rendering is exact), and the
  fVar6 sign compare (AND AH,0x41; JP at 0x4269cc: rand-arm iff fVar6 > 0
  or unordered).
- The local_4c pair: after the write_record_value format call its low dword
  may be rewritten by the callee; the per-iteration token keeps the stale
  high dword (0x47a968 on the first pass).  Modelled as a _Pair8 whose
  .lo is refreshed and whose .hi persists.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_004267a4.py`` to
``pansym/report/point_plane_report.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004267a4.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct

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

try:
    from pansym.influence.influence_column_average import influence_column_average  # native 0x40598f
except ImportError:  # pending export; real module shadows this once polished
    def influence_column_average(*args):
        raise NotImplementedError(
            "FUN_0040598f (0x40598f) is a pending export")
from pansym.native.crtmath import sqrt_wait_stub           # native 0x44c058 (polished)
from pansym.native.math_wait_stub_op1b import math_wait_stub_op1b      # native 0x44c0ac (polished)
from pansym.native.math_wait_stub_op24 import math_wait_stub_op24      # native 0x4504ff (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store
try:
    from pansym.runtime.forrtl.wseq_write_acquire import wseq_write_acquire  # native 0x452960
except ImportError:  # pending export; real module shadows this once polished
    def wseq_write_acquire(*args):
        raise NotImplementedError(
            "FUN_00452960 (0x452960) is a pending export")
try:
    from pansym.runtime.forrtl.wseq_record_emit_engine import wseq_record_emit_engine  # native 0x452cd0
except ImportError:  # pending export; real module shadows this once polished
    def wseq_record_emit_engine(*args):
        raise NotImplementedError(
            "FUN_00452cd0 (0x452cd0) is a pending export")


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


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
    """One 8-byte cell viewed as two dwords (lo, hi)."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)


C_ZERO = 0.0
C_ONE = 1.0
C_1EM4 = 9.999999747378752e-05   # double at 0x47a950
C_RAD2DEG = 57.29577951308232    # double at 0x47a918
C_07 = 0.699999988079071         # double at 0x47a920
C_35 = 3.5                       # double at 0x47a928 (op24 ST0)
C_10_7 = 1.4285714626312256      # double at 0x47a930
C_02 = 0.20000000298023224       # double at 0x47a940

# ------------------------------------------------------------- scalar globals
flow_alpha_rad = _SF64(0x2673540)    # @ 0x2673540 (angle a; FSINCOS source; registry) (arena-backed: shared native cell)
mach_number = _SF64(0x26735B0)       # @ 0x26735b0 (radius; squared into local_1c; (arena-backed: shared native cell)
                           # registry)
report_record_count = _SI32(0x26C5DD4)  # @ 0x26c5dd4 (record count) (arena-backed: shared 0x26c5d block)

probe_point_x = _SF64(0x5F4640)     # @ 0x5f4640 (point x / read target) (arena-backed: shared native cell)
probe_point_y = _SF64(0x5F4638)     # @ 0x5f4638 (point y) (arena-backed: shared native cell)
probe_point_z = _SF64(0x5F4630)     # @ 0x5f4630 (point z) (arena-backed: shared native cell)
probe_dir_x = _SF64(0x5F4628)       # @ 0x5f4628 (plane direction x) (arena-backed: shared native cell)
probe_dir_y = _SF64(0x5F4620)       # @ 0x5f4620 (plane direction y) (arena-backed: shared native cell)
probe_dir_z = _SF64(0x5F4618)       # @ 0x5f4618 (plane direction z) (arena-backed: shared native cell)

# Format-descriptor / string globals: address-only opaque cells.
DAT_0047a9d4 = object()   # @ 0x47a9d4
DAT_0047a960 = object()   # @ 0x47a960
DAT_0047a958 = object()   # @ 0x47a958
DAT_0047a8e8 = object()   # @ 0x47a8e8
DAT_0047a8f0 = object()   # @ 0x47a8f0
DAT_0047a90c = object()   # @ 0x47a90c
DAT_0047a8d8 = object()   # @ 0x47a8d8
DAT_004826e8 = object()   # @ 0x4826e8
DAT_00482700 = object()   # @ 0x482700


def point_plane_report() -> None:
    """Mirror of 0x4267a4..0x426c26."""
    local_20 = 0                       # [EBP-0x1c] (influence_column_average
                                       # arg 7)
    local_40_0 = 0                     # local_40[0] iolist head cell
    # 0x4267b6-0x4267cf: FSINCOS on flow_alpha_rad (80-bit arg; the two
    # binary64 results may differ from native by an ulp).
    _a = flow_alpha_rad.value
    fVar8 = math.cos(_a)               # local_c  (FSINCOS cosine half)
    fVar3 = math.sin(_a)               # local_14 (FSINCOS sine half)
    local_c = fVar8
    local_14 = fVar3
    local_1c = mach_number.value * mach_number.value
    # 0x4267dc-0x4267f1: first READ (unit 0x21, fmt 0x47a9d4).
    iVar1 = wseq_write_acquire([local_40_0], 0x21, 0x784FF03,
                               DAT_0047a9d4, 0)
    # 0x426804-0x42681d: enter iff (iVar1 <= 0) && (iVar1 != -1).
    if iVar1 < 1 and iVar1 != -1:
        # 0x426826-0x426842: header WRITE with the count in local_4c.
        local_4c = _Pair8(report_record_count.value, 0)   # lo := count
        local_40_0 = 0
        FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a8e8,
                     local_4c, DAT_004826e8)
        # 0x426849-0x42685c: format engine header (token (0x6b, 0x47a968)).
        local_4c = _Pair8(0x6B, 0x47A968)
        FUN_004455e0([0], DAT_0047a8f0, local_4c)
        # 0x42685e-0x42688a: per-record loop, counts down in EBX.
        iVar1 = report_record_count.value
        while 0 < iVar1:
            # 0x42688c-0x4268a5: READ of the x record; token keeps the
            # stale high dword across iterations.
            local_4c = _Pair8(0x5F4640, local_4c.hi)
            iVar2 = wseq_write_acquire([0], 0x21, 0x784FF03,
                                       DAT_0047a960, local_4c)
            if iVar2 == 0:
                local_4c = _Pair8(0x5F4638, local_4c.hi)
                iVar2 = wseq_record_emit_engine([0], DAT_0047a960, local_4c)
                if iVar2 == 0:
                    local_4c = _Pair8(0x5F4630, local_4c.hi)
                    iVar2 = wseq_record_emit_engine([0], DAT_0047a958,
                                                    local_4c)
            # 0x426912-0x426923: stop the loop iff iVar2 > 0 or == -1.
            if 0 < iVar2 or iVar2 == -1:
                break
            # 0x426926-0x42694b: plane fit through the point.
            _slot = _Pair8(0, 0)       # &local_20 analogue (value 0)
            influence_column_average(probe_point_x, probe_point_y,
                                     probe_point_z,
                                     probe_dir_x, probe_dir_y, probe_dir_z,
                                     id(_slot))
            # 0x42694e-0x426971: length^2 of the direction (3 terms).
            fVar6 = probe_dir_x.value * probe_dir_x.value \
                + probe_dir_y.value * probe_dir_y.value
            local_4c_val = probe_dir_z.value * probe_dir_z.value + fVar6
            # 0x426976-0x42698a: AND AH,0x41; JP -> then-branch iff
            # local_1c > 1e-4 (or unordered).  `(x < c) == (x == c)` is
            # Ghidra's exact ordered-rendering of that test.
            if (math.isnan(local_1c)
                    or ((local_1c < C_1EM4) == (local_1c == C_1EM4))):
                fVar6 = (C_ONE - local_4c_val) * local_1c * C_02 + C_ONE
                fVar5 = C_ZERO
                # 0x4269c1-0x4269cc: rand arm iff fVar6 > 0 (or unordered).
                if (math.isnan(fVar6)
                        or ((fVar6 < fVar5) == (fVar6 == fVar5))):
                    fVar6 = math_wait_stub_op24(C_35)      # ST0 arg 3.5
                    fVar5 = ((fVar6 - C_ONE) / C_07) / local_1c
                else:
                    fVar5 = -(C_10_7 / local_1c)
            else:
                fVar5 = C_ONE - local_4c_val
            local_54 = fVar5
            # ffree(fVar6) -- dead, omitted.
            # 0x426a0c-0x426a13: sqrt with the 3-term sum as ST0 arg.
            fVar6 = sqrt_wait_stub(local_4c_val)
            local_4c_val = fVar6
            # 0x426a16-0x426b32: the 12-field report record.
            local_5c = probe_point_x.value
            local_40_0 = 0
            FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a90c,
                         local_5c, DAT_00482700)
            local_5c = probe_point_y.value
            FUN_004455e0([0], DAT_0047a90c, local_5c)
            local_5c = probe_point_z.value
            FUN_004455e0([0], DAT_0047a90c, local_5c)
            local_5c = probe_dir_x.value
            FUN_004455e0([0], DAT_0047a90c, local_5c)
            local_5c = probe_dir_y.value
            FUN_004455e0([0], DAT_0047a90c, local_5c)
            local_5c = probe_dir_z.value
            FUN_004455e0([0], DAT_0047a90c, local_5c)
            local_5c = local_54
            FUN_004455e0([0], DAT_0047a90c, local_5c)
            local_54 = probe_dir_x.value + local_c
            FUN_004455e0([0], DAT_0047a90c, local_54)
            local_54 = probe_dir_y.value + local_14
            FUN_004455e0([0], DAT_0047a90c, local_54)
            local_54 = probe_dir_z.value
            FUN_004455e0([0], DAT_0047a90c, local_54)
            # 0x426b39-0x426b9c: three angle fields (math_wait_stub_op1b
            # with the component/length ST0 arg, result * 57.29577...).
            fVar6 = math_wait_stub_op1b(probe_dir_x.value / local_4c_val)
            local_54 = fVar6 * C_RAD2DEG
            FUN_004455e0([0], DAT_0047a90c, local_54)
            fVar6 = math_wait_stub_op1b(probe_dir_y.value / local_4c_val)
            local_54 = fVar6 * C_RAD2DEG
            FUN_004455e0([0], DAT_0047a90c, local_54)
            fVar6 = math_wait_stub_op1b(probe_dir_z.value / local_4c_val)
            local_4c_val = fVar6 * C_RAD2DEG
            FUN_004455e0([0], DAT_0047a8d8, local_4c_val)
            iVar1 -= 1
    # 0x426c26: ffree / epilogue.
    return


FUN_004267a4 = point_plane_report  # legacy alias for callers
