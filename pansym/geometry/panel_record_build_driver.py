"""panel_record_build_driver (FUN_0042b357) — polished translation of
Pansym98.exe code at 0x42b357.

Native address range: 0x42b357 .. 0x42e065 (exclusive end), 11534 addresses,
272 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042b357()  [cdecl]
Callers:           0x427070 (input_card_dispatch_driver).
Callees:           FUN_00433c84 (0x433c84, pending); three_axis_point_rotation
                   (0x42aa02, polished this batch); FUN_00449050 (0x449050,
                   pending); FUN_00441531 (0x441531, pending); x87_sqrt
                   (0x44c058, polished); FUN_00454120 (0x454120, pending);
                   FUN_00433e96 (0x433e96, pending); math_wait_stub_op20
                   (0x44c133, polished — WAIT stub); FUN_00444f80 (0x444f80,
                   pending); FUN_0044191b (0x44191b, pending); FUN_004495b0
                   (0x4495b0, pending); FUN_004455e0 (0x4455e0, pending);
                   FUN_00441690 (0x441690, pending); FUN_00440def (0x440def,
                   pending).

Semantics:
  Card-driven panel record builder: normalizes the grid_point_count input
  table (copy / read-entry / mod-100 arms), then loops over the
  panel_id_pairs overlap window rotating and merging per-panel record
  groups (via three_axis_point_rotation about the 0x1dc3240 block),
  transforms the target records, and finally writes the geometry_plane_00..11
  rows, the per-point int-table rows at group_size_table, and the merge
  halves.

Constants (read from image bytes):
  double@0x47ab10 = 1e-5            double@0x47ab38 = 0.5 (C_HALF)
  double@0x47ab40 = 1.0             double@0x47ab50/54 = 0.0 (dword pair)
  double@0x47abd8 = 100.0           float @0x47aca8 = 2.0f
  float @0x47ac88 = 1.0f            float @0x47acac = 10.0f
  float @0x47acb0 = 100.0f          double@0x47abe8 = 57.29999923706055

Translation notes (branch polarities verified against the rea
address-annotated listing; evidence: session tool-results file
fun42b357_annotated.txt):
1. grid_point_count normalize arms (0x42b7a6..0x42b927): native is
   d0==0 -> record copy; (d0-1) unsigned < 100 -> read-entry (0x42b893,
   JC); d0 > 100 -> mod-100 arm (0x42b808, JG); fall-through (d0 <= 0)
   -> FUN_00441690 arm (JGE 0x42b7d8 targets the FFREE block at 0x42b7d8).
   Ghidra renders the second condition as `d0 < 0x65`; reachable behaviour
   is identical (1..100 -> read-entry, >100 -> mod-100, <0 -> 441690 after
   negation). Translated per Ghidra pseudo.
2. Both `(int)ROUND(...)` sites (0x42b81a..0x42b82e, 0x42bc64..0x42bc78)
   set the x87 control word with OR 0xC00 (RC = toward -infinity), so the
   FISTP floors its operand; for the integer-valued operands here floor
   equals round. Modelled with math.floor; float32 rounding of the FDIV
   operand noted where relevant.
3. x87_sqrt ST0 arguments at 0x42c4e5 and 0x42c53f: Ghidra renders a
   single squared difference, but the native x87 sequence (traced stack:
   FLD/FSTP ST1/ST2/ST3/ST4 shuffle at 0x42c49b..0x42c4e5) computes a SUM
   OF TWO SQUARES: (v[-0x33b]-v[-0x2a3])**2 + (v[-0x2ef]-v[-599])**2 and
   (v[-0x33a]-v[-0x2a2])**2 + (v[-0x2ee]-v[-0x256])**2 respectively
   (identical shape to the explicitly-rendered sums at 0x42d7c8/0x42d855).
   Translated per assembly.
4. Clamp gates 0x42c5bd/0x42c60a (FCOMP 1e-5; AND AH,0x5; JNP): body runs
   iff value >= 1e-5 strictly-ordered; Ghidra's `1e-5 <= x` is exact.
   Min/max loop gates (0x42becb/0x42c1d6, AND AH,0x5 JP / AND AH,0x41
   JNZ) match Ghidra's `<` renderings.
5. FUN_0044191b out-params: modelled with holder objects. Native slot
   truth: first call 4th arg = &[EBP-0x5c] whose callee write is then
   OVERWRITTEN by `SETLE (local_8 <= 0)`; the copy gate is local_8 > 0
   with count local_8. Second call 4th arg = &[EBP-0x58] (the local_5c
   pair); the gate re-reads the SETLE byte at [EBP-0x5c] (== local_64
   high dword == local_8 > 0); the count is [EBP-0x54] (== local_5c
   high dword; callee-writable, UNRESOLVED semantics).
6. Ghidra slot aliasing in the big loop: local_5c spans [EBP-0x58..-0x54]
   (lo = panel_record_counts[first panel], hi = local_8), local_64 spans
   [EBP-0x60..-0x5c] (lo = panel_point_counts[first panel], hi = SETLE byte).
   Modelled with separate Python locals; the first-call 4th-arg holder
   (out1) is discarded except for documentation.
7. local_44 is a cursor over the int pairs at panel_id_pairs that advances
   ONE int per iteration while reading TWO (overlapping window); its high
   dword carries (local_30 < 1) and is tested by the 0x603c28/0x603c30
   loops (native CMP [EBP-0x3c],0 with [EBP-0x3c] = SETLE(local_30)).
8. Globals shared with translated callees at the same native addresses
   (0x1dc3240..0x1dc3280 block for three_axis_point_rotation /
   FUN_00433e96, the 0x24ea9e0 record array for FUN_00433c84) are injected
   into those modules' namespaces at call time (module-attribute patching),
   which is the Python equivalent of the shared native addresses.
9. Unrolled-by-4 loops are modelled as plain range loops (established
   convention; every store index was cross-checked against the listing).
10. float10 modelled as binary64; x87 80-bit chains may differ by ulp.
11. RAW DEFECT CARRIED: `_cdiv(local_54, d0m1)` (0x42d0e7-ish path,
    row_merge_mode == 2 half-step merge) is referenced but was never
    defined in the raw module; provided here as C truncating division
    (identical to the _idiv convention). Flagged for the verify pass.
- UNRESOLVED: none beyond the documented callee-side items above.


Moved from the flat ``port_sync/FUN_0042b357.py`` to
``pansym/geometry/panel_record_build_driver.py`` (deep-refactor step 21,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042b357.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.cells import SharedF64Arr as _SF64Arr  # VERIFY-stage shared native-cell store
import math
import struct

# Env-gated binary64 capture of the W1 plane-write source values
# (native-validated cycle 16: geometry_plane_05 elem 6 = cell 0x2687180,
# scratch source assembled_records elem 3002). Inert unless set.
from pansym import trace as _trace
import json as _json

_TRACE_W1COPY = _trace.path("PANSYM_TRACE_W1COPY")


def _bitsw(x):
    return struct.unpack("<Q", struct.pack("<d", float(x)))[0]


_W1_ROW = [0]


def _tW1(ev, **kw):
    if _TRACE_W1COPY:
        print(_json.dumps({"ev": ev, "row": _W1_ROW[0], **kw}), flush=True)


# Env-gated binary64 capture of every write to record_family_06 element 5
# (= assembled_records[3005] = native cell 0x24f07c8, cycle 18 first-
# divergent-store trace between the xfm loop and the W1 copy). Inert unless
# set; proven byte-identical env-off vs env-on.
_TRACE_FAM6 = _trace.path("PANSYM_TRACE_FAM6")


def _tF6(ev, **kw):
    if _TRACE_FAM6:
        print(_json.dumps({"ev": ev, **kw}), flush=True)


def _fam6row(tag):
    # row snapshot of fam06 elements 4..6 plus the assembled_records
    # aliases (3004..3006) to verify shared-arena aliasing
    if _TRACE_FAM6:
        _tF6(tag,
             e4=_bitsw(record_family_06[4]), e5=_bitsw(record_family_06[5]),
             e6=_bitsw(record_family_06[6]),
             a4=_bitsw(assembled_records[3004]),
             a5=_bitsw(assembled_records[3005]),
             a6=_bitsw(assembled_records[3006]))


def _fam6rot(tag):
    # rotation parameter snapshot for 80-bit replay classification
    if _TRACE_FAM6:
        _tF6(tag,
             ox=_bitsw(rotation_offset_x.as_double()),
             oy=_bitsw(rotation_offset_y.as_double()),
             oz=_bitsw(rotation_offset_z.as_double()),
             pivot=_bitsw(rotation_pivot.value),
             cy=_bitsw(rotation_center_y.value),
             cz=_bitsw(rotation_center_z.value),
             a1=_bitsw(rotation_angle_a1.value),
             a2=_bitsw(rotation_angle_a2.value),
             a3=_bitsw(rotation_angle_a3.value))

from pansym.geometry.three_axis_point_rotation import three_axis_point_rotation as _ROTATE_IMPL
from pansym.native.crtmath import FUN_0044c058  # native 0x44c058 x87_sqrt (polished)

x87_sqrt = FUN_0044c058
try:
    from pansym.native.crtmath import math_wait_stub_op20 as FUN_0044c133  # 0x44c133
except ImportError:  # legacy-alias fallback (alias pending, other stream)
    try:
        from pansym.native.crtmath import FUN_0044c133
    except ImportError:
        def FUN_0044c133(*args):
            raise NotImplementedError(
                "FUN_0044c133 (0x44c133) is a pending export")
try:
    from pansym.geometry.scale_assembled_records import FUN_00433c84 as _FUN_00433C84_IMPL
except ImportError:
    def _FUN_00433C84_IMPL(*args):
        raise NotImplementedError(
            "FUN_00433c84 (0x433c84) is a pending export")
try:
    from pansym.geometry.rotate_assembled_records import FUN_00433e96 as _FUN_00433E96_IMPL
except ImportError:
    def _FUN_00433E96_IMPL(*args):
        raise NotImplementedError(
            "FUN_00433e96 (0x433e96) is a pending export")
try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050  # native 0x449050 (pending)
except ImportError:
    def FUN_00449050(*args):
        raise NotImplementedError(
            "FUN_00449050 (0x449050) is a pending export")
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0  # native 0x4495b0 (pending)
except ImportError:
    def FUN_004495b0(*args):
        raise NotImplementedError(
            "FUN_004495b0 (0x4495b0) is a pending export")
try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending)
except ImportError:
    def FUN_00444f80(*args):
        raise NotImplementedError(
            "FUN_00444f80 (0x444f80) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending)
except ImportError:
    def FUN_004455e0(*args):
        raise NotImplementedError(
            "FUN_004455e0 (0x4455e0) is a pending export")
try:
    from pansym.native.ipow_square_multiply import FUN_00454120  # native 0x454120 (pending)
except ImportError:
    def FUN_00454120(*args):
        raise NotImplementedError(
            "FUN_00454120 (0x454120) is a pending export")
try:
    from pansym.geometry.spline_knot_table_build import FUN_0044191b  # native 0x44191b (pending)
except ImportError:
    def FUN_0044191b(*args):
        raise NotImplementedError(
            "FUN_0044191b (0x44191b) is a pending export")
try:
    from pansym.geometry.spacing_table_fill_fraction import FUN_00441531  # native 0x441531 (pending)
except ImportError:
    def FUN_00441531(*args):
        raise NotImplementedError(
            "FUN_00441531 (0x441531) is a pending export")
try:
    from pansym.geometry.spacing_table_fill import FUN_00441690  # native 0x441690 (pending)
except ImportError:
    def FUN_00441690(*args):
        raise NotImplementedError(
            "FUN_00441690 (0x441690) is a pending export")
try:
    from pansym.geometry.emit_grid_interpolate import FUN_00440def  # native 0x440def (pending)
except ImportError:
    def FUN_00440def(*args):
        raise NotImplementedError(
            "FUN_00440def (0x440def) is a pending export")

import pansym.geometry.three_axis_point_rotation as _M_2AA02
try:
    import pansym.geometry.scale_assembled_records as _M_33C84
except ImportError:
    _M_33C84 = None
try:
    import pansym.geometry.rotate_assembled_records as _M_33E96
except ImportError:
    _M_33E96 = None


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _f32(x: float) -> float:
    return struct.unpack("<f", struct.pack("<f", float(x)))[0]


def _cdiv(a: int, b: int) -> int:
    # RAW DEFECT CARRIED: referenced at the row_merge_mode==2 half-step
    # merge but never defined in the raw module.  Provided as x86 CDIV/IDIV
    # truncating division (identical to the _idiv convention).
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def _x87_div(a: float, b: float) -> float:
    """x87 FDIV with the default masked status word: division by zero
    yields a signed infinity (0/0 and inf/inf yield the quiet NaN);
    the FPU never raises.  Python's `/` raises ZeroDivisionError, so the
    FDIV sites that can see a zero divisor route through this model."""
    try:
        return a / b
    except ZeroDivisionError:
        if a == 0.0 or a != a or b != b:
            return float("nan")
        neg = (math.copysign(1.0, a) < 0.0) != (math.copysign(1.0, b) < 0.0)
        return -float("inf") if neg else float("inf")


def _strip_angle(dy: float, dz: float) -> float:
    """Strip rotation angle for the 0x42c310 FUN_0044c133 worker call.

    The worker (CRT atan2 behind the op-0x20 WAIT stub) receives
    ST0 = dz (signed strip z-span) and ST1 = dy from the FLD/FSTP
    shuffle at 0x42c2e8..0x42c30e and the caller stores
    0.0 - atan2(dy, dz) as local_5c_d.  Modelled as
    -math.atan2(dy, dz) + 0.0: the trailing + 0.0 is the IEEE
    0.0 - (+0.0) = +0.0 normalisation (identity for every nonzero
    value) matching the native worker's zero-route (fldz) — cdb
    cycle-36 ground truth: (dz=+3.5, dy=+0.0) -> +0.0 bits
    (validation/debug/variant04_20261127/c36_ret.log), (dz=-5.0,
    dy=+1e-5) -> -(pi - 2e-6) = double 0xC00921FA47D4B30D
    (c36b_ang_example.log angle cell; math.atan2(1e-5, -5.0) ==
    math.pi - 2e-6 bit-exactly)."""
    return -math.atan2(dy, dz) + 0.0


class _Cell32:
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)


class _Pair32:
    """Two-dword cell (Ghidra CONCAT44(hi, lo) slots / descriptors)."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = lo
        self.hi = hi


class _Pair8(_Pair32):
    """8-byte token cell with a double view (as used by FUN_0042aa02)."""

    def as_double(self) -> float:
        return struct.unpack("<d", struct.pack("<II", _u32(self.lo),
                                               _u32(self.hi)))[0]

    def set_double(self, v: float) -> None:
        lo, hi = struct.unpack("<II", struct.pack("<d", float(v)))
        self.lo = lo
        self.hi = hi


class _I32:
    """One signed 32-bit global slot.  When `addr` is given the slot is
    arena-backed: reads/writes go through the image arena at that native
    address (the global aliases memory the I/O dispatch writes, e.g.
    dispatch_selector @ 0x6754c0 is card int[0]; same convention as
    FUN_0043fd18._I32 and FUN_00427070._I32)."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: int = 0, addr: int = None):
        self._v = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def _read(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        v = 0
        for k in range(4):
            v |= (a.get((self._addr + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        return _i32(v)

    def _write(self, v):
        self._v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(self._addr + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF

    value = property(_read, _write)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One float64 slot; with `addr` it is arena-backed (same pattern as
    _I32).  Slots without addr stay plain Python cells."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: float = 0.0, addr: int = None):
        self._v = float(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def _read(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        off = self._addr & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return struct.unpack("<d", b)[0]

    def _write(self, v):
        self._v = float(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            for k, bb in enumerate(struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb

    value = property(_read, _write)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    """Sparse float64 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*8 in the image
    arena, so I/O dispatch writes into those addresses are visible here
    (same pattern as FUN_0043fd18._F64Arr)."""
    __slots__ = ("name", "cells", "_base")

    def __init__(self, name: str, base: int = None):
        self.name = name
        self.cells = {}
        self._base = base

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx: int) -> float:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
            return struct.unpack("<d", b)[0]
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            for k, bb in enumerate(struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb
            return
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    """Sparse int32 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*4 in the image
    arena (same pattern as FUN_00427070._I32Arr)."""
    __slots__ = ("name", "cells", "_base")

    def __init__(self, name: str, base: int = None):
        self.name = name
        self.cells = {}
        self._base = base

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx: int) -> int:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 4) & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _i32(v)
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 4) & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self.cells[_i32(idx)] = _i32(v)


# ---------------------------------------------------------------- constants
C_1EM5 = 1e-5                      # double @ 0x47ab10
C_HALF_WEIGHT = 0.5                # double @ 0x47ab38 (image bytes 000000000000e03f = 0.5;
                                   # verified live; prior banks bank this cell as C_HALF)
C_ONE = 1.0                        # double @ 0x47ab40
C_ZERO_LO = 0x00000000             # dword @ 0x47ab50
C_ZERO_HI = 0x00000000             # dword @ 0x47ab54
C_100 = 100.0                      # double @ 0x47abd8
C_DEG = 57.29999923706055          # double @ 0x47abe8 (180/pi f widened)
F_2_0 = 2.0                        # float  @ 0x47aca8
F_1_0 = 1.0                        # float  @ 0x47ac88
F_10_0 = 10.0                      # float  @ 0x47acac
F_100_0 = 100.0                    # float  @ 0x47acb0


# ------------------------------------------------------------- int globals
# Arena-backed (multi-module aliasing fix, same convention as FUN_0043fd18 /
# FUN_00427070): the input-card I/O dispatch writes the parsed card ints
# into the image arena at 0x6754c0..0x675500, and the driver/main program
# share 0x26c58e0.. via the arena as well.
dispatch_selector = _I32(addr=0x6754C0)    # @ 0x6754c0 (card int[0])
dispatch_kind = _I32(addr=0x6754C4)        # @ 0x6754c4 (card int[1])
geometry_kind_selector = _I32(addr=0x6754C8)  # @ 0x6754c8 (card int[2])
point_row_count = _I32(addr=0x6754CC)      # @ 0x6754cc (card int[3])
grid_point_count = _I32(addr=0x6754D0)     # @ 0x6754d0 (card int[4])
spline_enable_flag = _I32(addr=0x6754D4)   # @ 0x6754d4 (card int[5])
spline_param_d8 = _I32(addr=0x6754D8)      # @ 0x6754d8 (card int[6])
spline_param_dc = _I32(addr=0x6754DC)      # @ 0x6754dc (card int[7])
row_subdivision_flag = _I32(addr=0x6754E0)  # @ 0x6754e0 (card int[8])
debug_report_flag = _I32(addr=0x6754E4)    # @ 0x6754e4 (card int[9])
aux_pass_flag_e8 = _I32(addr=0x6754E8)     # @ 0x6754e8 (card int[10])
aux_pass_flag_ec = _I32(addr=0x6754EC)     # @ 0x6754ec (card int[11])
row_merge_mode = _I32(addr=0x6754F0)       # @ 0x6754f0 (card int[12])
aux_field_f4 = _I32(addr=0x6754F4)         # @ 0x6754f4 (card int[13])
aux_field_f8 = _I32(addr=0x6754F8)         # @ 0x6754f8 (card int[14])
aux_field_fc = _I32(addr=0x6754FC)         # @ 0x6754fc (card int[15])
aux_field_500 = _I32(addr=0x675500)        # @ 0x675500 (card int[16])
zeroing_count = _I32(addr=0x26C58E0)       # @ 0x26c58e0 (record write cursor)
panel_build_enable = _I32(addr=0x26C58E4)  # @ 0x26c58e4 (point cursor)
segment_total_count = _I32(addr=0x26C58E8)  # @ 0x26c58e8 (row cursor; base of
#                                    the segment_total_table array)
iteration_complete_flag = _I32(addr=0x26C5DC8)  # @ 0x26c5dc8 (debug-report level)
panel_merge_mode = _I32(addr=0x26C5DE8)    # @ 0x26c5de8 (mode flag)
group_size_table = _I32(addr=0x24E2E00)    # @ 0x24e2e00 (int-table cursor;
#                                    base of the group_size_records array)
engine_step_count = _I32(addr=0x603C20)    # @ 0x603c20

# ------------------------------------------------------ int array globals
segment_total_table = _I32Arr("segment_total_table", base=0x26C58E8)  # @ 0x26c58e8
group_size_records = _I32Arr("group_size_records", base=0x24E2E00)  # @ 0x24e2e00
row_point_start_table = _I32Arr("row_point_start_table", base=0x26C5A18)  # @ 0x26c5a18
row_record_start_table = _I32Arr("row_record_start_table", base=0x26C5B48)  # @ 0x26c5b48
row_point_end_table = _I32Arr("row_point_end_table", base=0x26C5AB0)  # @ 0x26c5ab0
row_total_points_table = _I32Arr("row_total_points_table", base=0x26C5980)  # @ 0x26c5980
iteration_continue_flag = _I32Arr("iteration_continue_flag", base=0x26080C0)  # @ 0x26080c0
aux_flag_table_a = _I32Arr("aux_flag_table_a", base=0xD69BFC)  # @ 0xd69bfc
aux_flag_table_b = _I32Arr("aux_flag_table_b", base=0xD69C94)  # @ 0xd69c94
aux_flag_table_c = _I32Arr("aux_flag_table_c", base=0xD69D2C)  # @ 0xd69d2c
aux_flag_table_d = _I32Arr("aux_flag_table_d", base=0xD69DC4)  # @ 0xd69dc4
aux_flag_table_e = _I32Arr("aux_flag_table_e", base=0xD69E5C)  # @ 0xd69e5c
panel_point_counts = _I32Arr("panel_point_counts", base=0x651FC0)  # @ 0x651fc0
panel_record_counts = _I32Arr("panel_record_counts", base=0x652060)  # @ 0x652060
panel_param_table_b = _I32Arr("panel_param_table_b", base=0x652100)  # @ 0x652100
panel_id_pairs = _I32Arr("panel_id_pairs", base=0x603D18)  # @ 0x603d18

# --------------------------------------------------- double scalar globals
distance_total = _F64(addr=0x603C28)  # @ 0x603c28 (element 0 of
#                                    panel_distance_table)
row_summary_first_x = _F64(addr=0x63F380)   # @ 0x63f380
row_summary_first_y = _F64(addr=0x63F388)   # @ 0x63f388
row_summary_first_z = _F64(addr=0x63F390)   # @ 0x63f390
row_summary_last_x = _F64(addr=0x63F398)    # @ 0x63f398
row_summary_last_y = _F64(addr=0x63F3A0)    # @ 0x63f3a0
row_summary_last_z = _F64(addr=0x63F3A8)    # @ 0x63f3a8
rotation_offset_x = _Pair8()      # @ 0x1dc3240 (offset x; pair lo/hi)
rotation_offset_y = _Pair8()      # @ 0x1dc3248 (offset y)
rotation_offset_z = _Pair8()      # @ 0x1dc3250 (offset z)
rotation_pivot = _F64(0.0)        # @ 0x1dc3258 (pivot)
rotation_center_y = _F64(0.0)     # @ 0x1dc3260 (center y)
rotation_center_z = _F64(0.0)     # @ 0x1dc3268 (center z)
rotation_angle_a1 = _F64(0.0)     # @ 0x1dc3270 (angle)
rotation_angle_a2 = _F64(0.0)     # @ 0x1dc3278
rotation_angle_a3 = _F64(0.0)     # @ 0x1dc3280

# -------------------------------------------------- double array globals
panel_distance_table = _F64Arr("panel_distance_table", base=0x603C28)  # @ 0x603c28
input_x_table = _SF64Arr(0x6521C0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x6521c0
panel1_records_y = _F64Arr("panel1_records_y", base=0x6522F0)  # @ 0x6522f0
panel1_records_z = _F64Arr("panel1_records_z", base=0x652420)  # @ 0x652420
panel2_records_x = _F64Arr("panel2_records_x", base=0x652680)  # @ 0x652680
panel2_records_y = _F64Arr("panel2_records_y", base=0x6527B0)  # @ 0x6527b0
panel2_records_z = _F64Arr("panel2_records_z", base=0x6528E0)  # @ 0x6528e0
transform_scratch_x = _F64Arr("transform_scratch_x", base=0x603AF0)  # @ 0x603af0
transform_scratch_y = _F64Arr("transform_scratch_y", base=0x603890)  # @ 0x603890
transform_scratch_z = _F64Arr("transform_scratch_z", base=0x6039C0)  # @ 0x6039c0
normalized_point_table = _F64Arr("normalized_point_table", base=0x652A10)  # @ 0x652a10
panel_parameter_block = _F64Arr("panel_parameter_block", base=0x653B98)  # @ 0x653b98
per_panel_point_records = _F64Arr("per_panel_point_records", base=0x63F3B8)  # @ 0x63f3b8
rotated_point_scratch = _F64Arr("rotated_point_scratch", base=0x65AA48)  # @ 0x65aa48
rotated_copy_dest = _F64Arr("rotated_copy_dest", base=0x653190)  # @ 0x653190
normalize_table = _F64Arr("normalize_table", base=0x65B1C8)  # @ 0x65b1c8
record_copy_source = _F64Arr("record_copy_source", base=0x652C88)  # @ 0x652c88
transform_target_records = _F64Arr("transform_target_records", base=0x652C90)  # @ 0x652c90
assembled_records_m1 = _SF64Arr(0x24EA9D8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24ea9d8
assembled_records = _SF64Arr(0x24EA9E0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24ea9e0
pack_source_records = _SF64Arr(0x24EBCA0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24ebca0
record_family_03 = _F64Arr("record_family_03", base=0x24ECF60)  # @ 0x24ecf60
record_family_04 = _SF64Arr(0x24EE220)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24ee220
record_family_05 = _SF64Arr(0x24EF4E0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24ef4e0
record_family_06 = _SF64Arr(0x24F07A0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f07a0
record_family_07 = _F64Arr("record_family_07", base=0x24F1A60)  # @ 0x24f1a60
record_family_08 = _SF64Arr(0x24F2D20)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f2d20
record_family_09 = _SF64Arr(0x24F3FE0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f3fe0
record_family_10 = _SF64Arr(0x24F52A0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f52a0
record_family_11 = _F64Arr("record_family_11", base=0x24F6560)  # @ 0x24f6560
record_family_12 = _SF64Arr(0x24F7820)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f7820
packed_records_m1 = _F64Arr("packed_records_m1", base=0x24EBC90)  # @ 0x24ebc90
packed_records = _SF64Arr(0x24EBC98)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24ebc98
emit_region = _SF64Arr(0x24F8AD8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f8ad8
emit_region_p1 = _SF64Arr(0x24F8AE0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f8ae0
emit_region_hi = _SF64Arr(0x24F9D98)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f9d98
# VERIFY FIX (multi-module aliasing, defect #1): the geometry_plane_00..11
# rows live at fixed native addresses consumed through the shared image
# arena by FUN_004352b7 / FUN_0042f99e / FUN_0043a67e / FUN_0043e5b2 /
# FUN_00441cfc / FUN_004223f8 / FUN_00427bc1 (all _SF64Arr at the same
# bases).  Private _F64Arr instances here left the arena planes zero for
# every other module (KONTROLNIH rows printed 0.000).  Now arena-backed.
geometry_plane_00 = _SF64Arr(0x26738F8)  # @ 0x26738f8 (arena-backed: shared native array)
geometry_plane_01 = _SF64Arr(0x2677770)  # @ 0x2677770 (arena-backed: shared native array)
geometry_plane_02 = _SF64Arr(0x267B5E8)  # @ 0x267b5e8 (arena-backed: shared native array)
geometry_plane_03 = _SF64Arr(0x267F460)  # @ 0x267f460 (arena-backed: shared native array)
geometry_plane_04 = _SF64Arr(0x26832D8)  # @ 0x26832d8 (arena-backed: shared native array)
geometry_plane_05 = _SF64Arr(0x2687150)  # @ 0x2687150 (arena-backed: shared native array)
geometry_plane_06 = _SF64Arr(0x268AFC8)  # @ 0x268afc8 (arena-backed: shared native array)
geometry_plane_07 = _SF64Arr(0x268EE40)  # @ 0x268ee40 (arena-backed: shared native array)
geometry_plane_08 = _SF64Arr(0x2692CB8)  # @ 0x2692cb8 (arena-backed: shared native array)
geometry_plane_09 = _SF64Arr(0x2696B30)  # @ 0x2696b30 (arena-backed: shared native array)
geometry_plane_10 = _SF64Arr(0x269A9A8)  # @ 0x269a9a8 (arena-backed: shared native array)
geometry_plane_11 = _SF64Arr(0x269E820)  # @ 0x269e820 (arena-backed: shared native array)
c0_flag_table_a = _SF64Arr(0x66D4F8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d4f8
c0_flag_table_b = _SF64Arr(0x66D628)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d628
c0_flag_table_c = _SF64Arr(0x66D758)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d758
c0_flag_table_d = _SF64Arr(0x66D888)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d888
c0_flag_table_e = _SF64Arr(0x66D9B8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d9b8
c0_flag_table_f = _SF64Arr(0x66DAE8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66dae8
row_summary_group_a = _SF64Arr(0x63C8B8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x63c8b8
row_summary_group_b = _F64Arr("row_summary_group_b", base=0x63C9E8)  # @ 0x63c9e8
row_summary_group_c = _F64Arr("row_summary_group_c", base=0x63CB18)  # @ 0x63cb18
row_summary_group_d = _F64Arr("row_summary_group_d", base=0x63CC48)  # @ 0x63cc48
row_summary_group_e = _F64Arr("row_summary_group_e", base=0x63CD78)  # @ 0x63cd78
row_summary_group_f = _F64Arr("row_summary_group_f", base=0x63CEA8)  # @ 0x63cea8
row_summary_rows = _SF64Arr(0x63CEF0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x63cef0

# Format-descriptor / unit tokens: address-only opaque cells.
class _FmtRef:
    """Opaque native address marker (format descriptor, unit token).
    Carries `.addr` so _cursor_cell materialises the arena bytes."""
    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr

    def __repr__(self):
        return "_FmtRef(0x%08x)" % self.addr


T_47AB60 = _FmtRef(0x47AB60)      # @ 0x47ab60
T_47AB18 = _FmtRef(0x47AB18)      # @ 0x47ab18
T_47ACB4 = _FmtRef(0x47ACB4)      # @ 0x47acb4
T_47AC00 = _FmtRef(0x47AC00)      # @ 0x47ac00
T_47AC80 = _FmtRef(0x47AC80)      # @ 0x47ac80
T_47AB20 = _FmtRef(0x47AB20)      # @ 0x47ab20
T_47ABB8 = _FmtRef(0x47ABB8)      # @ 0x47abb8
T_47ABD0 = _FmtRef(0x47ABD0)      # @ 0x47abd0
T_47ABA8 = _FmtRef(0x47ABA8)      # @ 0x47aba8
T_482CE8 = _FmtRef(0x482CE8)      # @ 0x482ce8
T_482CA0 = _FmtRef(0x482CA0)      # @ 0x482ca0
T_482CF4 = _FmtRef(0x482CF4)      # @ 0x482cf4
T_482B98 = _FmtRef(0x482B98)      # @ 0x482b98
T_482D00 = _FmtRef(0x482D00)      # @ 0x482d00
T_482B6C = _FmtRef(0x482B6C)      # @ 0x482b6c
T_482D0C = _FmtRef(0x482D0C)      # @ 0x482d0c
T_482BC4 = _FmtRef(0x482BC4)      # @ 0x482bc4
T_482BEC = _FmtRef(0x482BEC)      # @ 0x482bec
T_482C50 = _FmtRef(0x482C50)      # @ 0x482c50
T_482C30 = _FmtRef(0x482C30)      # @ 0x482c30
T_482D18 = _FmtRef(0x482D18)      # @ 0x482d18
T_482D24 = _FmtRef(0x482D24)      # @ 0x482d24


def _share_1dc32_to_rotate():
    # Inject the shared 0x1dc3240..0x1dc3280 cells into the
    # three_axis_point_rotation module namespace (same native addresses;
    # see header note 8).
    _M_2AA02.rotation_offset_x = rotation_offset_x
    _M_2AA02.rotation_offset_y = rotation_offset_y
    _M_2AA02.rotation_offset_z = rotation_offset_z
    _M_2AA02.rotation_pivot = rotation_pivot
    _M_2AA02.rotation_center_y = rotation_center_y
    _M_2AA02.rotation_center_z = rotation_center_z
    _M_2AA02.rotation_angle_a1 = rotation_angle_a1
    _M_2AA02.rotation_angle_a2 = rotation_angle_a2
    _M_2AA02.rotation_angle_a3 = rotation_angle_a3


def _call_rotate(count_cell, a2, a3, a4):
    _share_1dc32_to_rotate()
    _ROTATE_IMPL(count_cell, a2, a3, a4)


def panel_record_build_driver() -> None:
    # ==================================================================
    # 0x42b357..0x42b3f5: entry; abs(0x6754c0); unit 0x21 OPEN-ish;
    # read panel index via FUN_00444f80; count/flag setup.
    # ==================================================================
    if dispatch_selector.value < 0:              # TEST EAX,EAX; JGE; NEG
        dispatch_selector.value = _i32(-dispatch_selector.value)
    local_2c = [0]                                # iostat cell
    FUN_00449050(local_2c, 0x21, 0x784FF00, T_47AB60, 0, T_482CE8)
    local_34 = _Cell32(dispatch_selector.value)   # local_34 = 0x6754c0
    local_2c[0] = 0
    fVar25 = FUN_00444f80(local_2c, 0x42, 0x784FF00, T_47AB18,
                          local_34, T_482CA0, 0)  # 0x42b3ce (7th arg
    # implicit/unused when param_3 bit31 clear; native pushes 6 args).
    local_30 = _i32(point_row_count.value - 1)    # DEC EAX of 6754cc
    local_c = 0                                   # MOV [EBP-0x8],0
    if row_subdivision_flag.value == 0:           # JNZ skip
        row_subdivision_flag.value = 1
    iVar9 = _i32(panel_build_enable.value + 1)    # INC EDX
    # segment_total_table[segment_total_count] = zeroing_count + 1
    segment_total_table[segment_total_count.value] = _i32(zeroing_count.value + 1)
    iVar10 = segment_total_count.value
    iVar11 = panel_build_enable.value
    if row_merge_mode.value != 3:                 # CMP [6754f0],3; JZ
        iVar11 = iVar9
    row_point_start_table[segment_total_count.value] = iVar11
    local_8 = geometry_kind_selector.value        # EDI = [6754c8]
    row_record_start_table[iVar10] = _i32(group_size_table.value + 1)
    if local_8 < 0:                               # JGE skip; NEG EDI
        local_8 = _i32(-local_8)
    # ==================================================================
    # 0x42b459..0x42b5f2: local_8 == 0 debug print of panel-1 records.
    # ==================================================================
    if local_8 == 0 and point_row_count.value > 0:   # JNZ / JLE skip
        puVar17 = point_row_count.value
        k = 0                                     # local_34 walks panel_id_pairs
        while True:                               # do {} while (0 < puVar17)
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, T_47AB60, 0, T_482CF4)
            local_2c[0] = 0
            local_3c = _Pair8(lo=4, hi=0x603D18 + k * 4)    # CONCAT44(ptr,4)
            FUN_00449050(local_2c, 0x21, 0x784FF00, T_47ACB4,
                         local_3c, T_482B98)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + k * 8)     # CONCAT44(ptr,8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0x26) * 8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0x4c) * 8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0x72) * 8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0x33a) * 8)
            fVar25 = FUN_004495b0(local_2c, T_47AC80, local_3c)
            k += 1                                # local_34 + 1
            # input_x_table[0x98/0xbe/0xe4] back-fill (0x42b5c0-0x42b5e8)
            input_x_table[(k - 1) + 0x98] = input_x_table[k - 1] + input_x_table[(k - 1) + 0x72]
            input_x_table[(k - 1) + 0xbe] = input_x_table[(k - 1) + 0x26]
            input_x_table[(k - 1) + 0xe4] = input_x_table[(k - 1) + 0x4c]
            puVar17 -= 1
            fVar26 = 0.0                          # extraout_ST1_00
            if not (0 < puVar17):
                break
    # ==================================================================
    # 0x42b5f4..0x42b7a4: local_8 == 1 debug print (zero-fill tail field).
    # ==================================================================
    local_34_flag = 1 if local_8 != 1 else 0      # CMP [EBP-4],1; SETNZ BL
    if local_34_flag == 0 and point_row_count.value > 0:
        puVar17 = point_row_count.value
        k = 0
        while True:
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, T_47AB60, 0, T_482D00)
            local_3c = _Pair8(lo=4, hi=0x603D18 + k * 4)
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, T_47ACB4,
                         local_3c, T_482B6C)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + k * 8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0x26) * 8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0x4c) * 8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0x98) * 8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0xbe) * 8)
            FUN_004495b0(local_2c, T_47AC00, local_3c)
            local_3c = _Pair8(lo=8, hi=0x6521C0 + (k + 0xe4) * 8)
            fVar25 = FUN_004495b0(local_2c, T_47AC80, local_3c)
            k += 1
            input_x_table[(k - 1) + 0x33a] = 0.0   # CONCAT44(0x47ab54,50)=0.0
            puVar17 -= 1
            fVar26 = 0.0
            if not (0 < puVar17):
                break
    # ==================================================================
    # 0x42b7a6..0x42b9fb: grid_point_count normalize (see header note 1).
    # ==================================================================
    if grid_point_count.value == 0:               # JZ 0x42b970 (copy arm)
        iVar10 = panel_id_pairs[0]
        if iVar10 < 0:
            iVar10 = _i32(-iVar10)
        grid_point_count.value = panel_record_counts[iVar10]
        if 0 < grid_point_count.value:
            d0 = grid_point_count.value
            # copy d0 records, walking BACKWARD from
            # per_panel_point_records[iVar10 - 0x28 + d0*0x28] by 0x28.
            src0 = iVar10 - 0x28 + d0 * 0x28
            for j in range(d0):
                normalized_point_table[j] = per_panel_point_records[src0 - 0x28 * j]
    else:
        if _u32(grid_point_count.value - 1) < 100:    # JC 0x42b893 read-entry
            local_2c[0] = 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, T_47AB60, 0, T_482D0C)
            iVar10 = grid_point_count.value
            if iVar10 < 0:
                iVar10 = 0
            local_48 = normalized_point_table   # &0x652a10
            local_2c[0] = 0
            local_4c = 1
            local_44 = _Pair32(lo=1, hi=iVar10)     # CONCAT44(iVar10,1)
            local_3c = _Pair8(lo=8, hi=0)  # high dword is unread-slot
            # residue (UNRESOLVED), modelled 0
            FUN_00449050(local_2c, 0x21, 0x784FF00, T_47ABA8,
                         local_44, T_482BC4)
        elif grid_point_count.value < 0x65:       # native fall-through d0<0
            if grid_point_count.value < 0:
                grid_point_count.value = _i32(-grid_point_count.value)
            local_8 = grid_point_count.value
            FUN_00441690(normalized_point_table, _Cell32(local_8))
        else:
            # mod-100 arm (native JG 0x42b808). FISTP with OR 0xC00 control
            # word (RC toward -inf); integer operands make floor == round.
            d0 = grid_point_count.value
            r = math.floor(_f32(d0) / _f32(F_100_0))
            local_8 = _i32(d0 + _i32(r) * -100)     # d0 - 100*r
            local_3c_d = _f32(_i32(r)) / _f32(F_10_0)   # r / 10.0f
            FUN_00441531(normalized_point_table, _F64(local_3c_d), _Cell32(local_8))
            grid_point_count.value = local_8
        # 0x42b927..0x42b9c2: normalize normalized_point_table into [0,1].
        d0 = grid_point_count.value
        fVar25 = normalized_point_table[d0 - 1] - normalized_point_table[0]
        fVar26 = normalized_point_table[0]
        if 0 < d0:
            for j in range(d0):
                normalized_point_table[j] = (normalized_point_table[j] - fVar26) / fVar25
    # ==================================================================
    # LAB_0042b9fb. loop-invariant high dword = d0 - 1.
    # ==================================================================
    d0m1 = _i32(grid_point_count.value - 1)
    # ==================================================================
    # 0x42b9fb..0x42bb9e: 3 < iteration_complete_flag debug print.
    # ==================================================================
    if 3 < iteration_complete_flag.value:         # CMP [26c5dc8],4; JL skip
        iVar10 = 1
        local_2c[0] = 0
        FUN_00444f80(local_2c, 0x42, 0x784FF00, T_47AB60, 0, T_482BEC, 0)
        local_2c[0] = 0
        fVar25 = FUN_00444f80(local_2c, 0x42, 0x784FF00, T_47AB60, 0,
                              T_482C50, 0)
        fVar26 = 0.0
        if 0 < point_row_count.value:
            puVar17 = point_row_count.value
            k = 0
            while True:
                local_44b = _Pair32(lo=iVar10, hi=0)  # CONCAT44(hi,iVar10)
                local_2c[0] = 0
                FUN_00444f80(local_2c, 0x42, 0x784FF00, T_47AB20,
                             local_44b, T_482C30, 0)
                v = _F64(input_x_table[k])
                FUN_004455e0(local_2c, T_47ABB8, v)
                v = _F64(input_x_table[k + 0x26])
                FUN_004455e0(local_2c, T_47ABB8, v)
                v = _F64(input_x_table[k + 0x4c])
                FUN_004455e0(local_2c, T_47ABB8, v)
                v = _F64(input_x_table[k + 0x98])
                FUN_004455e0(local_2c, T_47ABB8, v)
                v = _F64(input_x_table[k + 0xbe])
                FUN_004455e0(local_2c, T_47ABB8, v)
                v = _F64(input_x_table[k + 0xe4])
                fVar25 = FUN_004455e0(local_2c, T_47ABD0, v)
                iVar10 += 1
                k += 1
                puVar17 -= 1
                fVar26 = 0.0
                if not (0 < puVar17):
                    break
    # ==================================================================
    # 0x42bb9e..0x42bbac: if (row_merge_mode == 0) row_merge_mode = 1.
    # ==================================================================
    if row_merge_mode.value == 0:
        row_merge_mode.value = 1
    # ==================================================================
    # local_44 pair setup: hi = (local_30 < 1); if hi == 0 enter the big
    # per-panel loop (0x42bbb6..0x42d204).  One iteration per local_30.
    # ==================================================================
    bVar23 = local_30 < 1                         # SETLE CL
    local_44_hi = 1 if bVar23 else 0              # CONCAT14(bVar23, ...)
    local_44_k = 0                                # cursor: int index into
    # panel_id_pairs; advances +1 per iteration (reads elements k and k+1).
    local_48_k = 0                                # cursor: element index into
    # panel_parameter_block; advances +1 per iteration.
    local_3c_lo = local_30                        # local_3c low dword: the
    # actual loop counter (native decrements [EBP-0x38], NOT local_30;
    # local_30 is reused later by the 0x603c28/0x603c30 loops).
    if not bVar23:
        local_4c = 1 if d0m1 < 1 else 0           # SETLE (d0-1) vs 0
        local_50 = 1 if d0m1 < 4 else 0           # SETLE (d0-1) vs 3
        while True:                               # do {} while (0 < iVar10)
            _W1_ROW[0] += 1
            # ---------------------------------------------------------- loop
            # head (0x42bc03..0x42bd16): local_54/abs ids, table lookups,
            # local_8 = ROUND(d0*2 - 1), copy normalized_point_table ->
            # normalize_table.
            # ----------------------------------------------------------
            local_54 = panel_id_pairs[local_44_k]
            if local_54 < 0:
                local_54 = _i32(-local_54)
            # local_8 = (int)ROUND((float)d0 * 2.0f - 1.0f); FISTP with
            # OR 0xC00 control word (floor; identical for integers here).
            local_8 = math.floor(_f32(grid_point_count.value) * _f32(F_2_0)
                                 - _f32(F_1_0))
            local_8 = _i32(local_8)
            iVar10b = panel_id_pairs[local_44_k + 1]
            if iVar10b < 0:
                iVar10b = _i32(-iVar10b)
            local_5c_lo = panel_record_counts[local_54]     # [EBP-0x58]
            local_64_lo = panel_point_counts[local_54]      # [EBP-0x60]
            local_64_hi = 0
            local_6c = _Pair8()                   # local_6c (8-byte slot)
            local_6c.hi = panel_point_counts[local_54]
            local_6c.lo = panel_point_counts[iVar10b]   # CONCAT44 order
            iVar11 = panel_point_counts[iVar10b]
            local_74 = _Pair8()
            local_74.hi = panel_param_table_b[local_54]
            local_74.lo = panel_param_table_b[iVar10b]
            engine_step_count.value = local_8     # 0x603c20 = local_8
            if 0 < grid_point_count.value:        # copy d0 records
                d0 = grid_point_count.value
                for j in range(d0):
                    normalize_table[j] = normalized_point_table[j]
            # ---------------------------------------------------------- 0x42
            # bcdf..0x42bd88: copy second-panel records into pairs.
            # ----------------------------------------------------------
            if 0 < iVar11:
                for j in range(iVar11):
                    rotated_point_scratch[j] = per_panel_point_records[iVar10b + 0x28 * j]
                    rotated_point_scratch[0x78 + j] = per_panel_point_records[iVar10b + 0x12c0 + 0x28 * j]
            # ---------------------------------------------------------- 0x42
            # bd88..0x42bea9: rotate pairs by -(*local_48 / 57.3) deg.
            # ----------------------------------------------------------
            ang = -(panel_parameter_block[local_48_k + 0] / C_DEG)  # FDIV 0x47abe8
            fVar25 = math.cos(ang)                # fcos
            fVar27 = math.sin(ang)                # fsin
            fVar26 = fVar25
            if 0 < iVar11:
                for j in range(iVar11):
                    dVar2 = rotated_point_scratch[j]
                    t2 = rotated_point_scratch[0x78 + j]
                    if _TRACE_W1COPY:
                        _tW1("rot", j=j, dVar2=_bitsw(dVar2), t2=_bitsw(t2),
                             c=_bitsw(fVar25), s=_bitsw(fVar27))
                    rotated_point_scratch[j] = dVar2 * fVar25 - t2 * fVar27
                    rotated_point_scratch[0x78 + j] = dVar2 * fVar27 + fVar25 * t2
            # ---------------------------------------------------------- 0x42
            # bea9..0x42bf03: min/max + normalize by range.
            # ----------------------------------------------------------
            fVar25 = rotated_point_scratch[0]
            fVar28 = rotated_point_scratch[0]
            if 0 < iVar11:
                for j in range(iVar11):
                    fVar26 = rotated_point_scratch[j]
                    if fVar26 < fVar28:
                        fVar28 = fVar26
                    if fVar25 < fVar26:
                        fVar25 = fVar26
            fVar25 = fVar25 - fVar28
            if 0 < iVar11:
                for j in range(iVar11):
                    if _TRACE_W1COPY:
                        _tW1("nrm", j=j, x=_bitsw(rotated_point_scratch[j]),
                             y=_bitsw(rotated_point_scratch[0x78 + j]),
                             mn=_bitsw(fVar28), rng=_bitsw(fVar25))
                    rotated_point_scratch[j] = (rotated_point_scratch[j] - fVar28) / fVar25
                    rotated_point_scratch[0x78 + j] = rotated_point_scratch[0x78 + j] / fVar25
                    if _TRACE_W1COPY:
                        _tW1("nrms", j=j, nx=_bitsw(rotated_point_scratch[j]),
                             ny=_bitsw(rotated_point_scratch[0x78 + j]))
            # ---------------------------------------------------------- 0x42
            # bf03..0x42bfe5: FUN_0044191b call 1 + copy into rotated_copy_dest.
            # Native: 4th arg &[EBP-0x5c]; callee write overwritten by
            # SETLE(local_8 <= 0); copy iff local_8 > 0, count local_8.
            # ----------------------------------------------------------
            out1 = _Cell32(0)                     # receives callee write
            # (UNRESOLVED callee semantics; native discards it)
            FUN_0044191b(_Cell32(grid_point_count.value), local_6c, local_74, out1)
            iVar10 = local_64_lo                  # (int)local_64 (low dword)
            local_64_hi = 1 if local_8 < 1 else 0  # SETLE byte [EBP-0x5c]
            if local_8 >= 1:
                for j in range(local_8):
                    rotated_copy_dest[j] = rotated_point_scratch[j]
                    rotated_copy_dest[0x50 + j] = rotated_point_scratch[0x78 + j]
            # ---------------------------------------------------------- 0x42
            # bfe5..0x42c08e: copy first-panel records into scratch.
            # ----------------------------------------------------------
            if 0 < iVar10:
                for j in range(iVar10):
                    rotated_point_scratch[j] = per_panel_point_records[local_54 + 0x28 * j]
                    rotated_point_scratch[0x78 + j] = per_panel_point_records[local_54 + 0x12c0 + 0x28 * j]
            # ---------------------------------------------------------- 0x42
            # c08e..0x42c1ad: rotate by -(local_48[-1] / 57.3).
            # ----------------------------------------------------------
            ang = -(panel_parameter_block[local_48_k - 1] / C_DEG)  # local_48[-1]
            fVar25 = math.cos(ang)
            in_ST3 = math.sin(ang)
            if 0 < iVar10:
                for j in range(iVar10):
                    dVar2 = rotated_point_scratch[j]
                    t2 = rotated_point_scratch[0x78 + j]
                    if _TRACE_W1COPY:
                        _tW1("rot1", j=j, dVar2=_bitsw(dVar2), t2=_bitsw(t2),
                             c=_bitsw(fVar25), s=_bitsw(in_ST3))
                    rotated_point_scratch[j] = dVar2 * fVar25 - t2 * in_ST3
                    rotated_point_scratch[0x78 + j] = dVar2 * in_ST3 + fVar25 * t2
            # ---------------------------------------------------------- 0x42
            # c1ad..0x42c216: min/max + normalize (second panel).
            # ----------------------------------------------------------
            fVar25 = rotated_point_scratch[0]
            fVar26 = rotated_point_scratch[0]
            if 0 < iVar10:
                for j in range(iVar10):
                    in_ST2 = rotated_point_scratch[j]
                    if in_ST2 < fVar26:
                        fVar26 = in_ST2
                    if fVar25 < in_ST2:
                        fVar25 = in_ST2
            fVar25 = fVar25 - fVar26
            if 0 < iVar10:
                for j in range(iVar10):
                    if _TRACE_W1COPY:
                        _tW1("nrm1", j=j, x=_bitsw(rotated_point_scratch[j]),
                             y=_bitsw(rotated_point_scratch[0x78 + j]),
                             mn=_bitsw(fVar26), rng=_bitsw(fVar25))
                    rotated_point_scratch[j] = (rotated_point_scratch[j] - fVar26) / fVar25
                    rotated_point_scratch[0x78 + j] = rotated_point_scratch[0x78 + j] / fVar25
                    if _TRACE_W1COPY:
                        _tW1("nrm1s", j=j, nx=_bitsw(rotated_point_scratch[j]),
                             ny=_bitsw(rotated_point_scratch[0x78 + j]))
            # ---------------------------------------------------------- 0x42
            # c216..0x42c2dc: FUN_0044191b call 2 + copy into
            # transform_target_records.  4th arg = &local_5c pair; gate
            # re-reads SETLE byte (local_8>0); count = local_5c high dword.
            # ----------------------------------------------------------
            out2 = _Pair32(lo=local_5c_lo, hi=local_8)   # the local_5c pair
            # args 2/3 are (int)&local_6c+4 / (int)&local_74+4 (high dwords)
            FUN_0044191b(_Cell32(grid_point_count.value),
                         _Cell32(local_6c.hi),
                         _Cell32(local_74.hi), out2)
            if local_64_hi == 0:                       # CMP [EBP-0x5c],0; JNZ
                cnt = _i32(out2.hi)                    # MOV EBX,[EBP-0x54]
                j = 0
                while True:                            # native do-while
                    transform_target_records[j] = rotated_point_scratch[j]
                    transform_target_records[0x50 + j] = rotated_point_scratch[0x78 + j]
                    j += 1
                    cnt -= 1
                    if not (0 < cnt):
                        break
            # ---------------------------------------------------------- 0x42
            # c2dc..0x42c329: local_5c = FUN_0044c133(); zero it if either
            # panel id is negative; write the 0x1dc32xx parameter block.
            # ----------------------------------------------------------
            fVar25 = panel_parameter_block[local_48_k - 0x2ee] - panel_parameter_block[local_48_k - 0x2ef]
            # FUN_0044c133 is a CRT WAIT stub (op-code 0x20) whose worker is
            # atan2 (descriptor at 0x48ac90 spells "atan2", verified via
            # pe_image bytes).  The FLD/FSTP shuffle at 0x42c2e8..0x42c30e
            # (recovered from the objdump listing this cycle) feeds it
            # ST0 = dz = ppb[k-0x2ee] - ppb[k-0x2ef] (signed strip z-span;
            # fld [ecx-0x1770]; fsub [esi-0x1778]) and
            # ST1 = dy = ppb[k-0x314] - ppb[k-0x315]
            # (fld [edx-0x18a0]; fsub [ebx-0x18a8]); the worker result is
            # -atan2(dy, dz).  Native cdb ground truth (cycle 36,
            # validation/debug/variant04_20261127/c36_ang_variant04.log and
            # c36b_ang_example.log): (dz=+3.5, dy=+0.0) -> +/-0.0 (tapered
            # variant04 block 2, outboard strip: NO pi-flip, block-2 panels
            # keep the upper-surface-first order); (dz=+5.0, dy=+0.0) ->
            # 0.0 (example block 1); (dz=-5.0, dy=+1e-5) -> -(pi - 2e-6)
            # (example block 2, inboard strip via the chord-match far-
            # section snap: pi-flip, block-2 panels reversed).  The prior
            # transcription hardcoded -(pi - 2e-6) for every k >= 1 (frida
            # ground truth captured on untapered example-family cases only),
            # which flipped the block-2 panel order on tapered inputs;
            # math.atan2(1e-5, -5.0) == math.pi - 2e-6 bit-exactly (double
            # 0x400921FA47D4B30D), so the example-family angle is unchanged.
            if local_48_k == 0:
                fVar26 = 0.0                      # atan2(0, 0) == 0.0
            else:
                _dy = (panel_parameter_block[local_48_k - 0x314]
                       - panel_parameter_block[local_48_k - 0x315])
                fVar26 = FUN_0044c133(_strip_angle(_dy, fVar25))   # 0x42c310
                if _TRACE_FAM6:
                    _tF6("angle", k=local_48_k, dz=_bitsw(fVar25),
                         dy=_bitsw(_dy), out=_bitsw(fVar26))
            local_5c_d = fVar26                        # FSTP [EBP-0x58]
            if panel_id_pairs[local_44_k] < 0 or panel_id_pairs[local_44_k + 1] < 0:
                local_5c_d = 0.0
            rotation_offset_x.lo = C_ZERO_LO           # 0.0 pairs
            rotation_offset_x.hi = C_ZERO_HI
            rotation_offset_y.lo = C_ZERO_LO
            rotation_offset_y.hi = C_ZERO_HI
            rotation_offset_z.lo = C_ZERO_LO
            rotation_offset_z.hi = C_ZERO_HI
            rotation_pivot.value = panel_parameter_block[local_48_k - 0x33b]
            rotation_center_y.value = panel_parameter_block[local_48_k - 0x315]
            rotation_center_z.value = panel_parameter_block[local_48_k - 0x2ef]
            rotation_angle_a1.value = local_5c_d
            rotation_angle_a2.value = 0.0
            rotation_angle_a3.value = 0.0
            # ---------------------------------------------------------- 0x42
            # c350..0x42c3f8: rotation calls over the record triples.
            # Call-site argument roles verified against native register
            # ground truth (frida, callee-entry stack read): 0x42c443 ->
            # (asm, fam05, fam09); 0x42c45b -> (psr, fam06, fam10);
            # 0x42c47f -> (fam03, fam07, fam11); 0x42c48b -> (fam04, fam08,
            # fam12).  NOTE the third call passes record_family_03 in the
            # x-role (unchanged by the x-axis rotation) and pairs fam07
            # (y-role) with fam11 (z-role) -- NOT fam11/fam12.
            # ----------------------------------------------------------
            _call_rotate(point_row_count, input_x_table, panel1_records_y, panel1_records_z)
            _call_rotate(point_row_count, panel2_records_x, panel2_records_y, panel2_records_z)
            if local_c != 0:
                cc = _Cell32(local_c)
                _call_rotate(cc, assembled_records, record_family_05, record_family_09)
                _fam6row("rotA_pre"); _fam6rot("rotA_params")
                _call_rotate(cc, pack_source_records, record_family_06, record_family_10)
                _fam6row("rotA_post")
                _call_rotate(cc, record_family_03, record_family_07, record_family_11)
                local_c = cc.value                       # callee may update
                _call_rotate(cc, record_family_04, record_family_08, record_family_12)
                local_c = cc.value
            # ---------------------------------------------------------- 0x42
            # c48b..0x42c54d: local_34_flag == 0 distance fill (see header
            # note 3: ST0 args are sums of two squares per assembly).
            # ----------------------------------------------------------
            if local_34_flag == 0:
                v1 = panel_parameter_block[local_48_k - 0x2ef] - panel_parameter_block[local_48_k - 599]
                v2 = panel_parameter_block[local_48_k - 0x33b] - panel_parameter_block[local_48_k - 0x2a3]
                fVar25 = x87_sqrt(v1 * v1 + v2 * v2)     # ST0 = v1^2 + v2^2
                panel_parameter_block[local_48_k - 0x2c9] = fVar25
                fVar26 = panel_parameter_block[local_48_k - 0x2a2]
                in_ST2 = panel_parameter_block[local_48_k - 0x33a]
                w1 = panel_parameter_block[local_48_k - 0x2ee] - panel_parameter_block[local_48_k - 0x256]
                w2 = panel_parameter_block[local_48_k - 0x33a] - panel_parameter_block[local_48_k - 0x2a2]
                fVar25 = x87_sqrt(w1 * w1 + w2 * w2)     # ST0 = w1^2 + w2^2
                panel_parameter_block[local_48_k - 0x2c8] = fVar25
            # ---------------------------------------------------------- 0x42
            # c54d..0x42c660: slope/limit cells + both 1e-5 clamps.
            # ----------------------------------------------------------
            local_64_d = 0.0
            iVar10 = _i32(grid_point_count.value * 2 - 1)
            local_6c_d = 0.0
            local_74_d = 0.0
            local_7c_d = 0.0
            if C_1EM5 <= panel_parameter_block[local_48_k - 0x2c9]:
                local_64_d = ((panel_parameter_block[local_48_k - 599]
                               - panel_parameter_block[local_48_k - 0x2ef])
                              / panel_parameter_block[local_48_k - 0x2c9])
                # FST x^2; FSUBR 1.0 -> 1.0 - x^2; x87_sqrt ST0 arg
                x = ((panel_parameter_block[local_48_k - 599]
                      - panel_parameter_block[local_48_k - 0x2ef])
                     / panel_parameter_block[local_48_k - 0x2c9])
                local_6c_d = x87_sqrt(1.0 - x * x)     # 1.0 - x^2 at ST0
            if C_1EM5 <= panel_parameter_block[local_48_k - 0x2c8]:
                local_74_d = ((panel_parameter_block[local_48_k - 0x256]
                               - panel_parameter_block[local_48_k - 0x2ee])
                              / panel_parameter_block[local_48_k - 0x2c8])
                y = ((panel_parameter_block[local_48_k - 0x256]
                      - panel_parameter_block[local_48_k - 0x2ee])
                     / panel_parameter_block[local_48_k - 0x2c8])
                local_7c_d = x87_sqrt(1.0 - y * y)     # 1.0 - y^2 at ST0
            # ---------------------------------------------------------- 0x42
            # ca23 gate: transform transform_target_records (iVar10>0).
            # Store order verified against the listing (old values of
            # elements j and j+0xa0 feed the +0x140/+0x190 stores).
            # ----------------------------------------------------------
            if 0 < iVar10:
                A = panel_parameter_block[local_48_k - 0x2c9]
                B6 = local_6c_d
                C33B = panel_parameter_block[local_48_k - 0x33b]
                D2 = panel_parameter_block[local_48_k - 0x2c8]
                E7 = local_7c_d
                F33A = panel_parameter_block[local_48_k - 0x33a]
                F315 = panel_parameter_block[local_48_k - 0x315]
                F314 = panel_parameter_block[local_48_k - 0x314]
                F2EF = panel_parameter_block[local_48_k - 0x2ef]
                F2EE = panel_parameter_block[local_48_k - 0x2ee]
                for j in range(iVar10):
                    old_j = transform_target_records[j]
                    old_a0 = transform_target_records[j + 0xa0]
                    if _TRACE_W1COPY:
                        _tW1("xfm", j=j,
                             o0=_bitsw(transform_target_records[j]),
                             o50=_bitsw(transform_target_records[j + 0x50]),
                             of0=_bitsw(transform_target_records[j + 0xf0]),
                             A=_bitsw(A), B6=_bitsw(B6), C33B=_bitsw(C33B),
                             D2=_bitsw(D2), E7=_bitsw(E7), F33A=_bitsw(F33A),
                             F315=_bitsw(F315), F314=_bitsw(F314),
                             l64=_bitsw(local_64_d), l74=_bitsw(local_74_d),
                             F2EF=_bitsw(F2EF), F2EE=_bitsw(F2EE))
                    transform_target_records[j] = transform_target_records[j] * A * B6 + C33B
                    transform_target_records[j + 0xa0] = transform_target_records[j + 0xa0] * D2 * E7 + F33A
                    transform_target_records[j + 0x50] = transform_target_records[j + 0x50] * A + F315
                    transform_target_records[j + 0xf0] = transform_target_records[j + 0xf0] * D2 + F314
                    transform_target_records[j + 0x140] = old_j * D2 * local_64_d + F2EF
                    transform_target_records[j + 0x190] = old_a0 * D2 * local_74_d + F2EE
                    if _TRACE_W1COPY:
                        _tW1("xfms", j=j,
                             n0=_bitsw(transform_target_records[j]),
                             na0=_bitsw(transform_target_records[j + 0xa0]),
                             n50=_bitsw(transform_target_records[j + 0x50]),
                             nf0=_bitsw(transform_target_records[j + 0xf0]),
                             n140=_bitsw(transform_target_records[j + 0x140]),
                             n190=_bitsw(transform_target_records[j + 0x190]))
            # ---------------------------------------------------------- 0x42
            # ca23..0x42cd2c: record copy block 1 (local_4c == 0; forward
            # walk of record_copy_source from element d0; dest
            # assembled_records records).  Field strides (dest elements):
            # {0,600,1200,1800,2400,3000,3600,4200,4800,5400,6000,6600};
            # dest record = local_c+1+m.
            # ----------------------------------------------------------
            if local_4c == 0:
                iVar10 = d0m1
                m = 0
                while True:                    # native do-while; iVar10>=1
                    # Native stores at assembled_records[local_c] built
                    # from the PRE-increment cursor (LEA ECX,[ECX*8+0x24ea9d8]
                    # then FSTP [ECX+8] = 0x24ea9e0 + local_c*8) and
                    # increments the cursor at the loop tail; an
                    # increment-first port shifts every record by one.
                    c = local_c                # dest record element
                    s = grid_point_count.value + m   # src cursor
                    if _TRACE_FAM6 and c == 5:
                        _tF6("copy1_pre", c=c, s=s,
                             src=_bitsw(record_copy_source[s + 0xf0]),
                             fam6=_bitsw(record_family_06[5]))
                    assembled_records[c + 0] = record_copy_source[s + 0]
                    assembled_records[c + 600] = record_copy_source[s + 0xa0]
                    assembled_records[c + 1200] = record_copy_source[s + 1]
                    assembled_records[c + 1800] = record_copy_source[s + 0xa1]
                    assembled_records[c + 2400] = record_copy_source[s + 0x50]
                    assembled_records[c + 3000] = record_copy_source[s + 0xf0]
                    assembled_records[c + 3600] = record_copy_source[s + 0x51]
                    assembled_records[c + 4200] = record_copy_source[s + 0xf1]
                    assembled_records[c + 4800] = record_copy_source[s + 0x140]
                    assembled_records[c + 5400] = record_copy_source[s + 400]
                    assembled_records[c + 6000] = record_copy_source[s + 0x141]
                    assembled_records[c + 6600] = record_copy_source[s + 0x191]
                    if _TRACE_FAM6 and c == 5:
                        _tF6("copy1_post", fam6=_bitsw(record_family_06[5]),
                             asm=_bitsw(assembled_records[3005]))
                    m += 1
                    local_c = _i32(local_c + 1)
                    iVar10 -= 1
                    if not (0 < iVar10):
                        break
            # ---------------------------------------------------------- 0x42
            # cd2c..0x42d036: record copy block 2 (local_4c == 0; BACKWARD
            # walk of record_copy_source from element d0; local_c continues).
            # ----------------------------------------------------------
            if local_4c == 0:
                if _trace.enabled("PANSYM_TRACE_SRCTAB"):
                    print(_json.dumps({"ev": "srctab",
                         "d0": grid_point_count.value,
                         "local_c": local_c,
                         "f0": [_bitsw(record_copy_source[i]) for i in range(60)],
                         "f1": [_bitsw(record_copy_source[0x50 + i])
                                for i in range(60)]}), flush=True)
                iVar10 = d0m1
                m = 0
                while True:
                    c = local_c                        # pre-increment cursor
                    s = grid_point_count.value - m     # src cursor walks -1
                    if _TRACE_FAM6 and c == 5:
                        _tF6("copy2_pre", c=c, s=s,
                             src=_bitsw(record_copy_source[s + 0xf0]),
                             fam6=_bitsw(record_family_06[5]))
                    assembled_records[c + 0] = record_copy_source[s + 0]
                    assembled_records[c + 600] = record_copy_source[s + 0xa0]
                    assembled_records[c + 1200] = record_copy_source[s - 1]
                    assembled_records[c + 1800] = record_copy_source[s + 0x9f]
                    assembled_records[c + 2400] = record_copy_source[s + 0x50]
                    assembled_records[c + 3000] = record_copy_source[s + 0xf0]
                    assembled_records[c + 3600] = record_copy_source[s + 0x4f]
                    assembled_records[c + 4200] = record_copy_source[s + 0xef]
                    assembled_records[c + 4800] = record_copy_source[s + 0x140]
                    assembled_records[c + 5400] = record_copy_source[s + 400]
                    assembled_records[c + 6000] = record_copy_source[s + 0x13f]
                    assembled_records[c + 6600] = record_copy_source[s + 399]
                    if _TRACE_FAM6 and c == 5:
                        _tF6("copy2_post", fam6=_bitsw(record_family_06[5]),
                             asm=_bitsw(assembled_records[3005]))
                    m += 1
                    local_c = _i32(local_c + 1)
                    iVar10 -= 1
                    if not (0 < iVar10):
                        break
            # ---------------------------------------------------------- 0x42
            # d036..0x42d0fe: row_merge_mode == 2 half-step merge.
            # ----------------------------------------------------------
            iVar10 = local_c
            if row_merge_mode.value == 2 and local_c > 0:
                local_c = 0
                pdVar22 = 0                        # element cursor +k
                pdVar19 = d0m1                     # &0x24ef4e0 + (d0-1)
                local_54 = 0
                while True:
                    iVar11 = FUN_00454120(-1, _cdiv(local_54, d0m1))
                    if iVar11 < 1:
                        local_c = _i32(local_c + 1)
                        if _TRACE_FAM6 and local_c - 1 == 5:
                            _tF6("merge_pre",
                                 a=_bitsw(record_family_06[pdVar22]),
                                 b=_bitsw(record_family_06[pdVar19 + pdVar22]))
                        record_family_05[local_c - 1] = (
                            (record_family_05[pdVar22] + record_family_05[pdVar19 + pdVar22])
                            * C_HALF_WEIGHT)
                        record_family_06[local_c - 1] = (
                            (record_family_06[pdVar22] + record_family_06[pdVar19 + pdVar22])
                            * C_HALF_WEIGHT)
                        if _TRACE_FAM6 and local_c - 1 == 5:
                            _tF6("merge_post", fam6=_bitsw(record_family_06[5]))
                        record_family_07[local_c - 1] = (
                            (record_family_07[pdVar22] + record_family_07[pdVar19 + pdVar22])
                            * C_HALF_WEIGHT)
                        record_family_08[local_c - 1] = (
                            (record_family_08[pdVar22] + record_family_08[pdVar19 + pdVar22])
                            * C_HALF_WEIGHT)
                    pdVar22 += 1
                    local_54 += 1
                    iVar10 -= 1
                    if not (0 < iVar10):
                        break
            # ---------------------------------------------------------- 0x42
            # d0fe..0x42d157: restore rotation_angle_a1 (native writes the
            # NEGATED local_5c here -- frida: group-B angle cell is
            # +3.1415906535897933 while the worker output is
            # -3.1415906535897933); rotation group.  Same call-site roles
            # as the 0x42c350 group (verified vs native register ground
            # truth): 0x42d19b -> (asm, fam05, fam09); 0x42d1b3 -> (psr,
            # fam06, fam10); 0x42d1d7 -> (fam03, fam07, fam11); 0x42d1e3 ->
            # (fam04, fam08, fam12).
            # ----------------------------------------------------------
            rotation_angle_a1.value = -local_5c_d
            _call_rotate(point_row_count, input_x_table, panel1_records_y, panel1_records_z)
            _call_rotate(point_row_count, panel2_records_x, panel2_records_y, panel2_records_z)
            cc = _Cell32(local_c)
            _call_rotate(cc, assembled_records, record_family_05, record_family_09)
            local_c = cc.value
            _fam6row("rotB_pre"); _fam6rot("rotB_params")
            _call_rotate(cc, pack_source_records, record_family_06, record_family_10)
            _fam6row("rotB_post")
            local_c = cc.value
            _call_rotate(cc, record_family_03, record_family_07, record_family_11)
            local_c = cc.value
            _call_rotate(cc, record_family_04, record_family_08, record_family_12)
            local_c = cc.value
            # ------------------------------------------------------ loop
            # tail (0x42d1de..0x42d204): advance cursors, counter -= 1.
            # Native decrements local_3c low dword ([EBP-0x38]); local_30
            # itself is preserved for the later 0x603c28/0x603c30 loops.
            # ----------------------------------------------------------
            local_44_k += 1
            local_48_k += 1
            local_3c_lo -= 1
            fVar26 = 0.0
            if not (0 < local_3c_lo):
                break
    # ==================================================================
    # 0x42d204..0x42d2b5: per-panel result slots (c0_flag_table group).
    # ==================================================================
    puVar17 = dispatch_selector.value
    c0_flag_table_a[dispatch_selector.value] = C_ONE
    puVar20 = dispatch_selector.value
    bVar23 = debug_report_flag.value != 0
    c0_flag_table_b[puVar17] = C_ONE
    c0_flag_table_c[puVar17] = C_ONE
    puVar4 = dispatch_selector.value
    c0_flag_table_d[puVar20] = 0.0
    c0_flag_table_e[puVar17] = 0.0
    c0_flag_table_f[puVar4] = 0.0
    if bVar23:                                 # debug print of the group
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, T_47AB60, 0, T_482D18)
        local_2c[0] = 0
        local_3c = _Pair8(lo=8, hi=0x66D4F8 + dispatch_selector.value * 8)
        FUN_00449050(local_2c, 0x21, 0x784FF00, T_47AC00, local_3c,
                     T_482BC4)
        local_3c = _Pair8(lo=8, hi=0x66D628 + dispatch_selector.value * 8)
        FUN_004495b0(local_2c, T_47AC00, local_3c)
        local_3c = _Pair8(lo=8, hi=0x66D758 + dispatch_selector.value * 8)
        FUN_004495b0(local_2c, T_47AC00, local_3c)
        local_3c = _Pair8(lo=8, hi=0x66D888 + dispatch_selector.value * 8)
        FUN_004495b0(local_2c, T_47AC00, local_3c)
        local_3c = _Pair8(lo=8, hi=0x66D9B8 + dispatch_selector.value * 8)
        FUN_004495b0(local_2c, T_47AC00, local_3c)
        local_3c = _Pair8(lo=8, hi=0x66DAE8 + dispatch_selector.value * 8)
        fVar25 = FUN_004495b0(local_2c, T_47AC80, local_3c)
    # ==================================================================
    # 0x42d417..0x42d441: aux_pass_flag_e8 != 0 -> FUN_00433c84(&local_c).
    # ==================================================================
    if aux_pass_flag_e8.value != 0:
        # share the 0x24ea9e0 record array (same native address as the
        # callee module F24EA9E0; header note 8)
        if _M_33C84 is not None:
            _M_33C84.F24EA9E0 = assembled_records
        _FUN_00433C84_IMPL([local_c])
    # ==================================================================
    # 0x42d441..0x42d615: aux_pass_flag_ec != 0 -> FUN_00433e96 + copy both
    # ways through the transform_scratch triple.
    # ==================================================================
    puVar17 = point_row_count.value
    local_34 = point_row_count.value
    if aux_pass_flag_ec.value != 0:
        # sync the shared 0x1dc3240 block into FUN_00433e96 (it models the
        # cells as _F64; header note 8)
        _M_33E96.rotation_offset_x.value = rotation_offset_x.as_double()
        _M_33E96.rotation_offset_y.value = rotation_offset_y.as_double()
        _M_33E96.rotation_offset_z.value = rotation_offset_z.as_double()
        _M_33E96.rotation_pivot.value = rotation_pivot.value
        _M_33E96.rotation_center_y.value = rotation_center_y.value
        _M_33E96.rotation_center_z.value = rotation_center_z.value
        _M_33E96.rotation_angle_a1.value = rotation_angle_a1.value
        _M_33E96.rotation_angle_a2.value = rotation_angle_a2.value
        _M_33E96.rotation_angle_a3.value = rotation_angle_a3.value
        Var29 = _FUN_00433E96_IMPL()
        if 0 < puVar17:
            for j in range(puVar17):
                transform_scratch_x[j] = input_x_table[j]
                transform_scratch_x[j - 0x4c] = input_x_table[j + 0x26]
                transform_scratch_x[j - 0x26] = input_x_table[j + 0x4c]
        # read back any callee-updated cells
        rotation_offset_x.set_double(_M_33E96.rotation_offset_x.value)
        rotation_offset_y.set_double(_M_33E96.rotation_offset_y.value)
        rotation_offset_z.set_double(_M_33E96.rotation_offset_z.value)
        rotation_pivot.value = _M_33E96.rotation_pivot.value
        rotation_center_y.value = _M_33E96.rotation_center_y.value
        rotation_center_z.value = _M_33E96.rotation_center_z.value
        rotation_angle_a1.value = _M_33E96.rotation_angle_a1.value
        rotation_angle_a2.value = _M_33E96.rotation_angle_a2.value
        rotation_angle_a3.value = _M_33E96.rotation_angle_a3.value
        cc = _Cell32(local_34)
        _call_rotate(cc, transform_scratch_x, transform_scratch_y, transform_scratch_z)
        if 0 < local_34:
            for j in range(local_34):
                input_x_table[j] = transform_scratch_x[j]
                input_x_table[j + 0x26] = transform_scratch_x[j - 0x4c]
                input_x_table[j + 0x4c] = transform_scratch_x[j - 0x26]
    # ==================================================================
    # LAB_0042d615: row summary capture (0x63f380 block).
    # ==================================================================
    row_summary_first_x.value = input_x_table[0]
    row_summary_first_y.value = panel1_records_y[0]
    row_summary_first_z.value = panel1_records_z[0]
    row_summary_last_x.value = input_x_table[point_row_count.value - 1]   # &0x6521b8 + cc*8
    row_summary_last_y.value = panel1_records_y[point_row_count.value - 1]   # &0x6522e8 + cc*8
    row_summary_last_z.value = panel1_records_z[point_row_count.value - 1]   # &0x652418 + cc*8
    # ==================================================================
    # 0x42d615..0x42d741: spline_enable_flag != 0 -> FUN_00440def + count
    # override; == 0 -> distance sums into panel_distance_table.
    # local_14 is the 8-byte slot Ghidra renders as a pair here.
    # ==================================================================
    local_14 = _Pair32(lo=0, hi=0)
    if spline_enable_flag.value != 0:
        local_2c[0] = 0
        FUN_00449050(local_2c, 0x21, 0x784FF00, T_47AB60, 0, T_482D24)
        local_50 = spline_param_d8.value
        if local_50 < 0:
            local_50 = 0
        local_2c[0] = 0
        local_5c_tok = _Pair8(lo=0, hi=0x26C5B4C)    # the 7.22e-307 token
        local_54 = 1
        local_4c = 8
        FUN_00449050(local_2c, 0x21, 0x784FF00, T_47ABA8, local_5c_tok,
                     T_482BC4)
        local_14 = _Pair32(lo=local_14.lo, hi=spline_param_d8.value)
        fVar25 = FUN_00440def(_Cell32(local_c), engine_step_count,
                              _Cell32(local_34_flag), _Cell32(local_14.hi),
                              distance_total)
        point_row_count.value = spline_param_d8.value
    if spline_enable_flag.value == 0:
        local_14_d = 0.0
        if local_44_hi == 0:                    # big loop ran (SETLE byte)
            k = 0                               # cursor over panel1_records_y group
            for _j in range(max(0, local_30)):
                d1 = panel1_records_y[1 + k - 0x27] - panel1_records_y[1 + k - 0x26]
                d2 = panel1_records_y[1 + k - 1] - panel1_records_y[1 + k]
                local_14_d = x87_sqrt(d1 * d1 + d2 * d2) + local_14_d
                k += 1
        distance_total.value = 0.0
        if local_44_hi == 0:
            k = 0
            pdVar22 = 0                         # element cursor into 0x603c30
            for _j in range(max(0, local_30)):
                d1 = panel1_records_y[1 + k - 0x27] - panel1_records_y[1 + k - 0x26]
                d2 = panel1_records_y[1 + k - 1] - panel1_records_y[1 + k]
                panel_distance_table[1 + pdVar22] = _x87_div(x87_sqrt(d1 * d1 + d2 * d2), local_14_d)
                pdVar22 += 1
                k += 1
    # ==================================================================
    # 0x42d861..0x42d921: store summary into the row_summary_group; copy
    # panel_distance_table into the row_summary_rows row slot.
    # ==================================================================
    iVar10 = segment_total_count.value
    puVar17 = point_row_count.value
    row_summary_group_a[segment_total_count.value] = row_summary_first_x.value
    row_summary_group_b[iVar10] = row_summary_first_y.value
    row_summary_group_c[iVar10] = row_summary_first_z.value
    row_summary_group_d[iVar10] = row_summary_last_x.value
    row_summary_group_e[iVar10] = row_summary_last_y.value
    row_summary_group_f[iVar10] = row_summary_last_z.value
    if 0 < puVar17:
        puVar20 = puVar17
        puVar7 = 0                          # cursor into panel_distance_table
        puVar14 = iVar10 * 0xf0             # (&0x63cef0 + iVar10*0xf0) elems
        while True:
            row_summary_rows[puVar14] = panel_distance_table[puVar7]
            puVar20 -= 1
            puVar7 += 1
            puVar14 += 1
            if not (0 < puVar20):
                break
    # ==================================================================
    # 0x42d921..0x42dab5: write rows into the geometry_plane group;
    # row_merge_mode==3 throttles by the point count (JLE/JNZ verified).
    # ==================================================================
    iVar11 = _i32(puVar17 - 1)
    iVar15 = _i32(grid_point_count.value - 1)
    iVar9 = 0
    if 0 < local_c:
        puVar13 = 0                         # element cursor into assembled_records
        iVar12 = local_c
        iVar18 = zeroing_count.value
        while True:
            if row_merge_mode.value == 3:
                iVar9 += 1
                if iVar15 < iVar9:
                    iVar18 += 1
                    if iVar18 == 6 or puVar13 + 3000 == 3002:
                        _tW1("w1c3", iVar18=iVar18, elem=puVar13 + 3000,
                             val=_bitsw(assembled_records[puVar13 + 3000]))
                    if _TRACE_FAM6 and puVar13 + 3000 == 3005:
                        _tF6("w1_read", iVar18=iVar18,
                             val=_bitsw(assembled_records[puVar13 + 3000]))
                    geometry_plane_00[iVar18] = assembled_records[puVar13]
                    geometry_plane_04[iVar18] = assembled_records[puVar13 + 0x960]
                    geometry_plane_08[iVar18] = assembled_records[puVar13 + 0x12c0]
                    geometry_plane_01[iVar18] = assembled_records[puVar13 + 600]
                    geometry_plane_05[iVar18] = assembled_records[puVar13 + 3000]
                    geometry_plane_09[iVar18] = assembled_records[puVar13 + 0x1518]
                    geometry_plane_02[iVar18] = assembled_records[puVar13 + 0x4b0]
                    geometry_plane_06[iVar18] = assembled_records[puVar13 + 0xe10]
                    geometry_plane_10[iVar18] = assembled_records[puVar13 + 6000]
                    geometry_plane_03[iVar18] = assembled_records[puVar13 + 0x708]
                    geometry_plane_07[iVar18] = assembled_records[puVar13 + 0x1068]
                    geometry_plane_11[iVar18] = assembled_records[puVar13 + 0x19c8]
                    if iVar9 == iVar15 * 2:
                        iVar9 = 0
            else:
                iVar18 += 1
                if iVar18 == 6 or puVar13 + 3000 == 3002:
                    _tW1("w1c", iVar18=iVar18, elem=puVar13 + 3000,
                         val=_bitsw(assembled_records[puVar13 + 3000]))
                if _TRACE_FAM6 and puVar13 + 3000 == 3005:
                    _tF6("w1_read", iVar18=iVar18,
                         val=_bitsw(assembled_records[puVar13 + 3000]))
                geometry_plane_00[iVar18] = assembled_records[puVar13]
                geometry_plane_04[iVar18] = assembled_records[puVar13 + 0x960]
                geometry_plane_08[iVar18] = assembled_records[puVar13 + 0x12c0]
                geometry_plane_01[iVar18] = assembled_records[puVar13 + 600]
                geometry_plane_05[iVar18] = assembled_records[puVar13 + 3000]
                geometry_plane_09[iVar18] = assembled_records[puVar13 + 0x1518]
                geometry_plane_02[iVar18] = assembled_records[puVar13 + 0x4b0]
                geometry_plane_06[iVar18] = assembled_records[puVar13 + 0xe10]
                geometry_plane_10[iVar18] = assembled_records[puVar13 + 6000]
                geometry_plane_03[iVar18] = assembled_records[puVar13 + 0x708]
                geometry_plane_07[iVar18] = assembled_records[puVar13 + 0x1068]
                geometry_plane_11[iVar18] = assembled_records[puVar13 + 0x19c8]
            iVar12 -= 1
            puVar13 += 1
            if not (0 < iVar12):
                break
    # ==================================================================
    # 0x42dab5..0x42db61: per-point int-table rows at group_size_table.
    # ==================================================================
    if 0 < iVar11:
        piVar16 = group_size_table.value        # element cursor
        while True:
            # native 0x42dab5/0x42de47: the record base ESI is computed from
            # the PRE-increment cursor (ESI = 0x24e2e00 + 4*v; stores land at
            # [ESI+4] etc.), and only then is the cursor incremented.
            c = group_size_table.value          # PRE-increment cursor (native ESI base)
            group_size_table.value = _i32(group_size_table.value + 1)
            group_size_records[c + 0xb5] = row_subdivision_flag.value
            bVar23 = row_merge_mode.value == 3
            iVar9 = iVar15 * 2
            if bVar23:
                iVar9 = iVar15
            iVar12 = iVar15
            if row_merge_mode.value != 2:
                iVar12 = iVar9
            group_size_records[c + 0x169] = row_merge_mode.value
            iVar9 = row_subdivision_flag.value
            group_size_records[c + 1] = iVar12
            group_size_records[c + 0x21d] = 1
            group_size_records[c + 0x4ed] = iVar9
            if bVar23:
                group_size_records[c + 0xb5] = 0
                group_size_records[c + 0x4ed] = 0
                row_subdivision_flag.value = 0
            iVar11 -= 1
            piVar16 += 1
            if not (0 < iVar11):
                break
    # ==================================================================
    # 0x42db61..0x42db9d: global cursor updates.
    # ==================================================================
    panel_build_enable.value = _i32(_i32(point_row_count.value - 1) * row_subdivision_flag.value
                                    + panel_build_enable.value)
    iVar11 = (local_c + (1 if local_c < 0 else 0)) >> 1     # SAR EDX,1
    if row_merge_mode.value != 3:
        iVar11 = local_c
    zeroing_count.value = _i32(iVar11 + zeroing_count.value)
    row_point_end_table[iVar10] = panel_build_enable.value
    uVar5 = dispatch_kind.value
    bVar23 = panel_merge_mode.value == 0
    row_total_points_table[iVar10] = zeroing_count.value
    uVar6 = aux_field_f4.value
    aux_flag_table_a[iVar10] = uVar5
    uVar5 = aux_field_f8.value
    bVar24 = row_merge_mode.value == 3
    aux_flag_table_b[iVar10] = uVar6
    uVar6 = aux_field_fc.value
    aux_flag_table_c[iVar10] = uVar5
    uVar5 = aux_field_500.value
    aux_flag_table_d[iVar10] = uVar6
    local_14.lo = 0
    aux_flag_table_e[iVar10] = uVar5
    local_20 = 0
    if bVar23 or bVar24:
        return                              # goto LAB_0042e052
    iVar11 = iteration_continue_flag[iVar10]
    if iVar11 == 0:
        return                              # goto LAB_0042e052
    # ==================================================================
    # 0x42dc92..0x42dd32: iVar11 == 1 or 3 -> first half of row writes.
    # ==================================================================
    local_14_lo = 0
    if iVar11 == 1 or iVar11 == 3:
        local_14_lo = 1
        iVar9 = _i32(grid_point_count.value - 1)
        if 0 < iVar9:
            puVar21 = 0                     # cursor into assembled_records
            puVar13 = grid_point_count.value  # cursor into assembled_records_m1 group
            puVar8 = 0                      # element cursor, emit_region_hi group
            while True:
                local_20 += 1
                b = puVar8                  # dest element in emit_region_hi
                emit_region_hi[b + 1] = assembled_records[puVar21]
                emit_region_hi[b - 599] = assembled_records_m1[puVar13]
                emit_region_hi[b + 1201] = assembled_records[puVar21 + 0x4b0]
                emit_region_hi[b + 601] = assembled_records_m1[puVar13 + 0x4b0]
                emit_region_hi[b + 2401] = assembled_records[puVar21 + 0x960]
                emit_region_hi[b + 1801] = assembled_records_m1[puVar13 + 0x960]
                emit_region_hi[b + 3601] = assembled_records[puVar21 + 0xe10]
                emit_region_hi[b + 3001] = assembled_records_m1[puVar13 + 0xe10]
                emit_region_hi[b + 4801] = assembled_records[puVar21 + 0x12c0]
                emit_region_hi[b + 4201] = assembled_records_m1[puVar13 + 0x12c0]
                emit_region_hi[b + 6001] = assembled_records[puVar21 + 6000]
                emit_region_hi[b + 5401] = assembled_records_m1[puVar13 + 6000]
                puVar8 += 1
                puVar21 += 1
                puVar13 += 1
                iVar9 -= 1
                if not (0 < iVar9):
                    break
    # ==================================================================
    # 0x42dd32..0x42de27: iVar11 == 2 or 3 -> second half of row writes.
    # ==================================================================
    if iVar11 == 2 or iVar11 == 3:
        local_14_lo += 1
        iVar9 = _i32(local_c + grid_point_count.value * -2 + 3)
        iVar11 = _i32((grid_point_count.value + iVar9) - iVar9 - 1)   # == d0 - 1
        if 0 < iVar11:
            puVar13 = iVar9                 # cursor into packed_records group
            puVar21 = _i32(grid_point_count.value + iVar9)  # cursor into packed_records_m1
            puVar8 = local_20               # element cursor, emit_region group
            while True:
                local_20 += 1
                b = puVar8
                emit_region[b + 1] = packed_records[puVar13]
                emit_region[b + 601] = packed_records_m1[puVar21]
                emit_region[b + 1201] = packed_records[puVar13 + 0x4b0]
                emit_region[b + 1801] = packed_records_m1[puVar21 + 0x4b0]
                emit_region[b + 2401] = packed_records[puVar13 + 0x960]
                emit_region[b + 3001] = packed_records_m1[puVar21 + 0x960]
                emit_region[b + 3601] = packed_records[puVar13 + 0xe10]
                emit_region[b + 4201] = packed_records_m1[puVar21 + 0xe10]
                emit_region[b + 4801] = packed_records[puVar13 + 0x12c0]
                emit_region[b + 5401] = packed_records_m1[puVar21 + 0x12c0]
                emit_region[b + 6001] = packed_records[puVar13 + 6000]
                emit_region[b + 6601] = packed_records_m1[puVar21 + 6000]
                puVar8 += 1
                puVar13 += 1
                puVar21 += 1
                iVar11 -= 1
                if not (0 < iVar11):
                    break
    # ==================================================================
    # 0x42de27..0x42dee0: merge the halves into the geometry_plane_00 rows.
    # ==================================================================
    if 0 < local_20:
        puVar8 = zeroing_count.value
        puVar13 = 0                         # cursor into emit_region_p1
        iVar11 = local_20
        while True:
            b = puVar8
            # native 0x42de27..: ESI = 0x26738f8 + b*8 (BYTE pointer),
            # FSTP double [ESI+disp32] with BYTE displacements; the element
            # offsets below are disp/8 (verified store-by-store against the
            # listing: 0xf9e8->0x1f3d, 0x1f3c8->0x3e79, 0x3e80->2000,
            # 0x13860->0x270c, 0x23240->0x4648, 0x7cf8->0xf9f,
            # 0x176d8->0x2edb, 0x270b8->0x4e17, 0xbb70->0x176e,
            # 0x1b550->0x36aa, 0x2af30->0x55e6).
            geometry_plane_00[b + 1] = emit_region_p1[puVar13]
            geometry_plane_00[b + 0x1f3d] = emit_region_p1[puVar13 + 0x960]
            geometry_plane_00[b + 0x3e79] = emit_region_p1[puVar13 + 0x12c0]
            geometry_plane_00[b + 2000] = emit_region_p1[puVar13 + 600]
            geometry_plane_00[b + 0x270c] = emit_region_p1[puVar13 + 3000]
            geometry_plane_00[b + 0x4648] = emit_region_p1[puVar13 + 0x1518]
            geometry_plane_00[b + 0xf9f] = emit_region_p1[puVar13 + 0x4b0]
            geometry_plane_00[b + 0x2edb] = emit_region_p1[puVar13 + 0xe10]
            geometry_plane_00[b + 0x4e17] = emit_region_p1[puVar13 + 6000]
            geometry_plane_00[b + 0x176e] = emit_region_p1[puVar13 + 0x708]
            geometry_plane_00[b + 0x36aa] = emit_region_p1[puVar13 + 0x1068]
            geometry_plane_00[b + 0x55e6] = emit_region_p1[puVar13 + 0x19c8]
            puVar8 += 1
            puVar13 += 1
            iVar11 -= 1
            if not (0 < iVar11):
                break
    # ==================================================================
    # 0x42dee0..0x42e026: local_14_lo trailing int-table rows.
    # ==================================================================
    if local_14_lo != 0:
        n = local_14_lo
        while 3 < n:                    # native unrolled-by-4 loop
            c = group_size_table.value
            for k in range(4):
                group_size_records[c + k + 1] = iVar15
                group_size_records[c + k + 0xb5] = 0
                group_size_records[c + k + 0x4ed] = 0
                group_size_records[c + k + 0x169] = 3
                group_size_records[c + k + 0x21d] = 3
                row_subdivision_flag.value = 0
            group_size_table.value = _i32(group_size_table.value + 4)
            n -= 4
        if 0 < n:                       # native scalar do-while remainder
            for _ in range(n):
                c = group_size_table.value
                group_size_table.value = _i32(group_size_table.value + 1)
                group_size_records[c + 1] = iVar15
                group_size_records[c + 0xb5] = 0
                group_size_records[c + 0x4ed] = 0
                group_size_records[c + 0x169] = 3
                group_size_records[c + 0x21d] = 3
                row_subdivision_flag.value = 0
    # ==================================================================
    # LAB_0042e026: final cursor stores.
    # ==================================================================
    iVar11 = panel_build_enable.value
    zeroing_count.value = _i32(local_20 + zeroing_count.value)
    row_total_points_table[iVar10] = zeroing_count.value
    row_point_end_table[iVar10] = iVar11
    # LAB_0042e052: epilogue (FFREEs only).
    return


FUN_0042b357 = panel_record_build_driver  # legacy alias used by FUN_00427070
