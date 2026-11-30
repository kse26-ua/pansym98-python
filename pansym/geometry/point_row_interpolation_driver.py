"""point_row_interpolation_driver (FUN_0042f99e) — polished translation of
Pansym98.exe code at 0x42f99e.

Native address range: 0x42f99e .. 0x432360 (exclusive end), 10690 addresses,
268 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0042f99e(void)  [cdecl]
Callers:           0x427070 (input_card_dispatch_driver).
Callees:           FUN_00434cc3 (0x434cc3, pending); FUN_00433c84
                   (0x433c84, pending); three_axis_point_rotation (0x42aa02,
                   polished this batch); FUN_0044c022 / FUN_0044c007
                   (0x44c0xx, pending — x87 ST0-arg helpers);
                   FUN_00449050 (0x449050, pending); FUN_00433e96
                   (0x433e96, pending); FUN_00444f80 (0x444f80, pending);
                   FUN_0044191b (0x44191b, pending); FUN_004495b0
                   (0x4495b0, pending); decimate_and_resample_curve
                   (0x42acaa, polished this batch); FUN_00441690 (0x441690,
                   pending); math_wait_stub_op20 (0x44c133, polished).

Semantics:
  Builds interpolated point rows between panel sections.  Arm 0
  (|geometry_kind_selector| == 0) interpolates along each panel segment
  with the c007/c022 curve helpers; arm 1 (== 1) writes constant pivot
  rows and optionally rescales via FUN_00434cc3 (kind 1) or
  decimate_and_resample_curve (kind 2).  Section 3 (gated on
  spline_param_d8 && spline_enable_flag) mirrors each row through the
  reversed/forward work_spline buffer with two FUN_0044191b passes and
  emits forward+reverse passes into the emit_region; section 4 processes
  the final panel.  The epilogue packs assembled_records into
  geometry_plane_00 and writes the flag records.

Constants:         double@0x47ab50/54 = 0.0 (dword pair), double@0x47ab40 =
                   1.0, double@0x47ab10 = 1e-5 (prior bank). 0x47abc0,
                   0x47ac58 = runtime .data doubles (UNRESOLVED value; read
                   from image at run time, see FUN_0042e065/FUN_00432360).

Translation notes (preserved verbatim from the raw translation):
- VERIFIED DIVERGENCE 1 (arm-0 interpolation fill, native 0x42fe46-0x42fedc):
  the inner fill loop keeps an accumulator cell [EBP-0x88] (starts 0.0,
  += 1.0 per column) and calls
      FUN_0044c007(acc*step - C_47ABC0)   (ST0 arg)
      FUN_0044c022(acc*step)              (ST0 arg)
  where step = local_4c = sel/(int)(grid_point_count-1), sel = C_47AC58
  iff 1e-5 < mode_select_value[0] (FCOMP/FNSTSW/AND AH,0x41 + JNZ 0x42fd98
  idiom verified: JNZ taken iff mode_select_value[0] < 1e-5 or unordered,
  i.e. the C_47AC58 arm is the fall-through) else C_47ABC0.  Ghidra renders
  both calls with NO arguments and drops the accumulator — translated per
  assembly.  Store order verified against asm: [k]=[k+0xf0]=local_64;
  [k+0x50]=dVar8*fVar36+dVar6; [k+0x140]=dVar9*fVar36+dVar6;
  [k+0xa0]=dVar10*fVar35+dVar11; [k+400]=dVar12*fVar35+dVar13
  (FST ST1 keep-copy of the c022 result at ST1; FMUL ST1 sites).
- VERIFIED DIVERGENCE 2 (c133 random-delta sites, native 0x42ff53-0x42ff6d
  and 0x4306f2-0x43070c): FUN_0044c133 is a WAIT stub (never touches the
  x87 stack), so the value stored to delta_store_a / delta_store_b is
  simply ST0 at the call, and BOTH calls receive delta_x.  The y/z delta
  terms are computed but dead.  Ghidra renders no-arg c133 calls with the
  return value stored; since the WAIT provably preserves ST0, the stores
  are translated as the delta_x value directly (binary-exact, independent
  of the callee module's eventual return convention).  Arm-0 delta_x =
  pdVar32[1] - local_64; arm-1 delta_x = pdVar32[1] - local_54 (pre-delta).
- VERIFIED MATCH: the puVar33 selector at 0x43223d-0x432262: f0==3 ->
  puVar26; f0==2 -> puVar26; otherwise -> puVar26*2.  Identical idiom for
  the final counter update.
- Pointer slots local_54/local_5c/local_4c/local_64 are modelled as
  _Pair8 (lo/hi dwords) with a double view; (undefined *)slot reads .lo;
  slot._4_4_ reads .hi; CONCAT44(a,b) -> hi=a, lo=b; CONCAT14(a,b) ->
  lo = b, hi = (a << 24).
- The 0x653700-family working buffers are modelled as ONE physical array
  per family so the +/-1-element aliases stay consistent (see the
  work_x/work_y/work_spline header comments, carried from the raw).
- FUN_0044191b (0x44191b) out-params: modelled with holder objects per the
  FUN_0042b357 precedent: arg1 = _Cell32 snapshot of local_10, args 2/3 =
  _Cell32 snapshots of the HIGH dwords of local_4c / local_54, arg4 = the
  live local_54 _Pair8.  Every post-call read of those callee-writable
  slots is of a DIFFERENT dword than the callee was given (verified), so
  the snapshots are behaviourally exact.
- FUN_004495b0 debug writes (0x4320f3-0x432131): modelled as a
  _Pair8(lo=8, hi=table element ptr) passed by object reference.  The six
  0x66dxxx tables are ALSO written directly before the calls.
- The shared 0x1dc3240..0x1dc3280 block is injected into the
  three_axis_point_rotation module namespace at each call (same idiom as
  FUN_0042b357).
- ffree(...) / extraout_ST1 / Var37 lines are dead x87-register artifacts;
  modelled as plain locals / comments.
- float10 modelled as binary64.
- UNRESOLVED: values of C_47ABC0 (0x47abc0) and C_47AC58 (0x47ac58) —
  runtime .data doubles.  Their roles: denominator-scale constants
  subtracted from / divided into the accumulated interpolation argument.


Moved from the flat ``port_sync/FUN_0042f99e.py`` to
``pansym/geometry/point_row_interpolation_driver.py`` (deep-refactor step 21,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042f99e.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.cells import SharedF64Arr as _SF64Arr  # VERIFY-stage shared native-cell store
import struct
import struct as _struct

try:
    from pansym.geometry.interpolation import FUN_00434cc3  # native 0x434cc3 (pending)
except ImportError:
    def FUN_00434cc3(*args):
        raise NotImplementedError(
            "FUN_00434cc3 (0x434cc3) is a pending export")
try:
    from pansym.geometry.scale_assembled_records import FUN_00433c84  # native 0x433c84 (pending)
except ImportError:
    def FUN_00433c84(*args):
        raise NotImplementedError(
            "FUN_00433c84 (0x433c84) is a pending export")
from pansym.geometry.three_axis_point_rotation import three_axis_point_rotation as _ROTATE_IMPL
try:
    from pansym.native.crtmath import FUN_0044c022  # native 0x44c022 (pending)
except ImportError:
    def FUN_0044c022(*args):
        raise NotImplementedError(
            "FUN_0044c022 (0x44c022) is a pending export")
try:
    from pansym.native.crtmath import FUN_0044c007  # native 0x44c007 (pending)
except ImportError:
    def FUN_0044c007(*args):
        raise NotImplementedError(
            "FUN_0044c007 (0x44c007) is a pending export")
try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050  # native 0x449050 (pending)
except ImportError:
    def FUN_00449050(*args):
        raise NotImplementedError(
            "FUN_00449050 (0x449050) is a pending export")
try:
    from pansym.geometry.rotate_assembled_records import FUN_00433e96  # native 0x433e96 (pending)
except ImportError:
    def FUN_00433e96(*args):
        raise NotImplementedError(
            "FUN_00433e96 (0x433e96) is a pending export")
try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending)
except ImportError:
    def FUN_00444f80(*args):
        raise NotImplementedError(
            "FUN_00444f80 (0x444f80) is a pending export")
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
    from pansym.geometry.spline_knot_table_build import FUN_0044191b  # native 0x44191b (pending)
except ImportError:
    def FUN_0044191b(*args):
        raise NotImplementedError(
            "FUN_0044191b (0x44191b) is a pending export")
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0  # native 0x4495b0 (pending)
except ImportError:
    def FUN_004495b0(*args):
        raise NotImplementedError(
            "FUN_004495b0 (0x4495b0) is a pending export")
from pansym.geometry.decimate_and_resample_curve import decimate_and_resample_curve
try:
    from pansym.geometry.spacing_table_fill import FUN_00441690  # native 0x441690 (pending)
except ImportError:
    def FUN_00441690(*args):
        raise NotImplementedError(
            "FUN_00441690 (0x441690) is a pending export")

import pansym.geometry.three_axis_point_rotation as _M_2AA02
try:
    import pansym.geometry.scale_assembled_records as _M_33C84
except ImportError:
    _M_33C84 = None


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


class _Cell32:
    """One 4-byte cell passed by reference (int* / out-param holder)."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)


class _Pair8:
    """One 8-byte slot viewed as two dwords (lo, hi) plus a double view."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)

    def as_double(self) -> float:
        return struct.unpack("<d", struct.pack("<II", _u32(self.lo),
                                               _u32(self.hi)))[0]

    def set_double(self, v: float) -> None:
        lo, hi = struct.unpack("<II", struct.pack("<d", float(v)))
        self.lo = _i32(lo)
        self.hi = _i32(hi)

    def concat44(self, hi, lo) -> None:
        # CONCAT44(a, b): a = high dword, b = low dword.
        self.hi = _i32(hi)
        self.lo = _i32(lo)

    def concat14(self, byte7, val_lo) -> None:
        # CONCAT14(a, b): a in bits 56..63, b (32-bit) in bits 0..31.
        self.lo = _i32(val_lo)
        self.hi = _i32((byte7 & 0xFF) << 24)


class _LoCellView:
    """Live (int *) view of the LOW dword of a _Pair8 slot (callee may
    write through it; reads/writes go straight to the slot)."""
    __slots__ = ("slot",)

    def __init__(self, slot):
        self.slot = slot

    @property
    def value(self):
        return self.slot.lo

    @value.setter
    def value(self, v):
        self.slot.lo = _i32(v)

    def __getitem__(self, idx):
        assert idx == 0
        return self.slot.lo

    def __setitem__(self, idx, v):
        assert idx == 0
        self.slot.lo = _i32(v)


class _F64:
    """One float64 slot.  When `addr` (a native address) is given the slot
    is arena-backed: the 8 bytes live at `addr` in the image arena (same
    pattern as FUN_0042b357._F64)."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: float = 0.0, addr: int = None):
        self._v = float(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        off = self._addr & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return _struct.unpack("<d", b)[0]

    @value.setter
    def value(self, v):
        self._v = float(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            for k, bb in enumerate(_struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32:
    """One signed 32-bit slot.  When `addr` (a native address) is given
    the slot is arena-backed: the dword lives at `addr` in the image
    arena (same pattern as FUN_0042b357._I32)."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: int = 0, addr: int = None):
        self._v = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        off = self._addr & 0xFFFFFFFF
        v = 0
        for k in range(4):
            v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        return _i32(v)

    @value.setter
    def value(self, v):
        self._v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    """Sparse float64 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*8 in the image
    arena (same pattern as FUN_0042b357._F64Arr)."""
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
            return _struct.unpack("<d", b)[0]
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            for k, bb in enumerate(_struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb
            return
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    """Sparse int32 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*4 in the image
    arena (same pattern as FUN_0042b357._I32Arr)."""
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


class _View:
    """Element-shifted view of an _F64Arr (for &base[k] callee args)."""
    __slots__ = ("arr", "off")

    def __init__(self, arr, off: int):
        self.arr = arr
        self.off = off

    def __getitem__(self, idx: int) -> float:
        return self.arr[self.off + idx]

    def __setitem__(self, idx: int, v: float) -> None:
        self.arr[self.off + idx] = float(v)


C_ZERO = 0.0            # double @ 0x47ab50 (hi dword 0x47ab54)
C_ONE = 1.0             # double @ 0x47ab40
C_1EM5 = 1e-05          # double @ 0x47ab10
C_47ABC0 = _F64(0.0)    # double @ 0x47abc0 (UNRESOLVED runtime value)
C_47AC58 = _F64(0.0)    # double @ 0x47ac58 (UNRESOLVED runtime value)

# ----------------------------------------------------------- dword globals
dispatch_selector = _I32(addr=0x6754C0)   # @ 0x6754c0 (panel index / loop flag)
dispatch_kind = _I32(addr=0x6754C4)       # @ 0x6754c4
geometry_kind_selector = _I32(addr=0x6754C8)  # @ 0x6754c8 (mode selector 0/1)
point_row_count = _I32(addr=0x6754CC)     # @ 0x6754cc (column count)
grid_point_count = _I32(addr=0x6754D0)    # @ 0x6754d0 (row count)
spline_enable_flag = _I32(addr=0x6754D4)  # @ 0x6754d4 (kind 1/2)
spline_param_d8 = _I32(addr=0x6754D8)     # @ 0x6754d8
spline_param_dc = _I32(addr=0x6754DC)     # @ 0x6754dc
row_subdivision_flag = _I32(addr=0x6754E0)  # @ 0x6754e0 (defaulted to 1 if 0)
debug_report_flag = _I32(addr=0x6754E4)   # @ 0x6754e4
aux_pass_flag_e8 = _I32(addr=0x6754E8)    # @ 0x6754e8
aux_pass_flag_ec = _I32(addr=0x6754EC)    # @ 0x6754ec
row_merge_mode = _I32(addr=0x6754F0)      # @ 0x6754f0 (defaulted to 1 if 0; 2/3 selectors)
aux_field_f4 = _I32(addr=0x6754F4)        # @ 0x6754f4
aux_field_f8 = _I32(addr=0x6754F8)        # @ 0x6754f8
aux_field_fc = _I32(addr=0x6754FC)        # @ 0x6754fc
aux_field_500 = _I32(addr=0x675500)       # @ 0x675500
zeroing_count = _I32(addr=0x26C58E0)       # @ 0x26c58e0
panel_build_enable = _I32(addr=0x26C58E4)  # @ 0x26c58e4
segment_total_count = _I32(addr=0x26C58E8)  # @ 0x26c58e8
group_size_table = _I32(addr=0x24E2E00)    # @ 0x24e2e00 (record count)
element_count_mirror = _I32(addr=0x6034E8)  # @ 0x6034e8 (cursor mirror, callee-visible)

delta_store_a = _F64(addr=0x6034E0)       # @ 0x6034e0
delta_store_b = _F64(addr=0x6034D8)       # @ 0x6034d8

# ------------------------------------------------------ double array globals
mode_select_value = _F64Arr("mode_select_value", base=0x652440)  # @ 0x652440 (mode-select
#                                    double, elem 0)
input_x_table = _SF64Arr(0x6521C0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)     # @ 0x6521c0 (source panel)
arm_working_buffer = _F64Arr("arm_working_buffer", base=0x652580)  # @ 0x652580
rotated_output_a = _SF64Arr(0x652800)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)   # @ 0x652800
rotated_output_a2 = _F64Arr("rotated_output_a2", base=0x652A80)  # @ 0x652a80
rotate_input_b = _F64Arr("rotate_input_b", base=0x652D00)   # @ 0x652d00
rotated_output_b = _F64Arr("rotated_output_b", base=0x652F80)   # @ 0x652f80
rotated_output_b2 = _F64Arr("rotated_output_b2", base=0x653200)  # @ 0x653200

work_x = _F64Arr("work_x", base=0x653700)   # @ 0x653700 (working buffer, x family;
#                                    0x6536f8 view = [k-1], 0x653708 = [k+1])
work_y = _F64Arr("work_y", base=0x653980)   # @ 0x653980 (y family; 0x653978 = [k-1])
work_z = _F64Arr("work_z", base=0x653C00)   # @ 0x653c00 (z family; 0x653bf8 = [k-1])
work_spline = _F64Arr("work_spline", base=0x653E78)  # @ 0x653e78 (spline table;
#                                    &0x653e80 = [k+1])
rotated_point_scratch = _F64Arr("rotated_point_scratch", base=0x65AA48)  # @ 0x65aa48 (copy stage;
#                                    0x65ae08 view = [0x78 + k])
stage_output = _F64Arr("stage_output", base=0x654100)  # @ 0x654100 (copy target)
normalize_source = _F64Arr("normalize_source", base=0x65B1C0)  # @ 0x65b1c0
normalize_table = _F64Arr("normalize_table", base=0x65B1C8)    # @ 0x65b1c8

group_size_records = _I32Arr("group_size_records", base=0x24E2E00)  # @ 0x24e2e00 (flag
#                                    record dwords: [k],[k+0xb4],[k+0x169],
#                                    [k+0x21d],[k+0x4ed])
segment_total_table = _I32Arr("segment_total_table", base=0x26C58E8)  # @ 0x26c58e8
row_point_start_table = _I32Arr("row_point_start_table", base=0x26C5A18)  # @ 0x26c5a18
row_record_start_table = _I32Arr("row_record_start_table", base=0x26C5B48)  # @ 0x26c5b48
row_total_points_table = _I32Arr("row_total_points_table", base=0x26C5980)  # @ 0x26c5980
row_point_end_table = _I32Arr("row_point_end_table", base=0x26C5AB0)  # @ 0x26c5ab0
aux_flag_table_a = _I32Arr("aux_flag_table_a", base=0xD69BFC)  # @ 0xd69bfc
aux_flag_table_b = _I32Arr("aux_flag_table_b", base=0xD69C94)  # @ 0xd69c94
aux_flag_table_c = _I32Arr("aux_flag_table_c", base=0xD69D2C)  # @ 0xd69d2c
aux_flag_table_d = _I32Arr("aux_flag_table_d", base=0xD69DC4)  # @ 0xd69dc4
aux_flag_table_e = _I32Arr("aux_flag_table_e", base=0xD69E5C)  # @ 0xd69e5c

packed_records = _SF64Arr(0x24EBC98)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)   # @ 0x24ebc98 (packed 12-field
#                                    records; shared table)
packed_records_p1 = _SF64Arr(0x24EBCA0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24ebca0 (== [k+1])
assembled_records = _SF64Arr(0x24EA9E0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24ea9e0 (final source)
packed_lab_d = _SF64Arr(0x24EE218)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)   # @ 0x24ee218 (section-3 load)
record_family_03 = _F64Arr("record_family_03", base=0x24ECF60)   # @ 0x24ecf60 (section-4 load)
record_family_05 = _SF64Arr(0x24EF4E0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)   # @ 0x24ef4e0
record_family_09 = _SF64Arr(0x24F3FE0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)   # @ 0x24f3fe0
# The whole 0x24f8ad8..0x2504658 emit region is ONE physical array (the
# section-3/4 field strides 0x2588 and the family spacings 0x2580 overlap
# data-dependently), so all emit bases are views into emit_region:
#   0x24f9d98 -> [0x238 + k] (field offsets {1, 0x4b1, 0x961, 0xe11,
#                             0x12c1, 0x1771}, stride 0x2588 bytes)
#   0x24f8ad8 -> [k]         (section-4 emit base, same field offsets)
#   0x24fb058 -> [k + 0x4b0] (section-3 second family, spacing 0x2580)
#   0x24fd5d8 -> [k + 0x960]
#   0x24ffb58 -> [k + 0xe10]
#   0x25020d8 -> [k + 0x12c0]
#   0x2504658 -> [k + 0x1770]
#   0x24f8ae0 -> [1 + k]     (self-copy base)
emit_region = _SF64Arr(0x24F8AD8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)         # @ 0x24f8ad8 (emit region)
geometry_plane_00 = _SF64Arr(0x26738F8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x26738f8 (cumulative
#                                    output)

c0_flag_table_a = _SF64Arr(0x66D4F8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d4f8 (index [c0])
c0_flag_table_b = _SF64Arr(0x66D628)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d628
c0_flag_table_c = _SF64Arr(0x66D758)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d758
c0_flag_table_d = _SF64Arr(0x66D888)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d888
c0_flag_table_e = _SF64Arr(0x66D9B8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66d9b8
c0_flag_table_f = _SF64Arr(0x66DAE8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x66dae8

# Shared 0x1dc3240..0x1dc3280 block (injected into three_axis_point_rotation
# at calls).
rotation_offset_x = _Pair8()             # @ 0x1dc3240 (offset x double)
rotation_offset_y = _Pair8()             # @ 0x1dc3248 (offset y)
rotation_offset_z = _Pair8()             # @ 0x1dc3250 (offset z)
rotation_pivot = _F64(0.0)               # @ 0x1dc3258 (pivot)
rotation_center_y = _F64(0.0)            # @ 0x1dc3260 (center y)
rotation_center_z = _F64(0.0)            # @ 0x1dc3268 (center z)
rotation_angle_a1 = _F64(0.0)            # @ 0x1dc3270 (angle a1)
rotation_angle_a2 = _F64(0.0)            # @ 0x1dc3278 (angle a2)
rotation_angle_a3 = _F64(0.0)            # @ 0x1dc3280 (angle a3)


def _share_1dc32_to_rotate():
    # Inject the shared 0x1dc3240..0x1dc3280 cells into the
    # three_axis_point_rotation module namespace (same native addresses;
    # idiom from FUN_0042b357).
    _M_2AA02.rotation_offset_x = rotation_offset_x
    _M_2AA02.rotation_offset_y = rotation_offset_y
    _M_2AA02.rotation_offset_z = rotation_offset_z
    _M_2AA02.rotation_pivot = rotation_pivot
    _M_2AA02.rotation_center_y = rotation_center_y
    _M_2AA02.rotation_center_z = rotation_center_z
    _M_2AA02.rotation_angle_a1 = rotation_angle_a1
    _M_2AA02.rotation_angle_a2 = rotation_angle_a2
    _M_2AA02.rotation_angle_a3 = rotation_angle_a3


# Format-descriptor / string globals: address-only opaque cells.
T_0047AB60 = object()   # @ 0x47ab60
T_00482F44 = object()   # @ 0x482f44
T_0047AB18 = object()   # @ 0x47ab18
T_00482EF0 = object()   # @ 0x482ef0
T_00482F50 = object()   # @ 0x482f50
T_0047ABA8 = object()   # @ 0x47aba8
T_00482EC8 = object()   # @ 0x482ec8
T_00482F5C = object()   # @ 0x482f5c
T_00482F68 = object()   # @ 0x482f68
T_00482F74 = object()   # @ 0x482f74
T_00482F80 = object()   # @ 0x482f80
T_00482F8C = object()   # @ 0x482f8c
T_00482F98 = object()   # @ 0x482f98
T_00482FA4 = object()   # @ 0x482fa4
T_00482FB0 = object()   # @ 0x482fb0
T_00482FBC = object()   # @ 0x482fbc
T_00482FC8 = object()   # @ 0x482fc8
T_0047AC00 = object()   # @ 0x47ac00
T_0047AC80 = object()   # @ 0x47ac80


def point_row_interpolation_driver():
    # ================= 0x42f9a1-0x42fa32: prologue =====================
    # TEST EAX,EAX ; JGE skip ; NEG EAX — absolute value of dispatch_selector.
    if dispatch_selector.value < 0:
        dispatch_selector.value = _i32(-dispatch_selector.value)
    local_30 = [0]                              # local_30[0] (iostat cell)
    local_30[0] = 0
    FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482F44)
    local_3c = _Cell32(dispatch_selector.value)  # local_3c ([EBP-0x38])
    local_30[0] = 0
    fVar35 = FUN_00444f80(local_30, 0x42, 0x784FF00, T_0047AB18,
                          local_3c, T_00482EF0)
    local_34 = _i32(point_row_count.value - 1)     # local_34 (cc - 1)
    local_c = 0                                 # local_c
    if row_subdivision_flag.value == 0:         # defaulted to 1
        row_subdivision_flag.value = 1
    if row_merge_mode.value == 0:               # defaulted to 1
        row_merge_mode.value = 1
    local_3c.value = _i32(grid_point_count.value - 1)
    # segment_total_table[segment_total_count] = zeroing_count + 1
    segment_total_table[segment_total_count.value] = _i32(zeroing_count.value + 1)
    iVar21 = _i32(segment_total_count.value * 4)
    row_point_start_table[segment_total_count.value] = _i32(panel_build_enable.value + 1)
    local_40 = _Cell32(grid_point_count.value)      # local_40 ([EBP-0x3c])
    row_record_start_table[segment_total_count.value] = _i32(group_size_table.value + 1)
    local_44 = geometry_kind_selector.value         # local_44 = |c8|
    if local_44 < 0:
        local_44 = _i32(-local_44)
    local_38 = local_3c.value                   # local_38 = local_3c

    # ==================================================================
    # 0x42fa37: ARM 0 — entered iff local_44 == 0
    # ==================================================================
    if local_44 == 0:
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482F50)
        # six debug-report writes, each with an (1, ptr) iolist descriptor:
        puVar26 = point_row_count.value
        if puVar26 < 0:
            puVar26 = 0
        local_5c = _Pair8(lo=1, hi=0x6521C0)    # (length=1, ptr) token
        local_30[0] = 0
        local_54 = _Pair8(lo=1, hi=puVar26)     # CONCAT44(puVar26,1)
        local_4c = _Pair8(lo=8, hi=0)           # local_4c._0_4_ = 8
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8, local_5c,
                     T_00482EC8)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482F5C)
        puVar26 = point_row_count.value
        if puVar26 < 0:
            puVar26 = 0
        local_5c = _Pair8(lo=1, hi=0x652300)
        local_30[0] = 0
        local_54 = _Pair8(lo=1, hi=puVar26)
        local_4c = _Pair8(lo=8, hi=0)
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8, local_5c,
                     T_00482EC8)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482F68)
        puVar26 = point_row_count.value
        if puVar26 < 0:
            puVar26 = 0
        local_5c = _Pair8(lo=1, hi=0x652440)
        local_30[0] = 0
        local_54 = _Pair8(lo=1, hi=puVar26)
        local_4c = _Pair8(lo=8, hi=0)
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8, local_5c,
                     T_00482EC8)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482F74)
        puVar26 = point_row_count.value
        if puVar26 < 0:
            puVar26 = 0
        local_5c = _Pair8(lo=1, hi=0x653480)
        local_30[0] = 0
        local_54 = _Pair8(lo=1, hi=puVar26)
        local_4c = _Pair8(lo=8, hi=0)
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8, local_5c,
                     T_00482EC8)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482F80)
        puVar26 = point_row_count.value
        if puVar26 < 0:
            puVar26 = 0
        local_5c = _Pair8(lo=1, hi=0x6535C0)
        local_30[0] = 0
        local_54 = _Pair8(lo=1, hi=puVar26)
        local_4c = _Pair8(lo=8, hi=local_4c.hi)  # local_4c = CONCAT44(hi,8)
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8, local_5c,
                     T_00482EC8)

        # ---- 0x42fd8f-0x42fdd7: step selection + FDIVR step -------------
        dVar6 = C_47ABC0.value                   # FLD [0x47abc0]
        # FLD mode_select_value[0]; FCOMP [0x47ab10]; FNSTSW; AND AH,0x41;
        # JNZ 0x42fd98 (taken iff mode_select_value[0] < 1e-5 or unordered).
        _a = mode_select_value[0]
        if not (_a < C_1EM5 or _a != _a):
            dVar6 = C_47AC58.value               # fall-through: 1e-5 < a
        fVar35 = dVar6                           # FSTP ST1 (keep-copy)
        # FILD [EBP-0x34] ((int)local_38); FDIVR ST0,ST1: step = d6/int.
        local_4c.set_double(dVar6 / float(local_38))
        local_54 = _Pair8(lo=1, hi=point_row_count.value)  # CONCAT44(cc,1)
        if 0 < point_row_count.value:
            pdVar32 = 0                          # input_x_table element cursor
            # local_5c = CONCAT44((int)local_34 << 4, (int)local_5c)
            local_5c = _Pair8(lo=local_5c.lo, hi=_i32(local_34 << 4))
            while True:                          # do-while (0 < local_54.hi)
                # ---- 0x42fde8-0x42fe3c: load the 8 panel fields --------
                local_64 = input_x_table[pdVar32]              # [EBP-0x60]
                dVar6 = input_x_table[pdVar32 + 0x28]          # [EBP-0x68]
                dVar13 = input_x_table[pdVar32 + 0x50]         # [EBP-0x70]
                dVar11 = input_x_table[pdVar32 + 0x50]
                dVar7 = input_x_table[pdVar32 + 0x50]
                dVar10 = input_x_table[pdVar32 + 600]          # [EBP-0x74]
                dVar8 = input_x_table[pdVar32 + 600]           # [EBP-0x78]
                dVar12 = input_x_table[pdVar32 + 0x280]        # [EBP-0x7c]
                dVar9 = input_x_table[pdVar32 + 0x280]         # [EBP-0x80]
                if 0 < grid_point_count.value:
                    # ---- 0x42fe46-0x42fedc: interpolation fill --------
                    pdVar30 = 0                      # arm_working_buffer cursor
                    puVar26 = grid_point_count.value
                    acc = 0.0                        # MOV [EBP-0x88],0.0
                    step = local_4c.as_double()      # FLD [EBP-0x48]
                    while True:                      # do-while (0 < puVar26)
                        fVar36 = FUN_0044c007(acc * step - C_47ABC0.value)
                        fVar35 = FUN_0044c022(acc * step)
                        arm_working_buffer[pdVar30] = local_64           # [EBX]
                        arm_working_buffer[pdVar30 + 0xf0] = local_64    # [EBX+0x780]
                        arm_working_buffer[pdVar30 + 0x50] = dVar8 * fVar36 + dVar6
                        arm_working_buffer[pdVar30 + 0x140] = dVar9 * fVar36 + dVar6
                        arm_working_buffer[pdVar30 + 0xa0] = dVar10 * fVar35 + dVar11
                        arm_working_buffer[pdVar30 + 400] = dVar12 * fVar35 + dVar13
                        pdVar30 = pdVar30 + 1
                        puVar26 = puVar26 - 1
                        acc = acc + 1.0              # FLD 0.0; FADD [1.0]
                        if not (0 < puVar26):
                            break
                # ---- 0x42fedf-0x42fef9: 0x1dc32 block -----------------
                rotation_offset_x.set_double(C_ZERO)
                rotation_offset_y.set_double(C_ZERO)
                rotation_offset_z.set_double(C_ZERO)
                rotation_pivot.value = local_64
                rotation_center_y.value = dVar6
                rotation_center_z.value = dVar7
                if local_54.lo != point_row_count.value:
                    # ---- delta + WAIT(c133) sites (DIVERGENCE 2) -------
                    local_64 = input_x_table[pdVar32 + 1] - local_64   # delta_x
                    fVar35 = FUN_0044c133()       # WAIT; ST0 = delta_x
                    delta_store_a.value = local_64    # FSTP [0x6034e0]
                    fVar35 = FUN_0044c133()       # WAIT; ST0 = delta_x
                    delta_store_b.value = local_64    # FSTP [0x6034d8]
                rotation_angle_a1.value = C_ZERO
                rotation_angle_a2.value = -delta_store_b.value   # FCHS
                rotation_angle_a3.value = -delta_store_a.value
                # ---- 0x42ffaf-0x430016: axis transforms ---------------
                _share_1dc32_to_rotate()
                _ROTATE_IMPL(local_40, arm_working_buffer, rotated_output_a,
                             rotated_output_a2)
                fVar35 = _ROTATE_IMPL(local_40, rotate_input_b,
                                      rotated_output_b, rotated_output_b2)
                # ---- 0x43001b-0x43013f: copies into packed_records -----
                # local_5c = CONCAT44(hi, local_38) (lo = d0-1 iterations)
                local_5c = _Pair8(lo=local_38, hi=local_5c.hi)
                if 0 < local_38:
                    local_8 = _i32(local_54.lo * 8)      # (int)local_54 * 8
                    puVar27 = 0                          # arm_working_buffer cursor
                    puVar19 = local_54.lo                # packed_records cursor
                    bVar34 = 1 if point_row_count.value != local_54.lo else 0
                    puVar22 = _i32(local_34 + local_54.lo)  # lo + local_34
                    while True:                # do-while (0 < local_5c.lo)
                        if bVar34:
                            packed_records[puVar19] = arm_working_buffer[puVar27]
                            packed_records[puVar19 - 600] = arm_working_buffer[puVar27 + 1]
                            packed_records[puVar19 + 0x960] = arm_working_buffer[puVar27 + 0x50]
                            packed_records[puVar19 + 0x708] = arm_working_buffer[puVar27 + 0x51]
                            packed_records[puVar19 + 0x12c0] = arm_working_buffer[puVar27 + 0xa0]
                            packed_records[puVar19 + 0x1068] = arm_working_buffer[puVar27 + 0xa1]
                            packed_records[puVar22] = arm_working_buffer[puVar27 + 0xf0]
                            packed_records[puVar22 - 600] = arm_working_buffer[puVar27 + 0xf1]
                            packed_records[puVar22 + 0x960] = arm_working_buffer[puVar27 + 0x140]
                            packed_records[puVar22 + 0x708] = arm_working_buffer[puVar27 + 0x141]
                            packed_records[puVar22 + 0x12c0] = arm_working_buffer[puVar27 + 400]
                            packed_records[puVar22 + 0x1068] = arm_working_buffer[puVar27 + 0x191]
                        if local_54.lo != 1:
                            packed_records[puVar19 + 0x4af] = arm_working_buffer[puVar27]
                            packed_records[puVar19 + 599] = arm_working_buffer[puVar27 + 1]
                            packed_records[puVar19 + 0xe0f] = arm_working_buffer[puVar27 + 0x50]
                            packed_records[puVar19 + 2999] = arm_working_buffer[puVar27 + 0x51]
                            packed_records[puVar19 + 5999] = arm_working_buffer[puVar27 + 0xa0]
                            packed_records[puVar19 + 0x1517] = arm_working_buffer[puVar27 + 0xa1]
                            packed_records[puVar22 + 0x4af] = arm_working_buffer[puVar27 + 0xf0]
                            packed_records[puVar22 + 599] = arm_working_buffer[puVar27 + 0xf1]
                            packed_records[puVar22 + 0xe0f] = arm_working_buffer[puVar27 + 0x140]
                            packed_records[puVar22 + 2999] = arm_working_buffer[puVar27 + 0x141]
                            packed_records[puVar22 + 5999] = arm_working_buffer[puVar27 + 400]
                            packed_records[puVar22 + 0x1517] = arm_working_buffer[puVar27 + 0x191]
                        # puVar19/puVar22 advance by local_5c.hi bytes =
                        # (cc-1)*16 bytes = (cc-1)*2 elements.
                        puVar19 = _i32(puVar19 + (local_5c.hi >> 3))
                        puVar27 = puVar27 + 1
                        puVar22 = _i32(puVar22 + (local_5c.hi >> 3))
                        local_5c.lo = _i32(local_5c.lo - 1)
                        if not (0 < local_5c.lo):
                            break
                pdVar32 = pdVar32 + 1
                local_54.hi = _i32(local_54.hi - 1)
                local_54.lo = _i32(local_54.lo + 1)
                if not (0 < local_54.hi):
                    break

    # ==================================================================
    # 0x43016a: ARM 1 — entered iff local_44 == 1
    # ==================================================================
    if local_44 == 1:
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482F8C)
        puVar26 = point_row_count.value
        if puVar26 < 0:
            puVar26 = 0
        local_5c = _Pair8(lo=1, hi=0x6521C0)
        local_30[0] = 0
        local_54 = _Pair8(lo=1, hi=puVar26)
        local_4c = _Pair8(lo=8, hi=0)
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8, local_5c,
                     T_00482EC8)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482F98)
        puVar26 = point_row_count.value
        if puVar26 < 0:
            puVar26 = 0
        local_5c = _Pair8(lo=1, hi=0x652300)
        local_30[0] = 0
        local_54 = _Pair8(lo=1, hi=puVar26)
        local_4c = _Pair8(lo=8, hi=0)
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8, local_5c,
                     T_00482EC8)
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482FA4)
        puVar26 = point_row_count.value
        if puVar26 < 0:
            puVar26 = 0
        local_5c = _Pair8(lo=1, hi=0x652440)
        local_30[0] = 0
        local_54 = _Pair8(lo=1, hi=puVar26)
        local_4c = _Pair8(lo=8, hi=local_4c.hi)  # CONCAT44(hi,8)
        fVar35 = FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8,
                              local_5c, T_00482EC8)
        local_38 = point_row_count.value           # local_38 = cc
        local_44 = 1                               # local_44 = 1
        if 0 < point_row_count.value:
            pdVar32 = 0                            # input_x_table cursor
            # local_4c = CONCAT44((int)local_34 << 4, (undefined *)local_4c)
            local_4c = _Pair8(lo=local_4c.lo, hi=_i32(local_34 << 4))
            while True:                    # do-while (0 < local_38)
                local_30[0] = 0
                FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0,
                             T_00482FB0)
                # ---- three more debug writes with (1, 0x652800/
                #      0x652a80/0x652f80/0x653200) descriptor families ----
                puVar26 = grid_point_count.value
                if puVar26 < 0:
                    puVar26 = 0
                local_64 = _Pair8(lo=1, hi=0x652800)
                local_30[0] = 0
                local_5c = _Pair8(lo=1, hi=puVar26)
                local_54 = _Pair8(lo=8, hi=0)
                FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8,
                             local_64, T_00482EC8)
                puVar26 = grid_point_count.value
                if puVar26 < 0:
                    puVar26 = 0
                local_64 = _Pair8(lo=1, hi=0x652A80)
                local_30[0] = 0
                local_5c = _Pair8(lo=1, hi=puVar26)
                local_54 = _Pair8(lo=8, hi=0)
                FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8,
                             local_64, T_00482EC8)
                puVar26 = grid_point_count.value
                if puVar26 < 0:
                    puVar26 = 0
                local_64 = _Pair8(lo=1, hi=0x652F80)
                local_30[0] = 0
                local_5c = _Pair8(lo=1, hi=puVar26)
                local_54 = _Pair8(lo=8, hi=0)
                FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8,
                             local_64, T_00482EC8)
                puVar26 = grid_point_count.value
                if puVar26 < 0:
                    puVar26 = 0
                local_64 = _Pair8(lo=1, hi=0x653200)
                local_30[0] = 0
                local_5c = _Pair8(lo=1, hi=puVar26)
                local_54 = _Pair8(lo=8, hi=local_54.hi)  # CONCAT44(hi,8)
                FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8,
                             local_64, T_00482EC8)
                # ---- 0x4304b0-0x4304d0: 0x1dc32 block (pivot fields) ----
                rotation_pivot.value = input_x_table[pdVar32]
                rotation_center_y.value = input_x_table[pdVar32 + 0x28]
                rotation_center_z.value = input_x_table[pdVar32 + 0x50]
                if 0 < grid_point_count.value:
                    # ---- 0x4304e1-0x43056c: constant fill of
                    # arm_working_buffer ----
                    pdVar30 = 0                     # arm_working_buffer cursor
                    pdVar23 = 0                     # arm_working_buffer cursor
                    puVar26 = grid_point_count.value
                    if 3 < grid_point_count.value:
                        while True:                 # do-while (3 < puVar26)
                            puVar26 = puVar26 - 4
                            arm_working_buffer[pdVar23] = rotation_pivot.value
                            pdVar30 = pdVar23 + 4
                            arm_working_buffer[pdVar23 + 0xf0] = rotation_pivot.value
                            arm_working_buffer[pdVar23 + 1] = rotation_pivot.value
                            arm_working_buffer[pdVar23 + 0xf1] = rotation_pivot.value
                            arm_working_buffer[pdVar23 + 2] = rotation_pivot.value
                            arm_working_buffer[pdVar23 + 0xf2] = rotation_pivot.value
                            arm_working_buffer[pdVar23 + 3] = rotation_pivot.value
                            arm_working_buffer[pdVar23 + 0xf3] = rotation_pivot.value
                            pdVar23 = pdVar30
                            if not (3 < puVar26):
                                break
                        if puVar26 < 1:
                            pass                     # goto LAB_00430579
                        else:
                            while True:             # do-while (0 < puVar26)
                                puVar26 = puVar26 - 1
                                arm_working_buffer[pdVar30] = rotation_pivot.value
                                arm_working_buffer[pdVar30 + 0xf0] = rotation_pivot.value
                                pdVar30 = pdVar30 + 1
                                if not (0 < puVar26):
                                    break
                    else:
                        while True:                 # do-while (0 < puVar26)
                            puVar26 = puVar26 - 1
                            arm_working_buffer[pdVar30] = rotation_pivot.value
                            arm_working_buffer[pdVar30 + 0xf0] = rotation_pivot.value
                            pdVar30 = pdVar30 + 1
                            if not (0 < puVar26):
                                break
                # ---- LAB_00430579: zero the three offset fields --------
                rotation_offset_x.set_double(C_ZERO)
                rotation_offset_y.set_double(C_ZERO)
                rotation_offset_z.set_double(C_ZERO)
                local_64 = rotation_center_z.value
                local_5c = _Pair8()                  # local_5c (double role)
                local_5c.set_double(rotation_center_y.value)
                local_54 = _Pair8()                  # local_54 (double role)
                local_54.set_double(rotation_pivot.value)
                # ---- 0x4305c6-0x430676: optional rescale (d4/dc) --------
                if spline_param_dc.value != 0 and spline_enable_flag.value != 0:
                    local_4c = _Pair8(lo=spline_param_dc.value,
                                      hi=local_4c.hi)
                    if spline_enable_flag.value == 1:
                        # ffree sites are dead; args 3/4 are int* out-cells.
                        FUN_00434cc3(rotated_output_a, rotated_output_a2,
                                     local_40, _LoCellView(local_4c))
                        FUN_00434cc3(rotated_output_b, rotated_output_b2,
                                     local_40, _LoCellView(local_4c))
                    else:
                        if spline_enable_flag.value == 2:
                            decimate_and_resample_curve(
                                rotated_output_a, rotated_output_a2,
                                local_40, _LoCellView(local_4c))
                            decimate_and_resample_curve(
                                rotated_output_b, rotated_output_b2,
                                local_40, _LoCellView(local_4c))
                        # else: fall through to LAB_00430679
                    if spline_enable_flag.value == 1 or \
                            spline_enable_flag.value == 2:
                        local_3c.value = _i32(local_4c.lo - 1)
                        grid_point_count.value = local_4c.lo
                # ---- LAB_00430679 --------------------------------------
                local_4c.lo = grid_point_count.value     # local_4c._0_4_ = d0
                if local_44 != point_row_count.value:
                    # two-component delta; DIVERGENCE 2 (native ST0 at both
                    # c133 calls = delta_x; the WAIT preserves the FPU
                    # stack, so the FSTP stores store delta_x):
                    dlt_x = input_x_table[pdVar32 + 1] - local_54.as_double()
                    _dlt_y = input_x_table[pdVar32 + 0x29] - local_5c.as_double()
                    _dlt_z = input_x_table[pdVar32 + 0x51] - local_64
                    # (delta_y / delta_z computed natively but never
                    # consumed — see header note 2)
                    local_54.set_double(dlt_x)       # local_54 = dVar delta
                    local_5c.set_double(_dlt_y)      # local_5c = dVar delta
                    fVar35 = FUN_0044c133()          # WAIT; ST0 = delta_x
                    delta_store_a.value = dlt_x
                    fVar35 = FUN_0044c133()          # WAIT; ST0 = delta_x
                    delta_store_b.value = dlt_x
                rotation_angle_a1.value = C_ZERO
                rotation_angle_a2.value = -delta_store_b.value
                rotation_angle_a3.value = -delta_store_a.value
                # ---- 0x430733-0x43079a: axis transforms ---------------
                _share_1dc32_to_rotate()
                _ROTATE_IMPL(_LoCellView(local_4c), arm_working_buffer,
                             rotated_output_a, rotated_output_a2)
                fVar35 = _ROTATE_IMPL(_LoCellView(local_4c), rotate_input_b,
                                      rotated_output_b, rotated_output_b2)
                # ---- 0x43079f-0x4308d0: copies into packed_records -----
                # local_4c = CONCAT44(hi, local_3c) (lo = iterations)
                local_4c = _Pair8(lo=local_3c.value, hi=local_4c.hi)
                if 0 < local_3c.value:
                    local_8 = _i32(local_44 * 8)
                    bVar34 = 1 if point_row_count.value != local_44 else 0
                    puVar19 = local_44                 # packed_records cursor
                    puVar27 = 0                        # arm_working_buffer cursor
                    puVar22 = _i32(local_34 + local_44)
                    # local_54 = CONCAT14(bVar34, (undefined *)local_54):
                    # keeps .lo (delta_x bits — never read back), sets the
                    # top byte to bVar34.
                    local_54.concat14(bVar34, local_54.lo)
                    while True:                # do-while (0 < iVar21)
                        if bVar34:
                            packed_records[puVar19] = arm_working_buffer[puVar27]
                            packed_records[puVar19 - 600] = arm_working_buffer[puVar27 + 1]
                            packed_records[puVar19 + 0x960] = arm_working_buffer[puVar27 + 0x50]
                            packed_records[puVar19 + 0x708] = arm_working_buffer[puVar27 + 0x51]
                            packed_records[puVar19 + 0x12c0] = arm_working_buffer[puVar27 + 0xa0]
                            packed_records[puVar19 + 0x1068] = arm_working_buffer[puVar27 + 0xa1]
                            packed_records[puVar22] = arm_working_buffer[puVar27 + 0xf0]
                            packed_records[puVar22 - 600] = arm_working_buffer[puVar27 + 0xf1]
                            packed_records[puVar22 + 0x960] = arm_working_buffer[puVar27 + 0x140]
                            packed_records[puVar22 + 0x708] = arm_working_buffer[puVar27 + 0x141]
                            packed_records[puVar22 + 0x12c0] = arm_working_buffer[puVar27 + 400]
                            packed_records[puVar22 + 0x1068] = arm_working_buffer[puVar27 + 0x191]
                        if local_44 != 1:
                            packed_records[puVar19 + 0x4af] = arm_working_buffer[puVar27]
                            packed_records[puVar19 + 599] = arm_working_buffer[puVar27 + 1]
                            packed_records[puVar19 + 0xe0f] = arm_working_buffer[puVar27 + 0x50]
                            packed_records[puVar19 + 2999] = arm_working_buffer[puVar27 + 0x51]
                            packed_records[puVar19 + 5999] = arm_working_buffer[puVar27 + 0xa0]
                            packed_records[puVar19 + 0x1517] = arm_working_buffer[puVar27 + 0xa1]
                            packed_records[puVar22 + 0x4af] = arm_working_buffer[puVar27 + 0xf0]
                            packed_records[puVar22 + 599] = arm_working_buffer[puVar27 + 0xf1]
                            packed_records[puVar22 + 0xe0f] = arm_working_buffer[puVar27 + 0x140]
                            packed_records[puVar22 + 2999] = arm_working_buffer[puVar27 + 0x141]
                            packed_records[puVar22 + 5999] = arm_working_buffer[puVar27 + 400]
                            packed_records[puVar22 + 0x1517] = arm_working_buffer[puVar27 + 0x191]
                        # pointer step = local_4c.hi bytes = (cc-1)*16
                        puVar19 = _i32(puVar19 + (local_4c.hi >> 3))
                        puVar27 = puVar27 + 1
                        puVar22 = _i32(puVar22 + (local_4c.hi >> 3))
                        iVar21 = _i32(local_4c.lo - 1)
                        local_4c = _Pair8(lo=iVar21, hi=local_4c.hi)
                        if not (0 < iVar21):
                            break
                local_44 = _i32(local_44 + 1)
                pdVar32 = pdVar32 + 1
                local_38 = _i32(local_38 - 1)
                if not (0 < local_38):
                    break

    # ==================================================================
    # 0x4308d5: SECTION 3 — gated on d8 != 0 && d4 != 0
    # ==================================================================
    if spline_param_d8.value != 0 and spline_enable_flag.value != 0:
        # ---- 0x4308e8-0x43092d: normalize normalize_table into [0,1] ----
        if spline_param_d8.value < 1:
            if spline_param_d8.value < 0:
                spline_param_d8.value = _i32(-spline_param_d8.value)
            local_38 = spline_param_d8.value
            FUN_00441690(normalize_table, _Cell32(local_38))
        else:
            local_30[0] = 0
            FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0,
                         T_00482FBC)
            puVar26 = spline_param_d8.value
            if puVar26 < 0:
                puVar26 = 0
            local_54 = _Pair8(lo=1, hi=0x65B1C8)     # (1, ptr) token
            local_30[0] = 0
            local_4c = _Pair8(lo=1, hi=puVar26)
            local_44 = 8
            FUN_00449050(local_30, 0x21, 0x784FF00, T_0047ABA8, local_54,
                         T_00482EC8)
        # ---- 0x43093c-0x4309ab: setup + normalize loop ----------------
        puVar26 = local_34                   # saved loop-invariant advance
        fVar36 = normalize_table[0]
        local_40 = _i32(spline_param_d8.value - 1)
        local_44 = _i32(local_34 + 1)
        local_8 = 1
        local_10 = spline_param_d8.value
        iVar21 = _i32(spline_param_d8.value * 2 + -1)
        local_4c = _Pair8(lo=iVar21, hi=_i32(local_34 * 2 + 1))
        fVar35 = normalize_source[spline_param_d8.value] - normalize_table[0]
        local_38 = 0
        local_54 = _Pair8(lo=1, hi=0)        # 4.94e-324 token (1, 0)
        if 0 < spline_param_d8.value:
            pdVar32 = 0                      # normalize_table cursor
            puVar24 = spline_param_d8.value
            while True:                      # do-while (0 < puVar24)
                puVar24 = puVar24 - 1
                normalize_table[pdVar32] = (normalize_table[pdVar32] - fVar36) / fVar35
                pdVar32 = pdVar32 + 1
                if not (0 < puVar24):
                    break
        # ---- 0x4309b4-0x4309c4: loop-invariant pair setup --------------
        local_5c = _Pair8(lo=1, hi=local_3c.value)   # hi = iteration count
        local_64 = _Pair8()
        local_64.concat14(1 if local_34 < 1 else 0, 1 if iVar21 < 1 else 0)
        bVar34 = 0 < local_40
        if 0 < local_3c.value:
            iVar29 = local_34 * 2
            local_6c = 0                     # packed_records_p1 cursor
            iStack_70 = 1                    # packed_lab_d cursor base
            bVar2 = 3 < local_34
            bVar3 = 3 < local_44
            bVar4 = 3 < iVar21
            while True:                 # do-while (0 < local_5c.hi)
                puStack_88 = local_34
                work_x[0] = packed_records_p1[local_6c]
                work_y[0] = packed_records_p1[local_6c + 0x960]
                work_z[0] = packed_records_p1[local_6c + 0x12c0]
                if local_64.hi == 0:      # iff local_34 >= 1
                    local_8 = iStack_70 * 8          # (dead store)
                    puVar19 = iStack_70              # packed_lab_d cursor
                    puVar27 = 0                      # work_x cursor
                    puVar22 = _i32(local_34 + iStack_70)
                    puVar24 = local_44
                    if bVar2:
                        while True:     # unrolled x4, do-while 3 < cnt
                            # record 4i+0
                            work_x[puVar27 + 1] = packed_lab_d[puVar19]
                            work_x[puVar27 + 0x51] = packed_lab_d[puVar19 + 0x960]
                            work_x[puVar27 + 0xa1] = packed_lab_d[puVar19 + 0x12c0]
                            work_x[puVar24 + 0] = packed_lab_d[puVar22]
                            work_y[puVar24 + 0] = packed_lab_d[puVar22 + 0x960]
                            work_z[puVar24 + 0] = packed_lab_d[puVar22 + 0x12c0]
                            # record 4i+1
                            work_x[puVar27 + 2] = packed_lab_d[puVar19 + 1]
                            work_x[puVar27 + 0x52] = packed_lab_d[puVar19 + 0x961]
                            work_x[puVar27 + 0xa2] = packed_lab_d[puVar19 + 0x12c1]
                            work_x[puVar24 + 1] = packed_lab_d[puVar22 + 1]
                            work_y[puVar24 + 1] = packed_lab_d[puVar22 + 0x961]
                            work_z[puVar24 + 1] = packed_lab_d[puVar22 + 0x12c1]
                            # record 4i+2
                            work_x[puVar27 + 3] = packed_lab_d[puVar19 + 2]
                            work_x[puVar27 + 0x53] = packed_lab_d[puVar19 + 0x962]
                            work_x[puVar27 + 0xa3] = packed_lab_d[puVar19 + 0x12c2]
                            work_x[puVar24 + 2] = packed_lab_d[puVar22 + 2]
                            work_y[puVar24 + 2] = packed_lab_d[puVar22 + 0x962]
                            work_z[puVar24 + 2] = packed_lab_d[puVar22 + 0x12c2]
                            puVar24 = puVar24 + 4
                            element_count_mirror.value = puVar24
                            # record 4i+3
                            work_x[puVar27 + 4] = packed_lab_d[puVar19 + 3]
                            work_x[puVar27 + 0x54] = packed_lab_d[puVar19 + 0x963]
                            work_x[puVar27 + 0xa4] = packed_lab_d[puVar19 + 0x12c3]
                            puVar27 = puVar27 + 4
                            puVar19 = puVar19 + 4
                            work_x[puVar24 - 1] = packed_lab_d[puVar22 + 3]
                            work_y[puVar24 - 1] = packed_lab_d[puVar22 + 0x963]
                            work_z[puVar24 - 1] = packed_lab_d[puVar22 + 0x12c3]
                            puVar22 = puVar22 + 4
                            puStack_88 = puStack_88 - 4
                            if not (3 < puStack_88):
                                break
                        if puStack_88 >= 1:
                            while True:     # tail, do-while 0 < cnt
                                puVar24 = puVar24 + 1
                                work_x[puVar27 + 1] = packed_lab_d[puVar19]
                                element_count_mirror.value = puVar24
                                work_x[puVar27 + 0x51] = packed_lab_d[puVar19 + 0x960]
                                work_x[puVar27 + 0xa1] = packed_lab_d[puVar19 + 0x12c0]
                                puVar27 = puVar27 + 1
                                puVar19 = puVar19 + 1
                                work_x[puVar24 - 1] = packed_lab_d[puVar22]
                                work_y[puVar24 - 1] = packed_lab_d[puVar22 + 0x960]
                                work_z[puVar24 - 1] = packed_lab_d[puVar22 + 0x12c0]
                                puVar22 = puVar22 + 1
                                puStack_88 = puStack_88 - 1
                                if not (0 < puStack_88):
                                    break
                    else:
                        while True:         # tail only, do-while
                            puVar24 = puVar24 + 1
                            work_x[puVar27 + 1] = packed_lab_d[puVar19]
                            element_count_mirror.value = puVar24
                            work_x[puVar27 + 0x51] = packed_lab_d[puVar19 + 0x960]
                            work_x[puVar27 + 0xa1] = packed_lab_d[puVar19 + 0x12c0]
                            puVar27 = puVar27 + 1
                            puVar19 = puVar19 + 1
                            work_x[puVar24 - 1] = packed_lab_d[puVar22]
                            work_y[puVar24 - 1] = packed_lab_d[puVar22 + 0x960]
                            work_z[puVar24 - 1] = packed_lab_d[puVar22 + 0x12c0]
                            puVar22 = puVar22 + 1
                            puStack_88 = puStack_88 - 1
                            if not (0 < puStack_88):
                                break
                # ---- LAB_00430cc5: normalize the working buffer ------
                dVar7 = work_x[0]
                dVar6 = work_x[element_count_mirror.value - 1] - work_x[0]
                bVar5 = 0 < element_count_mirror.value
                if bVar5:
                    pdVar32 = 0
                    puVar24 = element_count_mirror.value
                    while True:             # do-while (0 < puVar24)
                        puVar24 = puVar24 - 1
                        work_x[pdVar32] = (work_x[pdVar32] - dVar7) / dVar6
                        work_y[pdVar32] = work_y[pdVar32] / dVar6
                        work_z[pdVar32] = work_z[pdVar32] / dVar6
                        pdVar32 = pdVar32 + 1
                        if not (0 < puVar24):
                            break
                # ---- 0x430e39-0x430e35: build work_spline (reverse) ---
                iVar21 = 0
                if local_64.hi == 0:
                    puVar33 = 0                      # work_spline cursor
                    puVar22 = element_count_mirror.value - 1  # work_x cursor
                    puVar24 = local_34
                    if bVar2:
                        while True:     # unrolled x4, do-while 3 < cnt
                            iVar21 = iVar21 + 4
                            work_spline[puVar33 + 1] = work_x[puVar22]
                            work_spline[puVar33 + 0x51] = work_y[puVar22]
                            work_spline[puVar33 + 0xa1] = work_z[puVar22]
                            work_spline[puVar33 + 2] = work_x[puVar22 - 1]
                            work_spline[puVar33 + 0x52] = work_y[puVar22 - 1]
                            work_spline[puVar33 + 0xa2] = work_z[puVar22 - 1]
                            work_spline[puVar33 + 3] = work_x[puVar22 - 2]
                            work_spline[puVar33 + 0x53] = work_y[puVar22 - 2]
                            work_spline[puVar33 + 0xa3] = work_z[puVar22 - 2]
                            work_spline[puVar33 + 4] = work_x[puVar22 - 3]
                            work_spline[puVar33 + 0x54] = work_y[puVar22 - 3]
                            work_spline[puVar33 + 0xa4] = work_z[puVar22 - 3]
                            puVar33 = puVar33 + 4
                            puVar22 = puVar22 - 4
                            puVar24 = puVar24 - 4
                            if not (3 < puVar24):
                                break
                        if puVar24 >= 1:
                            while True:     # tail
                                iVar21 = iVar21 + 1
                                work_spline[puVar33 + 1] = work_x[puVar22]
                                work_spline[puVar33 + 0x51] = work_y[puVar22]
                                work_spline[puVar33 + 0xa1] = work_z[puVar22]
                                puVar33 = puVar33 + 1
                                puVar22 = puVar22 - 1
                                puVar24 = puVar24 - 1
                                if not (0 < puVar24):
                                    break
                    else:
                        while True:         # tail only
                            iVar21 = iVar21 + 1
                            work_spline[puVar33 + 1] = work_x[puVar22]
                            work_spline[puVar33 + 0x51] = work_y[puVar22]
                            work_spline[puVar33 + 0xa1] = work_z[puVar22]
                            puVar33 = puVar33 + 1
                            puVar22 = puVar22 - 1
                            puVar24 = puVar24 - 1
                            if not (0 < puVar24):
                                break
                # ---- LAB_00430e35: fill work_spline (forward) --------
                if 0 < local_44:
                    puVar24e = iVar21                # work_spline cursor
                    puVar22 = 0                      # work_x cursor
                    puVar33 = local_44
                    if bVar3:
                        while True:     # unrolled x4, do-while 3 < cnt
                            work_spline[puVar24e + 1] = work_x[puVar22]
                            work_spline[puVar24e + 0x51] = work_y[puVar22]
                            work_spline[puVar24e + 0xa1] = work_z[puVar22]
                            work_spline[puVar24e + 2] = work_x[puVar22 + 1]
                            work_spline[puVar24e + 0x52] = work_y[puVar22 + 1]
                            work_spline[puVar24e + 0xa2] = work_z[puVar22 + 1]
                            work_spline[puVar24e + 3] = work_x[puVar22 + 2]
                            work_spline[puVar24e + 0x53] = work_y[puVar22 + 2]
                            work_spline[puVar24e + 0xa3] = work_z[puVar22 + 2]
                            work_spline[puVar24e + 4] = work_x[puVar22 + 3]
                            work_spline[puVar24e + 0x54] = work_y[puVar22 + 3]
                            work_spline[puVar24e + 0xa4] = work_z[puVar22 + 3]
                            puVar24e = puVar24e + 4
                            puVar22 = puVar22 + 4
                            puVar33 = puVar33 - 4
                            if not (3 < puVar33):
                                break
                        if puVar33 >= 1:
                            while True:     # tail
                                work_spline[puVar24e + 1] = work_x[puVar22]
                                work_spline[puVar24e + 0x51] = work_y[puVar22]
                                work_spline[puVar24e + 0xa1] = work_z[puVar22]
                                puVar24e = puVar24e + 1
                                puVar22 = puVar22 + 1
                                puVar33 = puVar33 - 1
                                if not (0 < puVar33):
                                    break
                    else:
                        while True:         # tail only
                            work_spline[puVar24e + 1] = work_x[puVar22]
                            work_spline[puVar24e + 0x51] = work_y[puVar22]
                            work_spline[puVar24e + 0xa1] = work_z[puVar22]
                            puVar24e = puVar24e + 1
                            puVar22 = puVar22 + 1
                            puVar33 = puVar33 - 1
                            if not (0 < puVar33):
                                break

                # ---- LAB_00430f12: stage work_spline -> rotated_point_scratch --
                if bVar5:
                    puVar19 = 0                      # rotated_point_scratch cursor
                    puVar27 = 0
                    puVar24 = element_count_mirror.value
                    puVar22 = 1                      # work_spline cursor
                    puVar28 = 1
                    if 3 < element_count_mirror.value:
                        while True:     # unrolled x4, do-while 3 < cnt
                            puVar24 = puVar24 - 4
                            rotated_point_scratch[puVar27] = work_spline[puVar28]
                            puVar22n = puVar28 + 4
                            rotated_point_scratch[puVar27 + 0x78] = work_spline[puVar28 + 0x50]
                            rotated_point_scratch[puVar27 + 1] = work_spline[puVar28 + 1]
                            rotated_point_scratch[puVar27 + 0x79] = work_spline[puVar28 + 0x51]
                            rotated_point_scratch[puVar27 + 2] = work_spline[puVar28 + 2]
                            rotated_point_scratch[puVar27 + 0x7a] = work_spline[puVar28 + 0x52]
                            rotated_point_scratch[puVar27 + 3] = work_spline[puVar28 + 3]
                            rotated_point_scratch[puVar27 + 0x7b] = work_spline[puVar28 + 0x53]
                            puVar19 = puVar27 + 4
                            puVar27 = puVar19
                            puVar28 = puVar22n
                            if not (3 < puVar24):
                                break
                        if puVar24 >= 1:
                            while True:     # tail
                                puVar24 = puVar24 - 1
                                rotated_point_scratch[puVar19] = work_spline[puVar22]
                                rotated_point_scratch[puVar19 + 0x78] = work_spline[puVar22 + 0x50]
                                puVar19 = puVar19 + 1
                                puVar22 = puVar22 + 1
                                if not (0 < puVar24):
                                    break
                    else:
                        while True:         # tail only
                            puVar24 = puVar24 - 1
                            rotated_point_scratch[puVar19] = work_spline[puVar22]
                            rotated_point_scratch[puVar19 + 0x78] = work_spline[puVar22 + 0x50]
                            puVar19 = puVar19 + 1
                            puVar22 = puVar22 + 1
                            if not (0 < puVar24):
                                break
                # ---- LAB_00430fa4: FUN_0044191b call 1 -----------------
                FUN_0044191b(_Cell32(local_10),
                             _Cell32(local_4c.hi),
                             _Cell32(local_54.hi), local_54)
                if local_64.lo == 0:      # (int)local_64 — lo dword
                    # copy 0x65ae08 (= rotated_point_scratch[0x78+k]) -> stage_output,
                    # count = local_4c.lo (= 2*d8-1)
                    puVar22 = 0
                    puVar19 = 0
                    puVar27 = 0
                    puVar28 = 0
                    iVar21 = local_4c.lo
                    if bVar4:
                        while True:     # unrolled x4, do-while 3 < cnt
                            iVar21 = iVar21 - 4
                            stage_output[puVar27] = rotated_point_scratch[0x78 + puVar28]
                            puVar22n = puVar28 + 4
                            stage_output[puVar27 + 1] = rotated_point_scratch[0x78 + puVar28 + 1]
                            stage_output[puVar27 + 2] = rotated_point_scratch[0x78 + puVar28 + 2]
                            stage_output[puVar27 + 3] = rotated_point_scratch[0x78 + puVar28 + 3]
                            puVar19 = puVar27 + 4
                            puVar27 = puVar19
                            puVar28 = puVar22n
                            if not (3 < iVar21):
                                break
                        if iVar21 >= 1:
                            while True:     # tail
                                uVar1 = rotated_point_scratch[0x78 + puVar22]
                                iVar21 = iVar21 - 1
                                puVar22 = puVar22 + 1
                                stage_output[puVar19] = uVar1
                                puVar19 = puVar19 + 1
                                if not (0 < iVar21):
                                    break
                    else:
                        while True:         # tail only
                            uVar1 = rotated_point_scratch[0x78 + puVar22]
                            iVar21 = iVar21 - 1
                            puVar22 = puVar22 + 1
                            stage_output[puVar19] = uVar1
                            puVar19 = puVar19 + 1
                            if not (0 < iVar21):
                                break
                # ---- LAB_00431010: stage work_spline -> rotated_point_scratch
                # [0xa0] plane ----
                if bVar5:
                    puVar24 = element_count_mirror.value
                    puVar22 = 1
                    puVar27 = 1
                    puVar19 = 0
                    puVar28 = 0
                    if 3 < element_count_mirror.value:
                        while True:     # unrolled x4, do-while 3 < cnt
                            puVar24 = puVar24 - 4
                            rotated_point_scratch[puVar28] = work_spline[puVar27]
                            puVar22n = puVar27 + 4
                            rotated_point_scratch[puVar28 + 0x78] = work_spline[puVar27 + 0xa0]
                            rotated_point_scratch[puVar28 + 1] = work_spline[puVar27 + 1]
                            rotated_point_scratch[puVar28 + 0x79] = work_spline[puVar27 + 0xa1]
                            rotated_point_scratch[puVar28 + 2] = work_spline[puVar27 + 2]
                            rotated_point_scratch[puVar28 + 0x7a] = work_spline[puVar27 + 0xa2]
                            rotated_point_scratch[puVar28 + 3] = work_spline[puVar27 + 3]
                            rotated_point_scratch[puVar28 + 0x7b] = work_spline[puVar27 + 0xa3]
                            puVar19 = puVar28 + 4
                            puVar27 = puVar22n
                            puVar28 = puVar19
                            if not (3 < puVar24):
                                break
                        if puVar24 >= 1:
                            while True:     # tail
                                puVar24 = puVar24 - 1
                                rotated_point_scratch[puVar19] = work_spline[puVar22]
                                rotated_point_scratch[puVar19 + 0x78] = work_spline[puVar22 + 0xa0]
                                puVar19 = puVar19 + 1
                                puVar22 = puVar22 + 1
                                if not (0 < puVar24):
                                    break
                    else:
                        while True:         # tail only
                            puVar24 = puVar24 - 1
                            rotated_point_scratch[puVar19] = work_spline[puVar22]
                            rotated_point_scratch[puVar19 + 0x78] = work_spline[puVar22 + 0xa0]
                            puVar19 = puVar19 + 1
                            puVar22 = puVar22 + 1
                            if not (0 < puVar24):
                                break
                # ---- LAB_004310a2: FUN_0044191b call 2 -----------------
                fVar36 = FUN_0044191b(_Cell32(local_10),
                                      _Cell32(local_4c.hi),
                                      _Cell32(local_54.hi), local_54)
                if local_64.lo == 0:
                    # copy rotated_point_scratch -> work_spline ([0xa0] plane), count
                    # = local_4c.lo
                    puVar19 = 1
                    puVar27 = 1
                    puVar22 = 0
                    puVar28 = 0
                    iVar21 = local_4c.lo
                    if bVar4:
                        while True:     # unrolled x4, do-while 3 < cnt
                            iVar21 = iVar21 - 4
                            work_spline[puVar27] = rotated_point_scratch[puVar28]
                            puVar22n = puVar28 + 4
                            work_spline[puVar27 + 0xa0] = rotated_point_scratch[puVar28 + 0x78]
                            work_spline[puVar27 + 1] = rotated_point_scratch[puVar28 + 1]
                            work_spline[puVar27 + 0xa1] = rotated_point_scratch[puVar28 + 0x79]
                            work_spline[puVar27 + 2] = rotated_point_scratch[puVar28 + 2]
                            work_spline[puVar27 + 0xa2] = rotated_point_scratch[puVar28 + 0x7a]
                            work_spline[puVar27 + 3] = rotated_point_scratch[puVar28 + 3]
                            work_spline[puVar27 + 0xa3] = rotated_point_scratch[puVar28 + 0x7b]
                            puVar19 = puVar27 + 4
                            puVar27 = puVar19
                            puVar28 = puVar22n
                            if not (3 < iVar21):
                                break
                        if iVar21 >= 1:
                            while True:     # tail
                                iVar21 = iVar21 - 1
                                work_spline[puVar19] = rotated_point_scratch[puVar22]
                                work_spline[puVar19 + 0xa0] = rotated_point_scratch[puVar22 + 0x78]
                                puVar19 = puVar19 + 1
                                puVar22 = puVar22 + 1
                                if not (0 < iVar21):
                                    break
                    else:
                        while True:         # tail only
                            iVar21 = iVar21 - 1
                            work_spline[puVar19] = rotated_point_scratch[puVar22]
                            work_spline[puVar19 + 0xa0] = rotated_point_scratch[puVar22 + 0x78]
                            puVar19 = puVar19 + 1
                            puVar22 = puVar22 + 1
                            if not (0 < iVar21):
                                break
                # ---- LAB_0043114e: scale-back into work_x --------------
                if local_64.lo == 0:
                    iVar21 = local_4c.lo
                    pdVar32 = 0
                    pdVar30 = 0
                    if bVar4:
                        while True:     # unrolled x4, do-while 3 < cnt
                            iVar21 = iVar21 - 4
                            # work_spline[1+k-0xf0] aliases work_x[k]
                            work_x[pdVar30] = dVar6 * work_spline[1 + pdVar30] + dVar7
                            work_y[pdVar30] = dVar6 * work_spline[1 + pdVar30 + 0x50]
                            work_z[pdVar30] = dVar6 * work_spline[1 + pdVar30 + 0xa0]
                            work_x[pdVar30 + 1] = dVar6 * work_spline[1 + pdVar30 + 1] + dVar7
                            work_y[pdVar30 + 1] = dVar6 * work_spline[1 + pdVar30 + 0x51]
                            work_z[pdVar30 + 1] = dVar6 * work_spline[1 + pdVar30 + 0xa1]
                            work_x[pdVar30 + 2] = dVar6 * work_spline[1 + pdVar30 + 2] + dVar7
                            work_y[pdVar30 + 2] = dVar6 * work_spline[1 + pdVar30 + 0x52]
                            work_z[pdVar30 + 2] = dVar6 * work_spline[1 + pdVar30 + 0xa2]
                            work_x[pdVar30 + 3] = dVar6 * work_spline[1 + pdVar30 + 3] + dVar7
                            work_y[pdVar30 + 3] = dVar6 * work_spline[1 + pdVar30 + 0x53]
                            work_z[pdVar30 + 3] = dVar6 * work_spline[1 + pdVar30 + 0xa3]
                            pdVar32 = pdVar30 + 4
                            pdVar30 = pdVar32
                            if not (3 < iVar21):
                                break
                        if iVar21 >= 1:
                            while True:     # tail
                                iVar21 = iVar21 - 1
                                work_x[pdVar32] = dVar6 * work_spline[1 + pdVar32] + dVar7
                                work_y[pdVar32] = dVar6 * work_spline[1 + pdVar32 + 0x50]
                                work_z[pdVar32] = dVar6 * work_spline[1 + pdVar32 + 0xa0]
                                pdVar32 = pdVar32 + 1
                                if not (0 < iVar21):
                                    break
                    else:
                        while True:         # tail only
                            iVar21 = iVar21 - 1
                            work_x[pdVar32] = dVar6 * work_spline[1 + pdVar32] + dVar7
                            work_y[pdVar32] = dVar6 * work_spline[1 + pdVar32 + 0x50]
                            work_z[pdVar32] = dVar6 * work_spline[1 + pdVar32 + 0xa0]
                            pdVar32 = pdVar32 + 1
                            if not (0 < iVar21):
                                break
                # ---- 0x4312a2-0x4314ec: emit (pass 1, forward) --------
                if bVar34:
                    puStack_88 = _i32(local_38 + local_40 * -2)
                    puVar22 = local_10           # work_x cursor (+1 view:
                    # (&0x6536f8 + local_10*8) = work_x[local_10-1])
                    w = local_10 - 1
                    puVar24 = local_38           # emit_region base-1 cursor
                    puVar33 = local_40
                    puVar31 = local_10
                    while True:             # do-while (0 < puVar33)
                        emit_region[0x238 + puVar24 + 1] = work_x[w]
                        local_38 = _i32(local_38 + 1)
                        puStack_88 = _i32(puStack_88 + 1)
                        emit_region[0x238 + puVar24 + 0x4b1] = work_x[w + 1]
                        element_count_mirror.value = puVar31 + 1
                        emit_region[0x238 + puVar24 + 0x961] = work_x[w + 0x50]
                        emit_region[0x238 + puVar24 + 0xe11] = work_x[w + 0x51]
                        emit_region[0x238 + puVar24 + 0x12c1] = work_x[w + 0xa0]
                        emit_region[0x238 + puVar24 + 0x1771] = work_x[w + 0xa1]
                        puVar24 = puVar24 + 1
                        if local_5c.lo != 1:
                            emit_region[puStack_88] = work_x[w]
                            emit_region[puStack_88 + 0x4b0] = work_x[w + 1]
                            emit_region[puStack_88 + 0x960] = work_x[w + 0x50]
                            emit_region[puStack_88 + 0xe10] = work_x[w + 0x51]
                            emit_region[puStack_88 + 0x12c0] = work_x[w + 0xa0]
                            emit_region[puStack_88 + 0x1770] = work_x[w + 0xa1]
                        puVar31 = puVar31 + 1
                        puVar22 = puVar22 + 1
                        w = w + 1
                        puVar33 = puVar33 - 1
                        if not (0 < puVar33):
                            break
                # ---- 0x4314f2-0x4316a6: emit (pass 2, reverse) --------
                if bVar34:
                    puStack_88 = _i32(local_38 + local_40 * -2)
                    w = local_10 - 1
                    puVar24 = local_38
                    puVar31 = local_10           # loop counter (d8)
                    puVar33c = _i32(local_10 - 1)
                    while True:             # do-while (0 < puVar31)
                        puVar33c = puVar33c - 1
                        emit_region[0x238 + puVar24 + 1] = work_x[w]
                        local_38 = _i32(local_38 + 1)
                        puStack_88 = _i32(puStack_88 + 1)
                        emit_region[0x238 + puVar24 + 0x4b1] = work_x[w - 1]
                        element_count_mirror.value = puVar33c
                        emit_region[0x238 + puVar24 + 0x961] = work_x[w + 0x50]
                        emit_region[0x238 + puVar24 + 0xe11] = work_x[w + 0x4f]
                        emit_region[0x238 + puVar24 + 0x12c1] = work_x[w + 0xa0]
                        emit_region[0x238 + puVar24 + 0x1771] = work_x[w + 0x9f]
                        puVar24 = puVar24 + 1
                        if local_5c.lo != 1:
                            emit_region[puStack_88] = work_x[w]
                            emit_region[puStack_88 + 0x4b0] = work_x[w - 1]
                            emit_region[puStack_88 + 0x960] = work_x[w + 0x50]
                            emit_region[puStack_88 + 0xe10] = work_x[w + 0x4f]
                            emit_region[puStack_88 + 0x12c0] = work_x[w + 0xa0]
                            emit_region[puStack_88 + 0x1770] = work_x[w + 0x9f]
                        w = w - 1
                        puVar31 = puVar31 - 1
                        if not (0 < puVar31):
                            break
                # ---- loop tail -----------------------------------------
                local_5c.lo = _i32(local_5c.lo + 1)
                local_6c = _i32(local_6c + puVar26 * 2)
                iStack_70 = _i32(iStack_70 + iVar29)
                local_5c.hi = _i32(local_5c.hi - 1)
                if not (0 < local_5c.hi):
                    break

        # ==================================================================
        # 0x4316ab: SECTION 4 — final panel.  Runs inside the same d8/d4
        # gate, after the section-3 loop.
        # ==================================================================
        iVar21 = _i32(_i32(local_3c.value * 2 + -2) * local_34)
        work_x[0] = assembled_records[iVar21]
        work_y[0] = record_family_05[iVar21]
        work_z[0] = record_family_09[iVar21]
        if local_64.hi == 0:              # iff local_34 >= 1
            puVar22 = iVar21                 # record_family_03 cursor
            puVar27 = 0                      # work_x cursor
            local_3c.value = local_44        # local_3c = local_44 (running)
            puVar19 = _i32(local_34 + iVar21)
            puVar26 = local_34
            while True:                      # do-while (0 < puVar26)
                work_x[puVar27 + 1] = record_family_03[puVar22]
                local_3c.value = _i32(local_3c.value + 1)
                work_x[puVar27 + 0x51] = record_family_03[puVar22 + 0x960]
                puVar28 = puVar22 + 0x12c0
                puVar22 = puVar22 + 1
                element_count_mirror.value = local_3c.value
                work_x[puVar27 + 0xa1] = record_family_03[puVar28]
                puVar27 = puVar27 + 1
                work_y[local_3c.value - 1] = record_family_03[puVar19]
                work_z[local_3c.value - 1] = record_family_03[puVar19 + 0x960]
                puVar28 = puVar19 + 0x12c0
                puVar19 = puVar19 + 1
                puVar26 = puVar26 - 1
                work_z[local_3c.value - 1] = record_family_03[puVar28]
                if not (0 < puVar26):
                    break
        # ---- 0x43173a-0x431759: normalize ------------------------------
        dVar6 = work_x[0]
        local_5c.set_double(work_x[element_count_mirror.value - 1] - work_x[0])
        bVar2 = 0 < element_count_mirror.value
        if bVar2:
            pdVar32 = 0
            puVar26 = element_count_mirror.value
            while True:                      # do-while (0 < puVar26)
                puVar26 = puVar26 - 1
                work_x[pdVar32] = (work_x[pdVar32] - dVar6) / local_5c.as_double()
                work_y[pdVar32] = work_y[pdVar32] / local_5c.as_double()
                work_z[pdVar32] = work_z[pdVar32] / local_5c.as_double()
                pdVar32 = pdVar32 + 1
                if not (0 < puVar26):
                    break
        # ---- 0x43175c-0x4316b9: build work_spline (reverse) ------------
        iVar21 = 0
        if local_64.hi == 0:
            puVar24 = 0                      # work_spline cursor
            puVar22 = element_count_mirror.value - 1  # work_x cursor
            puVar26 = local_34
            if 3 < local_34:
                while True:                  # unrolled x4, do-while 3 < cnt
                    iVar21 = iVar21 + 4
                    work_spline[puVar24 + 1] = work_x[puVar22]
                    work_spline[puVar24 + 0x51] = work_y[puVar22]
                    work_spline[puVar24 + 0xa1] = work_z[puVar22]
                    work_spline[puVar24 + 2] = work_x[puVar22 - 1]
                    work_spline[puVar24 + 0x52] = work_y[puVar22 - 1]
                    work_spline[puVar24 + 0xa2] = work_z[puVar22 - 1]
                    work_spline[puVar24 + 3] = work_x[puVar22 - 2]
                    work_spline[puVar24 + 0x53] = work_y[puVar22 - 2]
                    work_spline[puVar24 + 0xa3] = work_z[puVar22 - 2]
                    work_spline[puVar24 + 4] = work_x[puVar22 - 3]
                    work_spline[puVar24 + 0x54] = work_y[puVar22 - 3]
                    work_spline[puVar24 + 0xa4] = work_z[puVar22 - 3]
                    puVar24 = puVar24 + 4
                    puVar22 = puVar22 - 4
                    puVar26 = puVar26 - 4
                    if not (3 < puVar26):
                        break
                if puVar26 >= 1:
                    while True:              # tail
                        iVar21 = iVar21 + 1
                        work_spline[puVar24 + 1] = work_x[puVar22]
                        work_spline[puVar24 + 0x51] = work_y[puVar22]
                        work_spline[puVar24 + 0xa1] = work_z[puVar22]
                        puVar24 = puVar24 + 1
                        puVar22 = puVar22 - 1
                        puVar26 = puVar26 - 1
                        if not (0 < puVar26):
                            break
            else:
                while True:                  # tail only
                    iVar21 = iVar21 + 1
                    work_spline[puVar24 + 1] = work_x[puVar22]
                    work_spline[puVar24 + 0x51] = work_y[puVar22]
                    work_spline[puVar24 + 0xa1] = work_z[puVar22]
                    puVar24 = puVar24 + 1
                    puVar22 = puVar22 - 1
                    puVar26 = puVar26 - 1
                    if not (0 < puVar26):
                        break
        # ---- LAB_004316b9: fill work_spline (forward) ------------------
        if 0 < local_44:
            puVar26e = iVar21                # work_spline cursor
            puVar22 = 0                      # work_x cursor
            puVar24 = local_44
            if 3 < local_44:
                while True:                  # unrolled x4, do-while 3 < cnt
                    work_spline[puVar26e + 1] = work_x[puVar22]
                    work_spline[puVar26e + 0x51] = work_y[puVar22]
                    work_spline[puVar26e + 0xa1] = work_z[puVar22]
                    work_spline[puVar26e + 2] = work_x[puVar22 + 1]
                    work_spline[puVar26e + 0x52] = work_y[puVar22 + 1]
                    work_spline[puVar26e + 0xa2] = work_z[puVar22 + 1]
                    work_spline[puVar26e + 3] = work_x[puVar22 + 2]
                    work_spline[puVar26e + 0x53] = work_y[puVar22 + 2]
                    work_spline[puVar26e + 0xa3] = work_z[puVar22 + 2]
                    work_spline[puVar26e + 4] = work_x[puVar22 + 3]
                    work_spline[puVar26e + 0x54] = work_y[puVar22 + 3]
                    work_spline[puVar26e + 0xa4] = work_z[puVar22 + 3]
                    puVar26e = puVar26e + 4
                    puVar22 = puVar22 + 4
                    puVar24 = puVar24 - 4
                    if not (3 < puVar24):
                        break
                if puVar24 >= 1:
                    while True:              # tail
                        work_spline[puVar26e + 1] = work_x[puVar22]
                        work_spline[puVar26e + 0x51] = work_y[puVar22]
                        work_spline[puVar26e + 0xa1] = work_z[puVar22]
                        puVar26e = puVar26e + 1
                        puVar22 = puVar22 + 1
                        puVar24 = puVar24 - 1
                        if not (0 < puVar24):
                            break
            else:
                while True:                  # tail only
                    work_spline[puVar26e + 1] = work_x[puVar22]
                    work_spline[puVar26e + 0x51] = work_y[puVar22]
                    work_spline[puVar26e + 0xa1] = work_z[puVar22]
                    puVar26e = puVar26e + 1
                    puVar22 = puVar22 + 1
                    puVar24 = puVar24 - 1
                    if not (0 < puVar24):
                        break
        # ---- LAB_00431795: stage work_spline -> rotated_point_scratch ----------
        if bVar2:
            puVar19 = 0
            puVar27 = 0
            puVar26 = element_count_mirror.value
            puVar22 = 1
            puVar28 = 1
            if 3 < element_count_mirror.value:
                while True:                  # unrolled x4, do-while 3 < cnt
                    puVar26 = puVar26 - 4
                    rotated_point_scratch[puVar27] = work_spline[puVar28]
                    puVar22n = puVar28 + 4
                    rotated_point_scratch[puVar27 + 0x78] = work_spline[puVar28 + 0x50]
                    rotated_point_scratch[puVar27 + 1] = work_spline[puVar28 + 1]
                    rotated_point_scratch[puVar27 + 0x79] = work_spline[puVar28 + 0x51]
                    rotated_point_scratch[puVar27 + 2] = work_spline[puVar28 + 2]
                    rotated_point_scratch[puVar27 + 0x7a] = work_spline[puVar28 + 0x52]
                    rotated_point_scratch[puVar27 + 3] = work_spline[puVar28 + 3]
                    rotated_point_scratch[puVar27 + 0x7b] = work_spline[puVar28 + 0x53]
                    puVar19 = puVar27 + 4
                    puVar27 = puVar19
                    puVar28 = puVar22n
                    if not (3 < puVar26):
                        break
                if puVar26 >= 1:
                    while True:              # tail
                        puVar26 = puVar26 - 1
                        rotated_point_scratch[puVar19] = work_spline[puVar22]
                        rotated_point_scratch[puVar19 + 0x78] = work_spline[puVar22 + 0x50]
                        puVar19 = puVar19 + 1
                        puVar22 = puVar22 + 1
                        if not (0 < puVar26):
                            break
            else:
                while True:                  # tail only
                    puVar26 = puVar26 - 1
                    rotated_point_scratch[puVar19] = work_spline[puVar22]
                    rotated_point_scratch[puVar19 + 0x78] = work_spline[puVar22 + 0x50]
                    puVar19 = puVar19 + 1
                    puVar22 = puVar22 + 1
                    if not (0 < puVar26):
                        break
        # ---- LAB_00431827: FUN_0044191b call 1 --------------------------
        FUN_0044191b(_Cell32(local_10), _Cell32(local_4c.hi),
                     _Cell32(local_54.hi), local_54)
        if local_64.lo == 0:
            puVar22 = 0
            puVar19 = 0
            puVar27 = 0
            puVar28 = 0
            iVar21 = local_4c.lo
            if 3 < local_4c.lo:
                while True:                  # unrolled x4, do-while 3 < cnt
                    iVar21 = iVar21 - 4
                    stage_output[puVar27] = rotated_point_scratch[0x78 + puVar28]
                    puVar22n = puVar28 + 4
                    stage_output[puVar27 + 1] = rotated_point_scratch[0x78 + puVar28 + 1]
                    stage_output[puVar27 + 2] = rotated_point_scratch[0x78 + puVar28 + 2]
                    stage_output[puVar27 + 3] = rotated_point_scratch[0x78 + puVar28 + 3]
                    puVar19 = puVar27 + 4
                    puVar27 = puVar19
                    puVar28 = puVar22n
                    if not (3 < iVar21):
                        break
                if iVar21 >= 1:
                    while True:              # tail
                        uVar1 = rotated_point_scratch[0x78 + puVar22]
                        iVar21 = iVar21 - 1
                        puVar22 = puVar22 + 1
                        stage_output[puVar19] = uVar1
                        puVar19 = puVar19 + 1
                        if not (0 < iVar21):
                            break
            else:
                while True:                  # tail only
                    uVar1 = rotated_point_scratch[0x78 + puVar22]
                    iVar21 = iVar21 - 1
                    puVar22 = puVar22 + 1
                    stage_output[puVar19] = uVar1
                    puVar19 = puVar19 + 1
                    if not (0 < iVar21):
                        break
        # ---- LAB_00431892: stage work_spline -> rotated_point_scratch [0xa0] ----
        if bVar2:
            puVar26 = element_count_mirror.value
            puVar19 = 0
            puVar27 = 1
            puVar22 = 1
            puVar28 = 0
            if 3 < element_count_mirror.value:
                while True:                  # unrolled x4, do-while 3 < cnt
                    puVar26 = puVar26 - 4
                    rotated_point_scratch[puVar28] = work_spline[puVar27]
                    puVar22n = puVar27 + 4
                    rotated_point_scratch[puVar28 + 0x78] = work_spline[puVar27 + 0xa0]
                    rotated_point_scratch[puVar28 + 1] = work_spline[puVar27 + 1]
                    rotated_point_scratch[puVar28 + 0x79] = work_spline[puVar27 + 0xa1]
                    rotated_point_scratch[puVar28 + 2] = work_spline[puVar27 + 2]
                    rotated_point_scratch[puVar28 + 0x7a] = work_spline[puVar27 + 0xa2]
                    rotated_point_scratch[puVar28 + 3] = work_spline[puVar27 + 3]
                    rotated_point_scratch[puVar28 + 0x7b] = work_spline[puVar27 + 0xa3]
                    puVar19 = puVar28 + 4
                    puVar27 = puVar22n
                    puVar28 = puVar19
                    if not (3 < puVar26):
                        break
                if puVar26 >= 1:
                    while True:              # tail
                        puVar26 = puVar26 - 1
                        rotated_point_scratch[puVar19] = work_spline[puVar22]
                        rotated_point_scratch[puVar19 + 0x78] = work_spline[puVar22 + 0xa0]
                        puVar19 = puVar19 + 1
                        puVar22 = puVar22 + 1
                        if not (0 < puVar26):
                            break
            else:
                while True:                  # tail only
                    puVar26 = puVar26 - 1
                    rotated_point_scratch[puVar19] = work_spline[puVar22]
                    rotated_point_scratch[puVar19 + 0x78] = work_spline[puVar22 + 0xa0]
                    puVar19 = puVar19 + 1
                    puVar22 = puVar22 + 1
                    if not (0 < puVar26):
                        break
        # ---- LAB_0043192a: FUN_0044191b call 2 --------------------------
        fVar35 = FUN_0044191b(_Cell32(local_10), _Cell32(local_4c.hi),
                              _Cell32(local_54.hi), local_54)
        if local_64.lo == 0:
            puVar19 = 1
            puVar27 = 1
            puVar22 = 0
            puVar28 = 0
            iVar21 = local_4c.lo
            if 3 < local_4c.lo:
                while True:                  # unrolled x4, do-while 3 < cnt
                    iVar21 = iVar21 - 4
                    work_spline[puVar27] = rotated_point_scratch[puVar28]
                    puVar22n = puVar28 + 4
                    work_spline[puVar27 + 0xa0] = rotated_point_scratch[puVar28 + 0x78]
                    work_spline[puVar27 + 1] = rotated_point_scratch[puVar28 + 1]
                    work_spline[puVar27 + 0xa1] = rotated_point_scratch[puVar28 + 0x79]
                    work_spline[puVar27 + 2] = rotated_point_scratch[puVar28 + 2]
                    work_spline[puVar27 + 0xa2] = rotated_point_scratch[puVar28 + 0x7a]
                    work_spline[puVar27 + 3] = rotated_point_scratch[puVar28 + 3]
                    work_spline[puVar27 + 0xa3] = rotated_point_scratch[puVar28 + 0x7b]
                    puVar19 = puVar27 + 4
                    puVar27 = puVar19
                    puVar28 = puVar22n
                    if not (3 < iVar21):
                        break
                if iVar21 >= 1:
                    while True:              # tail
                        iVar21 = iVar21 - 1
                        work_spline[puVar19] = rotated_point_scratch[puVar22]
                        work_spline[puVar19 + 0xa0] = rotated_point_scratch[puVar22 + 0x78]
                        puVar19 = puVar19 + 1
                        puVar22 = puVar22 + 1
                        if not (0 < iVar21):
                            break
            else:
                while True:                  # tail only
                    iVar21 = iVar21 - 1
                    work_spline[puVar19] = rotated_point_scratch[puVar22]
                    work_spline[puVar19 + 0xa0] = rotated_point_scratch[puVar22 + 0x78]
                    puVar19 = puVar19 + 1
                    puVar22 = puVar22 + 1
                    if not (0 < iVar21):
                        break

        # ---- LAB_004319d5: scale-back into work_x ----------------------
        if local_64.lo == 0:
            iVar21 = local_4c.lo
            pdVar32 = 0
            pdVar30 = 0
            if 3 < local_4c.lo:
                while True:                  # unrolled x4, do-while 3 < cnt
                    iVar21 = iVar21 - 4
                    work_x[pdVar30] = local_5c.as_double() * work_spline[1 + pdVar30] + dVar6
                    work_y[pdVar30] = local_5c.as_double() * work_spline[1 + pdVar30 + 0x50]
                    work_z[pdVar30] = local_5c.as_double() * work_spline[1 + pdVar30 + 0xa0]
                    work_x[pdVar30 + 1] = local_5c.as_double() * work_spline[1 + pdVar30 + 1] + dVar6
                    work_y[pdVar30 + 1] = local_5c.as_double() * work_spline[1 + pdVar30 + 0x51]
                    work_z[pdVar30 + 1] = local_5c.as_double() * work_spline[1 + pdVar30 + 0xa1]
                    work_x[pdVar30 + 2] = local_5c.as_double() * work_spline[1 + pdVar30 + 2] + dVar6
                    work_y[pdVar30 + 2] = local_5c.as_double() * work_spline[1 + pdVar30 + 0x52]
                    work_z[pdVar30 + 2] = local_5c.as_double() * work_spline[1 + pdVar30 + 0xa2]
                    work_x[pdVar30 + 3] = local_5c.as_double() * work_spline[1 + pdVar30 + 3] + dVar6
                    work_y[pdVar30 + 3] = local_5c.as_double() * work_spline[1 + pdVar30 + 0x53]
                    work_z[pdVar30 + 3] = local_5c.as_double() * work_spline[1 + pdVar30 + 0xa3]
                    pdVar32 = pdVar30 + 4
                    pdVar30 = pdVar32
                    if not (3 < iVar21):
                        break
                if iVar21 >= 1:
                    while True:              # tail
                        iVar21 = iVar21 - 1
                        work_x[pdVar32] = local_5c.as_double() * work_spline[1 + pdVar32] + dVar6
                        work_y[pdVar32] = local_5c.as_double() * work_spline[1 + pdVar32 + 0x50]
                        work_z[pdVar32] = local_5c.as_double() * work_spline[1 + pdVar32 + 0xa0]
                        pdVar32 = pdVar32 + 1
                        if not (0 < iVar21):
                            break
            else:
                while True:                  # tail only
                    iVar21 = iVar21 - 1
                    work_x[pdVar32] = local_5c.as_double() * work_spline[1 + pdVar32] + dVar6
                    work_y[pdVar32] = local_5c.as_double() * work_spline[1 + pdVar32 + 0x50]
                    work_z[pdVar32] = local_5c.as_double() * work_spline[1 + pdVar32 + 0xa0]
                    pdVar32 = pdVar32 + 1
                    if not (0 < iVar21):
                        break
        # ---- LAB_00431aec: emit pass A (forward, unrolled x4) ----------
        local_c = _i32(local_38 + local_40 * -2)
        if bVar34:
            w = local_10 - 1                 # work_x cursor (0x6536f8 view)
            puVar26 = local_c                # emit_region cursor
            puVar24 = local_10               # 0x6034e8 mirror
            puVar33 = local_40               # loop count
            if 3 < local_40:
                while True:                  # unrolled x4, do-while 3 < cnt
                    emit_region[puVar26 + 1] = work_x[w]
                    local_c = _i32(local_c + 4)
                    element_count_mirror.value = puVar24 + 4
                    emit_region[puVar26 + 0x4b1] = work_x[w + 1]
                    emit_region[puVar26 + 0x961] = work_x[w + 0x50]
                    emit_region[puVar26 + 0xe11] = work_x[w + 0x51]
                    emit_region[puVar26 + 0x12c1] = work_x[w + 0xa0]
                    emit_region[puVar26 + 0x1771] = work_x[w + 0xa1]
                    emit_region[puVar26 + 2] = work_x[w + 1]
                    emit_region[puVar26 + 0x4b2] = work_x[w + 2]
                    emit_region[puVar26 + 0x962] = work_x[w + 0x51]
                    emit_region[puVar26 + 0xe12] = work_x[w + 0x52]
                    emit_region[puVar26 + 0x12c2] = work_x[w + 0xa1]
                    emit_region[puVar26 + 0x1772] = work_x[w + 0xa2]
                    emit_region[puVar26 + 3] = work_x[w + 2]
                    emit_region[puVar26 + 0x4b3] = work_x[w + 3]
                    emit_region[puVar26 + 0x963] = work_x[w + 0x52]
                    emit_region[puVar26 + 0xe13] = work_x[w + 0x53]
                    emit_region[puVar26 + 0x12c3] = work_x[w + 0xa2]
                    emit_region[puVar26 + 0x1773] = work_x[w + 0xa3]
                    emit_region[puVar26 + 4] = work_x[w + 3]
                    emit_region[puVar26 + 0x4b4] = work_x[w + 4]
                    emit_region[puVar26 + 0x964] = work_x[w + 0x53]
                    emit_region[puVar26 + 0xe14] = work_x[w + 0x54]
                    emit_region[puVar26 + 0x12c4] = work_x[w + 0xa3]
                    emit_region[puVar26 + 0x1774] = work_x[w + 0xa4]
                    puVar26 = puVar26 + 4
                    puVar24 = puVar24 + 4
                    w = w + 4
                    puVar33 = puVar33 - 4
                    if not (3 < puVar33):
                        break
                if puVar33 >= 1:
                    while True:              # tail
                        emit_region[puVar26 + 1] = work_x[w]
                        local_c = _i32(local_c + 1)
                        emit_region[puVar26 + 0x4b1] = work_x[w + 1]
                        element_count_mirror.value = puVar24 + 1
                        emit_region[puVar26 + 0x961] = work_x[w + 0x50]
                        emit_region[puVar26 + 0xe11] = work_x[w + 0x51]
                        emit_region[puVar26 + 0x12c1] = work_x[w + 0xa0]
                        emit_region[puVar26 + 0x1771] = work_x[w + 0xa1]
                        puVar26 = puVar26 + 1
                        puVar24 = puVar24 + 1
                        w = w + 1
                        puVar33 = puVar33 - 1
                        if not (0 < puVar33):
                            break
            else:
                while True:                  # tail only
                    emit_region[puVar26 + 1] = work_x[w]
                    local_c = _i32(local_c + 1)
                    emit_region[puVar26 + 0x4b1] = work_x[w + 1]
                    element_count_mirror.value = puVar24 + 1
                    emit_region[puVar26 + 0x961] = work_x[w + 0x50]
                    emit_region[puVar26 + 0xe11] = work_x[w + 0x51]
                    emit_region[puVar26 + 0x12c1] = work_x[w + 0xa0]
                    emit_region[puVar26 + 0x1771] = work_x[w + 0xa1]
                    puVar26 = puVar26 + 1
                    puVar24 = puVar24 + 1
                    w = w + 1
                    puVar33 = puVar33 - 1
                    if not (0 < puVar33):
                        break
        # ---- LAB_00431cac: emit pass B (reverse) ----------------------
        if bVar34:
            puVar33 = _i32(local_10 - 1)     # 0x6034e8 mirror
            w = local_10 - 1                 # work_x cursor
            puVar26 = local_c                # emit_region cursor
            puVar24 = local_40               # loop count
            if 3 < local_40:
                while True:                  # unrolled x4, do-while 3 < cnt
                    emit_region[puVar26 + 1] = work_x[w]
                    local_c = _i32(local_c + 4)
                    element_count_mirror.value = puVar33 - 3
                    emit_region[puVar26 + 0x4b1] = work_x[w - 1]
                    emit_region[puVar26 + 0x961] = work_x[w + 0x50]
                    emit_region[puVar26 + 0xe11] = work_x[w + 0x4f]
                    emit_region[puVar26 + 0x12c1] = work_x[w + 0xa0]
                    emit_region[puVar26 + 0x1771] = work_x[w + 0x9f]
                    emit_region[puVar26 + 2] = work_x[w - 1]
                    emit_region[puVar26 + 0x4b2] = work_x[w - 2]
                    emit_region[puVar26 + 0x962] = work_x[w + 0x4f]
                    emit_region[puVar26 + 0xe12] = work_x[w + 0x4e]
                    emit_region[puVar26 + 0x12c2] = work_x[w + 0x9f]
                    emit_region[puVar26 + 0x1772] = work_x[w + 0x9e]
                    emit_region[puVar26 + 3] = work_x[w - 2]
                    emit_region[puVar26 + 0x4b3] = work_x[w - 3]
                    emit_region[puVar26 + 0x963] = work_x[w + 0x4e]
                    emit_region[puVar26 + 0xe13] = work_x[w + 0x4d]
                    emit_region[puVar26 + 0x12c3] = work_x[w + 0x9e]
                    emit_region[puVar26 + 0x1773] = work_x[w + 0x9d]
                    emit_region[puVar26 + 4] = work_x[w - 3]
                    emit_region[puVar26 + 0x4b4] = work_x[w - 4]
                    emit_region[puVar26 + 0x964] = work_x[w + 0x4d]
                    emit_region[puVar26 + 0xe14] = work_x[w + 0x4c]
                    emit_region[puVar26 + 0x12c4] = work_x[w + 0x9d]
                    emit_region[puVar26 + 0x1774] = work_x[w + 0x9c]
                    puVar26 = puVar26 + 4
                    puVar33 = puVar33 - 4
                    w = w - 4
                    puVar24 = puVar24 - 4
                    if not (3 < puVar24):
                        break
                if puVar24 >= 1:
                    while True:              # tail
                        element_count_mirror.value = puVar33
                        emit_region[puVar26 + 1] = work_x[w]
                        local_c = _i32(local_c + 1)
                        emit_region[puVar26 + 0x4b1] = work_x[w - 1]
                        emit_region[puVar26 + 0x961] = work_x[w + 0x50]
                        emit_region[puVar26 + 0xe11] = work_x[w + 0x4f]
                        emit_region[puVar26 + 0x12c1] = work_x[w + 0xa0]
                        emit_region[puVar26 + 0x1771] = work_x[w + 0x9f]
                        puVar26 = puVar26 + 1
                        puVar33 = puVar33 - 1
                        w = w - 1
                        puVar24 = puVar24 - 1
                        if not (0 < puVar24):
                            break
            else:
                while True:                  # tail only
                    element_count_mirror.value = puVar33
                    emit_region[puVar26 + 1] = work_x[w]
                    local_c = _i32(local_c + 1)
                    emit_region[puVar26 + 0x4b1] = work_x[w - 1]
                    emit_region[puVar26 + 0x961] = work_x[w + 0x50]
                    emit_region[puVar26 + 0xe11] = work_x[w + 0x4f]
                    emit_region[puVar26 + 0x12c1] = work_x[w + 0xa0]
                    emit_region[puVar26 + 0x1771] = work_x[w + 0x9f]
                    puVar26 = puVar26 + 1
                    puVar33 = puVar33 - 1
                    w = w - 1
                    puVar24 = puVar24 - 1
                    if not (0 < puVar24):
                        break
        # ---- LAB_00431e5b: self-copy at 0x24f8ae0 ----------------------
        if 0 < local_c:
            b = 1                            # emit_region cursor (+1 base)
            puVar26 = local_c
            while True:                      # do-while (0 < puVar26)
                puVar26 = puVar26 - 1
                emit_region[b - 0x1c20] = emit_region[b]
                emit_region[b - 0x12c0] = emit_region[b + 0x960]
                emit_region[b - 0x960] = emit_region[b + 0x12c0]
                emit_region[b - 0x19c8] = emit_region[b + 600]
                emit_region[b - 0x1068] = emit_region[b + 3000]
                emit_region[b - 0x708] = emit_region[b + 0x1518]
                emit_region[b - 6000] = emit_region[b + 0x4b0]
                emit_region[b - 0xe10] = emit_region[b + 0xe10]
                emit_region[b - 0x4b0] = emit_region[b + 6000]
                emit_region[b - 0x1518] = emit_region[b + 0x708]
                emit_region[b - 3000] = emit_region[b + 0x1068]
                emit_region[b - 600] = emit_region[b + 0x19c8]
                b = b + 1
                if not (0 < puVar26):
                    break
        point_row_count.value = spline_param_d8.value

    # ==================================================================
    # 0x431e62: EPILOGUE
    # ==================================================================
    puVar24 = grid_point_count.value
    puVar26 = dispatch_selector.value
    grid_point_count.value = point_row_count.value
    point_row_count.value = puVar24
    c0_flag_table_a[dispatch_selector.value] = C_ONE     # 0x47ab40 = 1.0
    puVar24 = dispatch_selector.value
    bVar34 = debug_report_flag.value != 0
    c0_flag_table_b[puVar26] = C_ONE
    puVar33 = dispatch_selector.value
    c0_flag_table_c[puVar26] = C_ONE
    c0_flag_table_d[puVar24] = C_ZERO                    # dword pair 0x47ab54/50
    c0_flag_table_e[puVar33] = C_ZERO
    c0_flag_table_f[puVar24] = C_ZERO
    if bVar34:
        # Each FUN_004495b0 gets a descriptor pair (lo=8, hi=table element
        # ptr at [c0]); the six 0x66dxxx tables are written directly above.
        local_30[0] = 0
        FUN_00449050(local_30, 0x21, 0x784FF00, T_0047AB60, 0, T_00482FC8)
        local_38 = _i32(0x66D4F8 + dispatch_selector.value * 8)   # (dead slot)
        local_30[0] = 0
        local_3c_pair = _Pair8(lo=8, hi=local_38)
        FUN_004495b0(local_30, T_0047AC00, local_3c_pair)
        local_38 = _i32(0x66D628 + dispatch_selector.value * 8)
        local_3c_pair = _Pair8(lo=8, hi=local_38)
        FUN_004495b0(local_30, T_0047AC00, local_3c_pair)
        local_38 = _i32(0x66D758 + dispatch_selector.value * 8)
        local_3c_pair = _Pair8(lo=8, hi=local_38)
        FUN_004495b0(local_30, T_0047AC00, local_3c_pair)
        local_38 = _i32(0x66D888 + dispatch_selector.value * 8)
        local_3c_pair = _Pair8(lo=8, hi=local_38)
        FUN_004495b0(local_30, T_0047AC00, local_3c_pair)
        local_38 = _i32(0x66D9B8 + dispatch_selector.value * 8)
        local_3c_pair = _Pair8(lo=8, hi=local_38)
        FUN_004495b0(local_30, T_0047AC00, local_3c_pair)
        local_38 = _i32(0x66DAE8 + dispatch_selector.value * 8)
        local_3c_pair = _Pair8(lo=8, hi=local_38)
        fVar35 = FUN_004495b0(local_30, T_0047AC80, local_3c_pair)
    if aux_pass_flag_e8.value != 0:
        # FUN_00433c84 reads/writes the shared 0x24ea9e0 record array —
        # inject our table into its namespace.
        if _M_33C84 is not None:
            _M_33C84.F24EA9E0 = assembled_records
        fVar35 = FUN_00433c84([local_c])
    if aux_pass_flag_ec.value != 0:
        fVar35 = FUN_00433e96()
    # ---- 0x43217d-0x432238: 12-field copy assembled_records ->
    # geometry_plane_00 -----
    puVar24 = _i32(point_row_count.value - 1)
    puVar26 = _i32(grid_point_count.value - 1)
    iVar21 = _i32(_i32(puVar24 * 2) * puVar26)
    if 0 < iVar21:
        puVar33 = zeroing_count.value        # geometry_plane_00 cursor
        puVar22 = 0                          # assembled_records cursor
        iVar29 = iVar21
        while True:                          # do-while (0 < iVar29)
            geometry_plane_00[puVar33 + 1] = assembled_records[puVar22]
            geometry_plane_00[puVar33 + 0x1f3d] = assembled_records[puVar22 + 0x960]
            geometry_plane_00[puVar33 + 0x3e79] = assembled_records[puVar22 + 0x12c0]
            geometry_plane_00[puVar33 + 0x7d0] = assembled_records[puVar22 + 600]
            geometry_plane_00[puVar33 + 0x270c] = assembled_records[puVar22 + 3000]
            geometry_plane_00[puVar33 + 0x4648] = assembled_records[puVar22 + 0x1518]
            geometry_plane_00[puVar33 + 0xf9f] = assembled_records[puVar22 + 0x4b0]
            geometry_plane_00[puVar33 + 0x2edb] = assembled_records[puVar22 + 0xe10]
            geometry_plane_00[puVar33 + 0x4e17] = assembled_records[puVar22 + 6000]
            geometry_plane_00[puVar33 + 0x176e] = assembled_records[puVar22 + 0x708]
            geometry_plane_00[puVar33 + 0x36aa] = assembled_records[puVar22 + 0x1068]
            geometry_plane_00[puVar33 + 0x55e6] = assembled_records[puVar22 + 0x19c8]
            puVar33 = puVar33 + 1
            puVar22 = puVar22 + 1
            iVar29 = iVar29 - 1
            if not (0 < iVar29):
                break
    # ---- 0x43223d-0x4322a9: flag records ----------------------------
    if puVar24 >= 1:
        if row_merge_mode.value == 3:
            puVar33 = puVar26
        elif row_merge_mode.value == 2:
            puVar33 = puVar26
        else:
            puVar33 = puVar26 * 2
        puVar20 = group_size_table.value     # dword cursor snapshot
        puVar31 = puVar24
        while True:                      # do-while (0 < puVar31)
            group_size_table.value = _i32(group_size_table.value + 1)
            group_size_records[puVar20 + 0xb5] = row_subdivision_flag.value
            group_size_records[puVar20 + 0x169] = row_merge_mode.value
            iVar25 = row_merge_mode.value
            iVar29 = row_subdivision_flag.value
            group_size_records[puVar20 + 1] = puVar33
            group_size_records[puVar20 + 0x21d] = iVar25
            group_size_records[puVar20 + 0x4ed] = iVar29
            puVar20 = puVar20 + 1
            puVar31 = puVar31 - 1
            if not (0 < puVar31):
                break
    # ---- LAB_004322a9: counter update + index stores -----------------
    iVar29 = segment_total_count.value
    iVar25 = _i32(row_subdivision_flag.value * puVar24 + panel_build_enable.value)
    if row_merge_mode.value == 3:
        iVar21 = _i32((_i32(1 if iVar21 < 0 else 0) + iVar21)) >> 1
    else:
        iVar21 = _i32(_i32(puVar26 * puVar24) * 2)
    zeroing_count.value = _i32(iVar21 + zeroing_count.value)
    panel_build_enable.value = iVar25
    row_total_points_table[segment_total_count.value] = zeroing_count.value
    row_point_end_table[segment_total_count.value] = iVar25
    aux_flag_table_a[segment_total_count.value] = dispatch_kind.value
    aux_flag_table_b[segment_total_count.value] = aux_field_f4.value
    aux_flag_table_c[segment_total_count.value] = aux_field_f8.value
    aux_flag_table_d[segment_total_count.value] = aux_field_fc.value
    aux_flag_table_e[segment_total_count.value] = aux_field_500.value
    return


FUN_0042f99e = point_row_interpolation_driver  # legacy alias (FUN_00427070)




