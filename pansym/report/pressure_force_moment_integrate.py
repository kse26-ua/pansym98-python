"""pressure_force_moment_integrate (FUN_004223f8) — readable translation of
Pansym98.exe code at 0x4223f8.

Native address range: 0x4223f8 .. 0x424732 (exclusive end), 9018 addresses,
212 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004223f8(int *param_1)  [stdcall, RET 0x4]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x174; PUSH EBX/ESI/EDI.
Locals (Ghidra names / EBP offsets):
                   local_154 @ -0x150, local_144 @ -0x140, local_13c @ -0x138,
                   local_134 @ -0x130, local_12c @ -0x128, local_124 @ -0x120,
                   local_11c @ -0x118, local_114 @ -0x110, local_10c @ -0x108,
                   local_104 @ -0x100, local_fc @ -0xf8 (lo dword; hi at
                   -0xf4), local_f4 @ -0xf0 (lo dword; hi at -0xec),
                   local_ec @ -0xe8, local_e8 @ -0xe4, local_e4 @ -0xe0,
                   local_e0 @ -0xdc, local_dc @ -0xd8, local_d8 @ -0xd4,
                   local_d4 @ -0xd0, local_cc @ -0xc8, local_c4 @ -0xc0,
                   local_bc @ -0xb8 (IoBlock at its first use),
                   local_b4 @ -0xb0, local_ac @ -0xa8, local_a4 @ -0xa4,
                   local_9c @ -0x9c, local_94 @ -0x94, local_8c @ -0x8c,
                   local_84 @ -0x84, local_7c @ -0x7c, local_74 @ -0x74,
                   local_6c @ -0x68,
                   local_60[8] @ -0x5c (dword block, [0] used as I/O status),
                   local_40 @ -0x3c (uint flag), local_3c @ -0x38,
                   local_34 @ -0x30, local_2c @ -0x28, local_24 @ -0x20,
                   local_1c @ -0x18, local_14 @ -0x10, local_c @ -0x8
                   (lo dword) / -0x4 (hi dword) pair, also reused as the
                   report-block double `rep_c`.
Semantics:         per-panel pressure/force/moment integration — the actual
                   per-panel Cp store of the program (ANALYSIS_NOTES: the
                   stored binary64 at 0x00d6d1c0 matches the formatted
                   original output).  Rotates the panel strip by the flow
                   angles, zeroes the flow-accumulation matrix rows,
                   accumulates the transformed strengths through the
                   coefficient tables, evaluates the local velocity at each
                   point, draws the panel load (random/blend pools gated by
                   the load flags), integrates forces/moments per row,
                   normalizes the six accumulators by the reference length
                   and prints the totals plus the axis-transformed
                   resultant.
Globals touched (native address in comments; registry names reused):
  double cells:
    state_scale_divisor @ 0x26c5d40   ref length (replaced when == 0.0)
    pass_count_total @ 0x26c5d48      second ref length (registry name)
    dyn_pressure_cell @ 0x26c5d50     dynamic-pressure divisor (new name)
    moment_ref_a @ 0x26c5d58          moment reference A (new name)
    moment_ref_b @ 0x26c5d60          moment reference B (new name)
    moment_ref_c @ 0x26c5d68          moment reference C (new name)
    flow_alpha_rad @ 0x2673540        panel angle a (cos/sin; registry)
    flow_beta_rad @ 0x2673548         panel angle b (cos/sin; new name)
    mirror_plane_offset @ 0x2673538   (registry)
    mach_number @ 0x26735b0           squared into local_34 (registry)
    freestream_magnitude @ 0x2673508  velocity scale factor (registry)
    load_pool_a/b/c @ 0x2608018/20/28 load pool cells (new names)
    report_value_a @ 0xd730e0         final report value (new name)
    report_value_b @ 0xd739a8         final report value (new name)
    y_component_store_1/2/3 @ 0x6703a0/a8/b0  optional Y-component stores
                                      (new names)
  int32 flags/cells:
    strip_add_flag_a @ 0x26c5dac      optional strip adds, pool A (new)
    strip_add_flag_b @ 0x26735f4      optional strip adds, pool B (new)
    element_count @ 0x26735f8         strip update count (new name)
    ref_length_double_flag @ 0x26c5dc0  == 1 doubles state_scale_divisor
    debug_report_enable @ 0x26c5dc8   debug-print enable (new name)
    load_blend_enable @ 0x26c5d90     load blend enable (new name)
    zeroing_count @ 0x26c58e0         aux-strip zeroing count (new name)
    group_size_table @ 0x24e2e00      row count (registry)
    y_store_gate @ 0x6703e0           optional Y-store gate (new name)
    y_store_selector @ 0x6703e4       selector 1/2/3 (new name)
    converter_selector_cell @ 0x47ab00  mode dword (= 2) for
                                      FUN_00408ab2 / FUN_0040bb55
  double arrays (element 0 = named address):
    panel_strip @ 0x2624a50           rotated panel strip (new name)
    scratch_zero_strip @ 0x26382a8    zeroed only (new name)
    load_store_row @ 0xd71f60         per-row load store (new name)
    force_strip @ 0x5fdaa8            per-row force/moment strip (new)
    force_strip_b @ 0x5fada8 (= 0x5fdaa8 - 900) (new)
    force_strip_c @ 0x5fa808 (= 0x5fada8 - 900) (new)
    row_resultant_row @ 0xd719a0      per-row resultant store (new name)
    geometry_plane_00..11             corner-coordinate planes (registry):
      0x26738f8 / 0x2677770 / 0x267b5e8 / 0x267f460 / 0x26832d8 / 0x2687150
      / 0x268afc8 / 0x268ee40 / 0x2692cb8 / 0x2696b30 / 0x269a9a8 / 0x269e820
    point_weight_row @ 0xd739b8       optional velocity adds (new name)
    point_load_row @ 0x2643e18        point load row (sqrt store; new name)
    panel_cp_row @ 0xd6d1b8           per-panel Cp store (new name)
    flow_accum_matrix @ 0x26382a0     3-block flow accumulation matrix,
                                      strides +2000/+3999 (new name;
                                      evidence: zeroes 0x026382a0 and its
                                      two component strides)
    panel_normal_row @ 0x26b2078      panel normals for dots/forces (new)
    element_scale_weights @ 0x261cd58 (registry)
    influence_mirror_matrix @ 0x1dcae60  (registry)
    coefficient_table_a/b/c @ 0x1dcb180 / 0x1ddea00 / 0x1df2280  converter
                                      callee-owned coefficient tables (new)
    row_point_counts @ 0x24e2e04      per-row point counts (new name)
    point_flag_row @ 0x24e483c        per-point load-draw flags (new name)
    row_selector_row @ 0x24e33a4      per-row selectors (new name)
  .data double constants (values read from the image via rea read_bytes,
  evidence ev_cbc2386a/ev_26171cfaca/ev_69ec1d0659/ev_87dc7871a6/
  ev_cdb5c593d7/ev_a4b4d6a60):
    CONCAT44(DAT_0047a93c,DAT_0047a938) = 0.0 (C_ZERO),
    CONCAT44(DAT_0047a94c,DAT_0047a948) = 1.0 (C_ONE),
    _DAT_0047a920 = 0.7f, _DAT_0047a930 = (10/7)f, _DAT_0047a940 = 0.2f,
    _DAT_0047a950 = 1e-4f, _DAT_0047a9d8 = 0.5, _DAT_0047aaf0 = 0.001f,
    _DAT_0047aaf8 = 1e-6f, _DAT_0047aad0 = 2.0, _DAT_0047ab08 = 57.3f
    (180/pi), dword @0x47ab00 = 2.
Calls:             FUN_00405c30 (0x405c30, translated);
                   FUN_00408ab2 (0x408ab2, translated);
                   FUN_0040bb55 (0x40bb55, translated);
                   FUN_00444f80 (0x444f80, pending) — forrtl WRITE entry,
                   stubbed in the smoke test to stay hermetic;
                   FUN_004455e0 (0x4455e0, pending) — forrtl format
                   engine, stubbed in the smoke test;
                   math_wait_stub_op15 (0x44c007, polished);
                   sin_wait_stub (0x44c022, polished);
                   sqrt_wait_stub (0x44c058, polished, ST0 arg);
                   math_wait_stub_op24 (0x4504ff, polished, ST0 arg =
                   3.5 loaded from 0x47a928 at every call site
                   0x4245d8/0x424627/0x42467a/0x4246cd).
Callers:           0x4018c8, 0x406104.

Translation notes (preserved verbatim from the raw translation):
- Branch-condition parity semantics verified against the rea
  address-annotated listing (evidence: procedure_assembly of FUN_004223f8,
  saved under the session tool-results dir): x87 FCOMP/FNSTSW/TEST
  AH,0x41|0x44|0x5 + JP/JNP decode exactly to Ghidra's
  `x < c == (x == c)` / `x < c != (x == c)` / plain `<` renderings at
  0x4232fb (JP->then iff greater-or-unordered), 0x423399 (JP->0x4233a8 iff
  greater/equal/unordered... verified per-arm), 0x423325 + 0x423420 (JNP
  taken iff strictly-less), and every JZ/JNZ of the LAB_0042342f/2343c/
  2349?/24523/24548/2456d/24592/2460d/24660/246b3/24706 cascade.
  Ghidra's pseudo matches the native CFG at all of them, including the
  double-if structure at pseudo lines 512-618 (verified arm by arm).
- Dead x87 values: the blocks at 0x4245be/0x42460d/0x424660/0x4246b3 push
  X = (sq - local_144) * (local_34*_DAT_0047a940) + 1.0 (sq = sq_a/sq_b/
  sq_c) and keep them on the FPU stack via FSTP ST1, but the merge block
  at 0x423456 reloads [EBP-0x50]; the X values are never consumed.  They
  are compiler artifacts and are omitted (Ghidra omits them too).
- sqrt_wait_stub ST0 argument at 0x422491 (FLD 0x47a948; FSUB local_34
  just before the CALL) is (1.0 - local_34); passed explicitly per slice
  convention.  All later sqrt_wait_stub callsites have no ST0 argument.
- math_wait_stub_op24 ST0 argument is the constant 3.5 (FLD [0x47a928] at
  every callsite); passed explicitly per slice convention.
- The sqrt_wait_stub() result feeds local_114's default at 0x422b02
  (Ghidra line 328-330: local_114 = sqrt_wait_stub() — the native calls
  it with an empty x87 stack (0x422aef-0x422af2), so no ST0 argument; the
  result is a global/side-effect value of that runtime helper).
- x87 float10 modelled as Python float (binary64); long chains may differ
  from native 80-bit results by a few ulp.
- The unrolled 4-wide loops (e.g. 0x422944 zeroing, 0x422e63/0x422f42
  fills) are translated in the element-at-a-time remainder form; each
  native store maps to one Python store (the group-end state equals the
  element form, as verified for the same idiom in FUN_00421942).
- Ghidra renders `CONCAT44(DAT_0047a93c,DAT_0047a938)` as the 0.0 double
  and `CONCAT44(DAT_0047a94c,DAT_0047a948)` as the 1.0 double (bit
  patterns confirmed from the image, see above).
- Naming: DAT_ names were renamed to semantic names; native addresses are
  kept in comments at each declaration.  Address-only constants
  (format-string descriptors) keep their raw DAT_ names.


Moved from the flat ``port_sync/FUN_004223f8.py`` to
``pansym/report/pressure_force_moment_integrate.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004223f8.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import os as _os
from pansym import trace as _trace
import struct
import json as _json

# Env-gated binary64 dump of the strip_i=11 rotation store (cycle 37:
# variant04 strip_point_weights[11] divergence). Inert unless
# PANSYM_TRACE_W11 is set.
_TRACE_W11 = _trace.path("PANSYM_TRACE_W11")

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
    from pansym.report.report_geometry_probe_driver import FUN_00405c30  # native 0x405c30 (translated)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00405c30(*args):
        raise NotImplementedError("FUN_00405c30 (0x405c30) is a pending export")
try:
    from pansym.report.stage_boundary_reset import FUN_00408ab2  # native 0x408ab2 (translated)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00408ab2(*args):
        raise NotImplementedError("FUN_00408ab2 (0x408ab2) is a pending export")
try:
    from pansym.linalg.storage import FUN_0040bb55  # native 0x40bb55 (translated)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0040bb55(*args):
        raise NotImplementedError("FUN_0040bb55 (0x40bb55) is a pending export")

from pansym.native.crtmath import math_wait_stub_op15  # native 0x44c007 (polished)
from pansym.native.crtmath import sin_wait_stub        # native 0x44c022 (polished)
from pansym.native.crtmath import sqrt_wait_stub       # native 0x44c058 (polished)
from pansym.native.math_wait_stub_op24 import math_wait_stub_op24  # native 0x4504ff (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _f64_from_bits(lo: int, hi: int) -> float:
    return struct.unpack("<d", struct.pack("<II", _u32(lo), _u32(hi)))[0]


def _strip_norm(local_14: float, local_1c: float, local_24: float) -> float:
    """NBL strip resultant norm, native 0x423b36-0x423b66.

    x87 chain (raw bytes): l1c^2 and l14^2 are summed first
    (faddp st(1),st at 0x423b48), then l24^2 is added on top
    (fadd st,st(1) at 0x423b51): ST0 = l24^2 + (l14^2 + l1c^2);
    the ffree chain 0x423b53-0x423b5f clears st(1..7) only, and
    0x44c058 (FSQRT) consumes the THREE-term sum.  Cycle-34 cdb
    captures (validation/debug/nbl_cn_20261127/): row-1 inputs
    (0xbf9631d3ab0bc845, 0x4015dc7162e245e9, 0x3fa773eb30cafbab)
    -> stored CN 0x4015dcaef8ed5d39; row-2 inputs
    (0xbf96f631eee6b3d4, 0xc015b981199d1a77, 0x3fa78116a8d0a753)
    -> stored CN 0x4015b9c017b3de57.  The binary64-stepwise
    evaluation below reproduces both stored values bit-exactly.
    """
    return sqrt_wait_stub(local_24 * local_24
                          + (local_14 * local_14
                             + local_1c * local_1c))


def _area_norm(comp_g: float, comp_f: float, comp_a: float) -> float:
    """AREA strip norm (local_114 default), native 0x422c32-0x422c72.

    x87 chain (raw bytes): the three cross components are
      comp_g = A2*C2 - A1*C1   (fld st(0)/fmul st(6) at 0x422c32-34,
                                fld st(3)/fmul st(3)/fsub st(7)
                                at 0x422c38-3c)
      comp_f = B1*C1 - B2*C2   (fld st(1)/fmulp st(3) at 0x422c42-44,
                                fld st(4)/fmul st(6)/fsub st(3)
                                at 0x422c46-4a)
      comp_a = A1*B2 - A2*B1   (fld st(4)/fmulp st(4) at 0x422c54-56,
                                fld st(0)/fmul st(2)/fsub st(4)
                                at 0x422c58-5c)
    summed as ST0 = comp_a^2 + (comp_f^2 + comp_g^2): comp_g^2 is
    formed at 0x422c3e-40 (fst st(7)/fmulp st(7)), comp_f^2 +
    comp_g^2 at 0x422c4e-50 (fmul st(3)/fadd st(7)), comp_a^2 is
    added last at 0x422c60-62 (fmul st(1)/fadd st(3)); the ffree
    chain 0x422c64-0x422c70 then clears st(1..7) only, leaving the
    THREE-term sum in ST0 for the FSQRT stub call at 0x422c72.
    Cycle-35 cdb captures (validation/debug/sc2_0714_20261127/,
    example_sc2-0714_m0p35_a5p0): row-0 components A1=-1.0, A2=0.0,
    B1=0x3f80e560418949e0-class, B2/C1/C2 per c35_area.log, native
    80-bit SSQ = 25.00176970751123 -> stored cell
    0x4014002e64188cf2 (prints AREA "5.00018"); row-1 SSQ =
    25.001769707611235 -> stored 0x4014002e6418b8ed.  The
    binary64-stepwise evaluation below reproduces both stored
    values bit-exactly; the pre-fix two-term reading (dropping
    comp_a^2) reproduces the pre-fix port cells 0x4014002c9b5a1ff2
    / 0x4014002c9a3eaaa7 (printed "5.00017").
    """
    return sqrt_wait_stub(comp_a * comp_a
                          + (comp_f * comp_f
                             + comp_g * comp_g))


class _F64:
    """One float64 slot; models a double global or stack cell.  When
    `addr` is given the slot is arena-backed: reads/writes go through
    the image arena at that native address (multi-module aliasing
    convention, cf. FUN_0042b357._F64)."""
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
class _I32:
    """One signed 32-bit slot; models an int32 cell.

    When `addr` (a native address) is given the slot is arena-backed:
    the dword lives at `addr` in the image arena, so all modules holding
    this native cell observe the same value (same pattern as
    FUN_004018c8._I32 / FUN_00427070._I32)."""
    __slots__ = ("_value", "_addr")

    def __init__(self, value: int = 0, addr=None):
        self._value = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _i32(v)
        return self._value

    @value.setter
    def value(self, v):
        v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self._value = v

    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v


class _Ptr32:
    """A native pointer-sized cell exposed as .value (for callees that
    read *param).  FUN_00408ab2 / FUN_0040bb55 param convention."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)


class _Pair8:
    """One 8-byte stack slot viewed as two dwords (lo, hi).

    Models Ghidra locals such as local_c / local_f4 / local_fc that are
    written via CONCAT44(hi, lo) whole-slot constructs or per-dword pokes
    (the `._0_4_` / `._4_4_` accesses in the pseudo)."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)


class _Io5:
    """The 5-dword I/O descriptor built on the stack for the element-slice
    FUN_00444f80 call (Ghidra's `local_bc` block at EBP-0xb8):
    {1, ptr, 1, count, 8} (layout verified at 0x422812-0x422839)."""
    __slots__ = ("f_58", "ptr", "f_50", "f_4c", "tag", "_adv")

    def __init__(self, ptr, count):
        self.f_58 = 1
        self.ptr = ptr
        self.f_50 = 1
        self.f_4c = count
        self.tag = 8
        self._adv = 0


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


# ---------------------------------------------------------------- constants
# Bit patterns read from the image (rea read_bytes evidence; see header).
C_ZERO = 0.0    # double at 0x47a938 (lo=DAT_0047a938, hi=DAT_0047a93c)
C_ONE = 1.0     # double at 0x47a948 (lo=DAT_0047a948, hi=DAT_0047a94c)


# ------------------------------------------------------------- scalar globals
state_scale_divisor = _F64(addr=0x26C5D40)   # @ 0x26c5d40 (read; replaced when == 0.0) (arena-backed: shared 0x26c5d block)
pass_count_total = _F64(addr=0x26C5D48)      # @ 0x26c5d48 (read) (arena-backed: shared 0x26c5d block)
dyn_pressure_cell = _F64(addr=0x26C5D50)  # @ 0x26c5d50 (read, divisor; arena-backed: driver guard visible)
moment_ref_a = _F64(addr=0x26C5D58)          # @ 0x26c5d58 (read) (arena-backed: shared 0x26c5d block)
moment_ref_b = _F64(addr=0x26C5D60)          # @ 0x26c5d60 (read) (arena-backed: shared 0x26c5d block)
moment_ref_c = _F64(addr=0x26C5D68)          # @ 0x26c5d68 (read) (arena-backed: shared 0x26c5d block)
flow_alpha_rad = _F64(addr=0x2673540)        # @ 0x2673540 (angle a; cos/sin) (arena-backed: shared native cell)
flow_beta_rad = _F64(addr=0x2673548)         # @ 0x2673548 (angle b; cos/sin) (arena-backed: shared native cell)
mirror_plane_offset = _F64(addr=0x2673538)   # @ 0x2673538 (arena-backed: shared native cell)
mach_number = _F64(addr=0x26735B0)           # @ 0x26735b0 (arena-backed: shared native cell)
freestream_magnitude = _F64(addr=0x2673508)  # @ 0x2673508 (scale factor) (arena-backed: shared native cell)
load_pool_a = _F64(addr=0x2608018)           # @ 0x2608018 (zero-init image data) (arena-backed: shared native cell)
load_pool_b = _F64(addr=0x2608020)           # @ 0x2608020 (zero-init image data) (arena-backed: shared native cell)
load_pool_c = _F64(addr=0x2608028)           # @ 0x2608028 (zero-init image data) (arena-backed: shared native cell)
report_value_a = _F64(addr=0xD730E0)        # @ 0xd730e0 (arena-backed: shared native cell)
report_value_b = _F64(addr=0xD739A8)        # @ 0xd739a8 (arena-backed: shared native cell)
alpha_report_offset = _F64(addr=0x2673450)   # @ 0x2673450 (debug-report angle offset) (arena-backed: shared native cell)
beta_report_offset = _F64(addr=0x2673448)    # @ 0x2673448 (debug-report angle offset) (arena-backed: shared native cell)
_DAT_0047aad0 = _F64(2.0)                  # @ 0x47aad0
_DAT_0047ab08 = _F64(57.29999923706055)    # @ 0x47ab08 (57.3f, 180/pi)
_DAT_0047a9d8 = _F64(0.5)                  # @ 0x47a9d8
_DAT_0047aaf8 = _F64(9.999999974752427e-07)  # @ 0x47aaf8 (1e-6f)
_DAT_0047aaf0 = _F64(0.0010000000474974513)  # @ 0x47aaf0 (0.001f)
_DAT_0047a950 = _F64(9.999999747378752e-05)  # @ 0x47a950 (1e-4f)
_DAT_0047a940 = _F64(0.20000000298023224)    # @ 0x47a940 (0.2f)
_DAT_0047a930 = _F64(1.4285714626312256)     # @ 0x47a930 ((10/7)f)
_DAT_0047a920 = _F64(0.699999988079071)      # @ 0x47a920 (0.7f)
y_component_store_1 = _F64(addr=0x6703A0)   # @ 0x6703a0 (written) (arena-backed: shared native cell)
y_component_store_2 = _F64(addr=0x6703A8)   # @ 0x6703a8 (written) (arena-backed: shared native cell)
y_component_store_3 = _F64(addr=0x6703B0)   # @ 0x6703b0 (written) (arena-backed: shared native cell)

# --------------------------------------------------------------- int globals
strip_add_flag_a = _I32(addr=0x26C5DAC)      # @ 0x26c5dac (arena-backed: aliases FUN_004018c8 wake_coupling_flag cell)
strip_add_flag_b = _I32(addr=0x26735F4)      # @ 0x26735f4 (arena-backed: shared native cell)
element_count = _I32(addr=0x26735F8)         # @ 0x26735f8 (count) (arena-backed: shared native cell)
ref_length_double_flag = _I32(addr=0x26C5DC0)  # @ 0x26c5dc0 (==1 doubles state_scale_divisor; arena-backed: shared native cell)
debug_report_enable = _I32(addr=0x26C5DC8)   # @ 0x26c5dc8 (arena-backed: aliases FUN_004018c8 DAT_026c5dc8 cell)
load_blend_enable = _I32(addr=0x26C5D90)     # @ 0x26c5d90 (arena-backed: aliases FUN_004018c8 iteration_passes cell)
zeroing_count = _I32(addr=0x26C58E0)         # @ 0x26c58e0 (arena-backed: aliases FUN_00427070 zeroing_count cell)
group_size_table = _I32(addr=0x24E2E00)      # @ 0x24e2e00 (row count) (arena-backed: shared native cell)
y_store_gate = _I32(addr=0x6703E0)          # @ 0x6703e0 (arena-backed: shared native cell)
y_store_selector = _I32(addr=0x6703E4)      # @ 0x6703e4 (selector 1/2/3) (arena-backed: shared native cell)

# Selector cell for FUN_00408ab2 / FUN_0040bb55; native dword @0x47ab00 = 2.
converter_selector_cell = _Ptr32(2)  # @ 0x47ab00

# ------------------------------------------------------ array globals (f64)
panel_strip = _SF64Arr(0x2624A50)        # @ 0x2624a50 (panel strip) (arena-backed: shared native array)
scratch_zero_strip = _SF64Arr(0x26382A8)  # @ 0x26382a8 (arena-backed: shared native array)
load_store_row = _SF64Arr(0xD71F60)  # @ 0xd71f60 (arena-backed: shared native array)
force_strip = _SF64Arr(0x5FDAA8)        # @ 0x5fdaa8 (large block) (arena-backed: shared native array)
force_strip_b = _SF64Arr(0x5FADA8)    # @ 0x5fada8 (= 0x5fdaa8 - 900) (arena-backed: shared native array)
force_strip_c = _SF64Arr(0x5FA808)    # @ 0x5fa808 (= 0x5fada8 - 900) (arena-backed: shared native array)
row_resultant_row = _SF64Arr(0xD719A0)  # @ 0xd719a0 (arena-backed: shared native array)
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
point_weight_row = _SF64Arr(0xD739B8)    # @ 0xd739b8 (arena-backed: shared native array)
point_load_row = _SF64Arr(0x2643E18)        # @ 0x2643e18 (arena-backed: shared native array)
panel_cp_row = _SF64Arr(0xD6D1B8)            # @ 0xd6d1b8 (arena-backed: shared native array)
flow_accum_matrix = _SF64Arr(0x26382A0)  # @ 0x26382a0 (3 blocks) (arena-backed: shared native array)
panel_normal_row = _SF64Arr(0x26B2078)    # @ 0x26b2078 (arena-backed: shared native array)
element_scale_weights = _SF64Arr(0x261CD58)  # @ 0x261cd58 (arena-backed: shared native array)
influence_mirror_matrix = _SF64Arr(0x1DCAE60)  # @ 0x1dcae60 (arena-backed: shared native array)

# ------------------------------------------------------ array globals (i32)
row_point_counts = _SI32Arr(0x24E2E04)  # @ 0x24e2e04 per-row counts (arena-backed: shared native array)
point_flag_row = _SI32Arr(0x24E483C)      # @ 0x24e483c per-point flags (arena-backed: shared native array)
row_selector_row = _SI32Arr(0x24E33A4)  # @ 0x24e33a4 per-row selectors (arena-backed: shared native array)

# Format-descriptor / callback globals: address-only opaque cells (their
# bytes live in the 0x47a8e0..0x4823xx constant bank; the translated
# FUN_00444f80 / FUN_004455e0 consume them).
class _FmtRef:
    """Address-only opaque token (format descriptor / static cursor).
    Carries `.addr` so the io runtime can materialise the arena bytes
    (clonable per call via type(tok)(tok.addr))."""
    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr

    def __repr__(self):
        return "_FmtRef(0x%08x)" % self.addr


DAT_0047a8e0 = _FmtRef(0x47A8E0)  # @ 0x47a8e0 (address-only token)
DAT_0047a8e8 = _FmtRef(0x47A8E8)  # @ 0x47a8e8 (address-only token)
DAT_0047a8d8 = _FmtRef(0x47A8D8)  # @ 0x47a8d8 (address-only token)
DAT_0047a8d0 = _FmtRef(0x47A8D0)  # @ 0x47a8d0 (address-only token)
DAT_0047a8dc = _FmtRef(0x47A8DC)  # @ 0x47a8dc (address-only token)
DAT_0047a90c = _FmtRef(0x47A90C)  # @ 0x47a90c (address-only token)
DAT_0047a9d4 = _FmtRef(0x47A9D4)  # @ 0x47a9d4 (address-only token)
DAT_0047aa4c = _FmtRef(0x47AA4C)  # @ 0x47aa4c (address-only token)
DAT_0047aa30 = _FmtRef(0x47AA30)  # @ 0x47aa30 (address-only token)
DAT_00482390 = _FmtRef(0x482390)  # @ 0x482390 (address-only token)
DAT_00482298 = _FmtRef(0x482298)  # @ 0x482298 (address-only token)
DAT_004821ec = _FmtRef(0x4821EC)  # @ 0x4821ec (address-only token)
DAT_0048218c = _FmtRef(0x48218C)  # @ 0x48218c (address-only token)
DAT_00482178 = _FmtRef(0x482178)  # @ 0x482178 (address-only token)
DAT_004820e0 = _FmtRef(0x4820E0)  # @ 0x4820e0 (address-only token)
DAT_00482024 = _FmtRef(0x482024)  # @ 0x482024 (address-only token)
DAT_00481f6c = _FmtRef(0x481F6C)  # @ 0x481f6c (address-only token)
DAT_00481e6c = _FmtRef(0x481E6C)  # @ 0x481e6c (address-only token)
DAT_00481e14 = _FmtRef(0x481E14)  # @ 0x481e14 (address-only token)
DAT_00481d84 = _FmtRef(0x481D84)  # @ 0x481d84 (address-only token)
DAT_00481d2c = _FmtRef(0x481D2C)  # @ 0x481d2c (address-only token)
DAT_00481cd0 = _FmtRef(0x481CD0)  # @ 0x481cd0 (address-only token)
DAT_004823c8 = _FmtRef(0x4823C8)  # @ 0x4823c8 (address-only token)
DAT_004823e0 = _FmtRef(0x4823E0)  # @ 0x4823e0 (address-only token)
DAT_00481c08 = _FmtRef(0x481C08)  # @ 0x481c08 (address-only token)
DAT_00481c74 = _FmtRef(0x481C74)  # @ 0x481c74 (address-only token)
DAT_00481c28 = _FmtRef(0x481C28)  # @ 0x481c28 (address-only token)
# Callee-owned array bases handed to FUN_0040bb55 (its translation reads
# them through the _F64Arr protocol with index 0 = the native base).
coefficient_table_a = _SF64Arr(0x1DCB180)  # @ 0x1dcb180 (arena-backed: shared native array)
coefficient_table_b = _SF64Arr(0x1DDEA00)  # @ 0x1ddea00 (arena-backed: shared native array)
coefficient_table_c = _SF64Arr(0x1DF2280)  # @ 0x1df2280 (arena-backed: shared native array)


def pressure_force_moment_integrate(param_1: _Ptr32) -> None:
    """Mirror of 0x4223f8..0x42472a.

    param_1: _Ptr32-like cell (native int*; *param_1 != 0 enables the
             debug-report FUN_00444f80/FUN_004455e0 blocks).
    """
    # ---- env-gated iteration-26 dump: f32 converter streams + counters at
    # report entry (native hook 0x4223f8 equivalent; inert without env)
    _dump_path = _trace.path("PANSYM_DUMP_223F8_STREAMS")
    if _dump_path:
        _c3 = _SI32(0x24E47F0).value
        _c4 = _SI32(0x24E47F4).value
        _s3 = _SF32Arr(0xD8CBFC)
        _s4 = _SF32Arr(0x1CCEFFC)
        _rec = {
            "counter_3": _c3, "counter_4": _c4,
            "stream_3": [_s3[i] for i in range(max(0, _c3))],
            "stream_4": [_s4[i] for i in range(max(0, _c4))],
            "singles_scratch": [_SF32Arr(0x4B39B4)[i] for i in range(12000)],
            "coefficient_table_a_head": [_SF64Arr(0x1DCB180)[i] for i in range(600)],
        }
        with open("%s.%d" % (_dump_path, _os.getpid()), "w") as _df:
            _json.dump(_rec, _df)
        del _dump_path, _c3, _c4, _s3, _s4, _rec, _df

    # ---- 0x4223f8-0x422408: prologue; FUN_00405c30() ----
    FUN_00405c30()

    # ---- 0x42240d-0x422451: replace zero reference-length globals with 1.0
    if state_scale_divisor.value == C_ZERO:
        state_scale_divisor.value = C_ONE
    if pass_count_total.value == C_ZERO:
        pass_count_total.value = C_ONE

    # ---- 0x422456-0x422496: direction cosines of panel angle ----
    # FSINCOS pairs: local_14 = cos(a), local_1c = sin(a),
    #                local_24 = cos(b), local_2c = sin(b).
    local_14 = math.cos(flow_alpha_rad.value)   # @ EBP-0x10
    local_1c = math.sin(flow_alpha_rad.value)   # @ EBP-0x18
    local_24 = math.cos(flow_beta_rad.value)    # @ EBP-0x20
    local_2c = math.sin(flow_beta_rad.value)    # @ EBP-0x28
    local_34 = mach_number.value * mach_number.value   # @ EBP-0x30
    # 0x422496-0x4224a4: FLD C_ONE; FSUB local_34 -> ST0 = (1.0 - local_34)
    #                   CALL 0x44c058 -> local_3c (ST0-arg intrinsic)
    local_3c = sqrt_wait_stub(C_ONE - local_34)  # @ EBP-0x38

    # ---- 0x4224a9-0x42252c: strip update over panel_strip ----
    if 0 < element_count.value:
        strip_i = 0           # &panel_strip (element index, +1/iter)
        iVar10 = element_count.value
        while True:
            # 0x4224b5-0x4224e4: the weighted-sum store
            fVar20 = (panel_strip[_i32(strip_i + 1999)] * local_2c
                      + panel_strip[_i32(strip_i - 1999)] * local_14
                      * local_24
                      + panel_strip[strip_i] * local_1c * local_24
                      + panel_strip[_i32(strip_i + 0xf9e)]
                      ) * freestream_magnitude.value
            panel_strip[_i32(strip_i - 0xf9e)] = fVar20
            if _TRACE_W11 and strip_i in (6, 11):
                import struct as _st11
                import json as _js11
                print(_js11.dumps({"ev": "w11", "strip_i": strip_i,
                      "in_m1999": _st11.pack("<d", panel_strip[_i32(strip_i - 1999)]).hex(),
                      "in_0": _st11.pack("<d", panel_strip[strip_i]).hex(),
                      "in_p1999": _st11.pack("<d", panel_strip[_i32(strip_i + 1999)]).hex(),
                      "in_pf9e": _st11.pack("<d", panel_strip[_i32(strip_i + 0xf9e)]).hex(),
                      "freestream": _st11.pack("<d", freestream_magnitude.value).hex(),
                      "cos_a": _st11.pack("<d", local_14).hex(),
                      "sin_a": _st11.pack("<d", local_1c).hex(),
                      "cos_b": _st11.pack("<d", local_24).hex(),
                      "sin_b": _st11.pack("<d", local_2c).hex(),
                      "out": _st11.pack("<d", fVar20).hex()}), flush=True)
            bVar19 = strip_add_flag_a.value != 0     # 0x4224b5 CMP
            if bVar19:                               # 0x4224e7-0x4224f7
                panel_strip[_i32(strip_i - 0xf9e)] = (
                    fVar20 + panel_strip[_i32(strip_i + 0x176d)])
            if strip_add_flag_b.value != 0:          # 0x4224fa-0x422524
                panel_strip[_i32(strip_i - 0xf9e)] = (
                    freestream_magnitude.value
                    * panel_strip[_i32(strip_i + 0x1f3c)]
                    + panel_strip[_i32(strip_i - 0xf9e)])
            iVar10 = _i32(iVar10 + -1)
            strip_i = _i32(strip_i + 1)
            if not (0 < iVar10):
                break

    # ---- 0x42252c-0x4225a2: rep_c = ref length (x2 if flag) ----
    rep_c = state_scale_divisor.value         # local_c as double @ EBP-0x8
    if ref_length_double_flag.value == 1:
        rep_c = state_scale_divisor.value * _DAT_0047aad0.value

    # ---- 0x4225a2-0x4225ab: local_40 = (*param_1 != 0) ----
    local_40 = 1 if param_1.value != 0 else 0   # @ EBP-0x3c

    # ---- 0x4225ab-0x42275b: debug report block 1 (only if local_40) ----
    if local_40 != 0:
        # 0x4225b1: local_6c low dword = group_size_table (raw dword poke
        #           into the double slot; high dword preserved, never read).
        l6c = [group_size_table.value]          # &local_6c, dword view
        local_60 = [0]                          # @ EBP-0x5c
        # FUN_00444f80(local_60, 0x42, 0x784ff00, &0x47a8e0, &local_6c,
        #              &0x482390)
        FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a8e0,
                     l6c, DAT_00482390)
        # 0x42260a-0x422636: local_6c = mach_number
        l6c = [mach_number.value]
        FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a90c,
                     l6c, DAT_00482298)
        # 0x422639-0x42267f: local_6c = flow_alpha_rad*57.3 -
        #                   alpha_report_offset
        l6c = [flow_alpha_rad.value * _DAT_0047ab08.value
               - alpha_report_offset.value]
        FUN_004455e0(local_60, DAT_0047a90c, l6c)
        # 0x422682-0x4226c8: local_6c = -(flow_beta_rad*57.3) -
        #                   beta_report_offset
        l6c = [-(flow_beta_rad.value * _DAT_0047ab08.value)
               - beta_report_offset.value]
        FUN_004455e0(local_60, DAT_0047a90c, l6c)
        # 0x4226cb-0x42270e: local_6c = mirror_plane_offset
        l6c = [mirror_plane_offset.value]
        FUN_004455e0(local_60, DAT_0047a8d8, l6c)
        if local_40 != 0:                       # 0x422711 (same flag)
            # 0x422717-0x4227a2: ref-length group
            l6c = [rep_c]
            local_60 = [0]
            FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a90c,
                         l6c, DAT_004821ec)
            lc_c = pass_count_total.value
            FUN_004455e0(local_60, DAT_0047a90c, [lc_c])
            lc_c = dyn_pressure_cell.value
            FUN_004455e0(local_60, DAT_0047a90c, [lc_c])
            lc_c = moment_ref_a.value
            FUN_004455e0(local_60, DAT_0047a90c, [lc_c])
            lc_c = moment_ref_b.value
            FUN_004455e0(local_60, DAT_0047a90c, [lc_c])
            lc_c = moment_ref_c.value
            FUN_004455e0(local_60, DAT_0047a8d8, [lc_c])

    # ---- 0x42275b-0x422804: second direction-cosine pair ----
    # FSINCOS of flow_alpha_rad again: local_6c = cos(a), local_74 = sin(a).
    local_6c = math.cos(flow_alpha_rad.value)   # @ EBP-0x68
    local_74 = math.sin(flow_alpha_rad.value)   # @ EBP-0x70
    # FUN_0044c007 / FUN_0044c022: no visible x87 argument at 0x4227d3 /
    # 0x4227de (stack drained by FSTP before each CALL).
    local_7c = math_wait_stub_op15()           # @ EBP-0x78
    local_84 = sin_wait_stub()                 # @ EBP-0x80
    local_8c = local_7c * local_6c             # @ EBP-0x88..
    local_94 = -(local_7c * local_74)          # @ EBP-0x90 (0xffffff70)
    local_9c = -(local_84 * local_6c)          # @ EBP-0x98 (0xffffff68)
    local_a4 = local_84 * local_74             # @ EBP-0xa0 (0xffffff60)

    # ---- 0x422804-0x422887: debug header lines (only if local_40) ----
    if 0 < debug_report_enable.value:
        if local_40 != 0:
            # FUN_00444f80(local_60, 0x42, 0x784ff00, &0x47a9d4, 0,
            #              &0x48218c)
            FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a9d4,
                         0, DAT_0048218c)
        if local_40 != 0:
            iVar10 = element_count.value
            if element_count.value < 0:
                iVar10 = 0
            # 0x422812-0x422839: 5-dword I/O descriptor {1, 0x261cd60, 1,
            #                    max(element_count,0), 8}
            if _trace.enabled("PANSYM_TRACE_STRIPDBG"):
                from pansym.native.arena import image_arena as _ia
                _ar = _ia()
                _h = []
                for _e in range(4):
                    _b = bytes(_ar.get((0x261CD60 + _e * 8 + k) & 0xFFFFFFFF, 0)
                               for k in range(8))
                    _h.append(struct.unpack("<d", _b)[0])
                with open(_trace.path("PANSYM_TRACE_STRIPDBG"), "a") as _tf:
                    _tf.write("strip ioblk ec=%d dbg=%d row0head=%r\n" % (
                        iVar10, debug_report_enable.value, _h))
                # VERIFY iteration-25: dump the IBLOCK velocity sources
                if _trace.enabled("PANSYM_TRACE_VEL"):
                    _rdq = lambda va: struct.unpack("<d", bytes(
                        _ar.get((va + k) & 0xFFFFFFFF, 0) for k in range(8)))[0]
                    _v = {"fs": _rdq(0x2673508),
                          "flow_accum": [_rdq(0x26382A0 + e * 8)
                                         for e in range(6)],
                          "flow_accum_y": [_rdq(0x26382A0 + 2000 * 8 + e * 8)
                                           for e in range(6)],
                          "pt_weight": [_rdq(0xD739B8 + e * 8)
                                        for e in range(6)],
                          "pt_load": [_rdq(0x2643E18 + e * 8)
                                      for e in range(6)]}
                    with open(_trace.path("PANSYM_TRACE_VEL"), "a") as _vf:
                        _vf.write("VEL %r\n" % (_v,))
            ioblk = _Io5(0x261CD60, iVar10)
            FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047aa4c,
                         ioblk, DAT_00482178)

    # ---- 0x422887-0x422894: local_c = (0, hi preserved) ----
    local_c = _Pair8(0, 0)                     # @ EBP-0x8/-0x4
    # 0x422887: MOV dword ptr [EBP-0x8], 0x0  (low dword zeroed; high kept)
    local_c.lo = 0

    # ---- 0x422894-0x4228a6: FUN_00408ab2(&0x47ab00) ----
    FUN_00408ab2(converter_selector_cell)

    # ---- 0x4228a6-0x4228ff: seed the six accumulators with 0.0 ----
    acc_ac = C_ZERO   # local_ac @ EBP-0xa8 (via 0xffffff58 slot)
    acc_b4 = C_ZERO   # local_b4
    acc_bc = C_ZERO   # local_bc
    acc_cc = C_ZERO   # local_cc
    acc_c4 = C_ZERO   # local_c4
    acc_d4 = C_ZERO   # local_d4

    # ---- 0x422903-0x422a02: zero 4*zeroing_count strip at scratch strip
    #      (native unrolls by 4; element form below, one store per slot) ----
    if 0 < zeroing_count.value:
        zero_i = 0    # &scratch_zero_strip
        iVar10 = zeroing_count.value
        while True:
            scratch_zero_strip[zero_i] = C_ZERO
            scratch_zero_strip[_i32(zero_i + 1999)] = C_ZERO
            scratch_zero_strip[_i32(zero_i + 0xf9e)] = C_ZERO
            iVar10 = _i32(iVar10 + -1)
            zero_i = _i32(zero_i + 1)
            if not (0 < iVar10):
                break

    # ---- 0x422a02-0x4230b0: main loop over group_size_table rows ----
    local_64 = group_size_table.value      # @ EBP-0x60
    local_d8 = 1                           # @ EBP-0xd8 (row index for reports)
    e4_i = 0       # local_e4 = &force_strip   (element index)
    e0_i = 0       # local_e0 = &row_point_counts   (element index)
    dc_i = 0       # local_dc = &load_store_row   (element index)
    if 0 < group_size_table.value:
        # env-gated cycle-9 evidence hook (inert without env): dump the
        # group table as consumed by this loop — [0x24e2e00] = G and
        # row_point_counts[0..G) = 0x24e2e04 walk — at every main-loop
        # entry, for native comparison at 0x422a02/0x422d72.
        _gt_log = _trace.path("PANSYM_DUMP_CVT")
        if _gt_log:
            import json as _gtjson
            _gG = int(group_size_table.value)
            with open(_gt_log, "a") as _gtf:
                _gtf.write(_gtjson.dumps({
                    "event": "main_entry", "main_iter": int(local_d8),
                    "G": _gG,
                    "table": [int(row_point_counts[_k])
                              for _k in range(min(_gG, 32))],
                }) + "\n")
        while True:  # do .. while (0 < local_64)
            # 0x422a41-0x422a72: row indices
            iVar13 = _i32(local_c.lo + 1)
            local_e8 = row_point_counts[e0_i]          # @ EBP-0xe4
            local_f4 = geometry_plane_01[iVar13]       # @ EBP-0x10 slot
            iVar10 = _i32(local_c.lo + local_e8)
            local_fc = geometry_plane_00[iVar13]       # double @ -0xf8 slot
            # 0x422a7e-0x422aa0: local_104 = (local_fc + local_f4) * 0.5
            local_104 = (local_fc + local_f4) * _DAT_0047a9d8.value
            dVar3 = geometry_plane_04[iVar13]
            dVar4 = geometry_plane_05[iVar13]
            local_10c = (dVar3 + dVar4) * _DAT_0047a9d8.value
            local_114 = geometry_plane_08[iVar13] + geometry_plane_09[iVar13]
            local_11c = local_114 * _DAT_0047a9d8.value
            fVar20 = geometry_plane_03[iVar10]
            fVar22 = geometry_plane_02[iVar10]
            dVar5 = C_ZERO
            local_124 = geometry_plane_11[iVar10]
            local_12c = geometry_plane_10[iVar10]
            # 0x422b08-0x422b50: nine strip stores into force_strip
            force_strip[e4_i] = (local_12c + local_124) * _DAT_0047a9d8.value
            local_134 = fVar22 + fVar20
            force_strip[_i32(e4_i - 0xb4)] = (
                (fVar22 + fVar20) * _DAT_0047a9d8.value)
            fVar21 = geometry_plane_07[iVar10]
            fVar23 = geometry_plane_06[iVar10]
            force_strip[_i32(e4_i - 0x168)] = (
                (fVar23 + fVar21) * _DAT_0047a9d8.value)
            force_strip[_i32(e4_i - 0x21c)] = local_104
            force_strip[_i32(e4_i - 0x2d0)] = local_10c
            force_strip[_i32(e4_i - 900)] = local_11c
            force_strip[_i32(e4_i - 0x654)] = C_ZERO
            force_strip[_i32(e4_i - 0x708)] = C_ZERO
            force_strip[_i32(e4_i - 0x7bc)] = C_ZERO
            # 0x422b52-0x422b63: force_strip[-0x438] = -((dVar5 - fVar22) -
            #                   fVar20) * 0.5 - local_104
            force_strip[_i32(e4_i - 0x438)] = (
                -(((dVar5 - fVar22) - fVar20) * _DAT_0047a9d8.value)
                - local_104)
            # 0x422b63-0x422ba7: cross-difference squares
            fVar24 = (((local_fc + local_f4) - fVar22) - fVar20) \
                * _DAT_0047a9d8.value
            fVar22 = (((local_fc + fVar22) - local_f4) - fVar20) \
                * _DAT_0047a9d8.value
            in_ST4 = (((dVar3 + dVar4) - fVar23) - fVar21) \
                * _DAT_0047a9d8.value
            fVar23 = (((geometry_plane_04[iVar13] + fVar23)
                       - geometry_plane_05[iVar13]) - fVar21) \
                * _DAT_0047a9d8.value
            fVar25 = (((local_114 - local_12c) - local_124)
                      * _DAT_0047a9d8.value)
            in_ST5 = (((geometry_plane_08[iVar13] + local_12c)
                       - geometry_plane_09[iVar13]) - local_124) \
                * _DAT_0047a9d8.value
            # env-gated cycle-35 evidence hook (inert without env): dump
            # the six difference-vector components at the 0x422c72 site
            # for native cdb comparison (captured BEFORE the product
            # assignments overwrite fVar22/fVar25).
            if _trace.enabled("PANSYM_TRACE_AREA_SQ"):
                import struct as _st
                import json as _ajson
                def _hx(v):
                    return "0x%016x" % _st.unpack("<Q", _st.pack("<d", v))[0]
                with open(_trace.path("PANSYM_TRACE_AREA_SQ"), "a") as _af:
                    _af.write(_ajson.dumps({
                        "e0_i": e0_i,
                        "A1": _hx(fVar24), "A2": _hx(fVar22),
                        "B1": _hx(in_ST4), "B2": _hx(fVar23),
                        "C2": _hx(fVar25), "C1": _hx(in_ST5),
                    }) + "\n")
            # 0x422c32-0x422c62: the three cross components
            #   comp_g = A2*C2 - A1*C1, comp_f = B1*C1 - B2*C2,
            #   comp_a = A1*B2 - A2*B1
            # are ALL squared and summed (see _area_norm docstring for
            # the instruction-level chain and the cycle-35 cdb
            # evidence); the ffree chain 0x422c64-0x422c70 clears
            # st(1..7) only, leaving ST0 = comp_a^2 + (comp_f^2 +
            # comp_g^2) for the FSQRT call at 0x422c72.  The
            # iteration-21 two-term reading (comp_a^2 "dead") is
            # REFUTED by the sc2-0714 capture: it shifted AREA
            # 5.0001771 -> 5.0001702, across the 5.000175 print
            # boundary ("5.00018" -> "5.00017").
            fVar20 = fVar22 * fVar25 - fVar24 * in_ST5      # comp_g
            fVar25 = in_ST4 * in_ST5 - fVar23 * fVar25      # comp_f
            fVar22 = in_ST4 * fVar22
            comp_a = fVar24 * fVar23 - fVar22               # comp_a
            # 0x422c72: sqrt_wait_stub(); ST0 = three-term cross ssq
            fVar21 = _area_norm(fVar20, fVar25, comp_a)
            if _trace.enabled("PANSYM_TRACE_AREA_SQ"):
                with open(_trace.path("PANSYM_TRACE_AREA_SQ"), "a") as _af:
                    _af.write(_ajson.dumps({
                        "e0_i": e0_i, "comp_g": _hx(fVar20),
                        "comp_f": _hx(fVar25), "comp_a": _hx(comp_a),
                        "sqrt_arg": _hx(comp_a * comp_a
                                        + (fVar25 * fVar25
                                           + fVar20 * fVar20)),
                        "sqrt_result": _hx(fVar21),
                    }) + "\n")
            iVar10 = group_size_table.value
            local_114 = fVar21
            # 0x422bb5-0x422bca: row_point_counts[e0_i + 0x168] == 3 ->
            #                   alternate value
            if row_point_counts[_i32(e0_i + 0x168)] == 3:
                local_114 = ((local_134 - local_f4) - local_fc) \
                    * _DAT_0047a9d8.value
            # 0x422bd0-0x422be7: clamp small values to 1.0
            if local_114 < _DAT_0047aaf8.value:
                local_114 = C_ONE
            load_store_row[dc_i] = local_114
            local_ec = 0
            force_strip[_i32(e4_i - 0x4ec)] = C_ONE / local_114
            force_strip[_i32(e4_i - 0x5a0)] = C_ZERO
            force_strip[_i32(e4_i - 0x924)] = C_ZERO
            force_strip[_i32(e4_i - 0xb40)] = C_ZERO
            force_strip[_i32(e4_i - 0x870)] = C_ZERO
            force_strip[_i32(e4_i - 0x9d8)] = C_ZERO
            force_strip[_i32(e4_i - 0xa8c)] = C_ZERO
            # 0x422c06-0x422d53: per-row FUN_0040bb55 fill loop ----
            # local_f4 cursors (set at the native loop head 0x422d72-0x422d7c
            # when the loop runs; defined here so the per-point section
            # below can reuse the slot like the native frame does)
            # 0x422d66: LEA EBX,[0x24e2e04] re-anchors the walk pointer to
            # row_point_counts[0] at EVERY main-loop iteration (inside the
            # loop body, before the 0x422d72 loop head); the port carried
            # e0_i across iterations, so main iter 2+ read counts starting
            # at T[1+e0_i] and the last sub-iter saw rows=0 (evidence:
            # validation/debug/group_table_read_20261125/: native cdb hits
            # 1&3 both read 0x24e2e04, hits 2&4 read 0x24e2e08; port dump
            # f4_lo = 0,1,1,2 vs native-equivalent 0,1,0,1).
            f4_lo = 0            # local_f4._0_4_ = &row_point_counts[0]
            # 2026-11-25 cycle-6 FIX (cdb-verified): the converter outer
            # loop count is native ds:[0x24e2e00] = group_size_table
            # (0x422cec: mov eax,[0x24e2e00]; 0x422cfe: [ebp-0xec]=eax;
            # loop tail 0x422fb3-0x422fc8 dec/jg 0x422d72).  The port used
            # iVar10 (= local_c.lo + local_e8, a computed geometry index
            # from 0x422a41-0x422a72), running the converter ~40x too often
            # (201 vs 5 calls at the table-A site) and misplacing the
            # stream->table conversions.  iVar10 is re-assigned at the
            # inner-fill loop head below, so this is safe.
            f4_hi = group_size_table.value
            if 0 < group_size_table.value:
                while True:
                    # local_c = CONCAT44(*local_f4, local_c.lo): hi = count
                    local_c.hi = row_point_counts[f4_lo]
                    p_e8 = _Ptr32(local_e8)
                    p_c4 = _Ptr32(local_c.hi)   # (int)&local_c + 4
                    # env-gated cycle-7 evidence hook (inert without env):
                    # dump each converted table row-0 right after its
                    # converter call, for native comparison at
                    # 0x422da9/0x422dc7/0x422de5.
                    _cvt_log = _trace.path("PANSYM_DUMP_CVT")

                    def _cvt_dump(_tab, _base):
                        if not _cvt_log:
                            return
                        import json as _cjson
                        _n = int(local_e8)
                        _rec = {
                            "call": pressure_force_moment_integrate._cvt_call
                            if hasattr(pressure_force_moment_integrate,
                                       "_cvt_call") else 0,
                            "iter": pressure_force_moment_integrate._cvt_iter
                            if hasattr(pressure_force_moment_integrate,
                                       "_cvt_iter") else 0,
                            "tab": _tab,
                            "cols": _n,
                            "rows": local_c.hi,
                            "f4_lo": f4_lo,
                            "row": [
                                influence_mirror_matrix[
                                    _i32(_base + k)]
                                for k in range(min(max(_n, 0), 64))],
                        }
                        # cycle-30 evidence hook (env-gated, inert without
                        # PANSYM_DUMP_CVT_FULL): dump the FULL converted
                        # table (rows*100 elements) for native comparison
                        # at 0x422da9/0x422dc7/0x422de5.
                        if _trace.enabled("PANSYM_DUMP_CVT_FULL"):
                            _rec["full"] = [
                                influence_mirror_matrix[_i32(_base + k)]
                                for k in range(min(max(local_c.hi, 0), 200)
                                               * 100)]
                        pressure_force_moment_integrate._cvt_call = _rec[
                            "call"] + 1
                        try:
                            from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_cbs as _utcs
                            _cb2 = _utcs[7]
                            if _cb2 is not None:
                                _rec["cb2_0x90"] = _cb2.get32(0x90)
                                _c2 = _cb2.get_ptr(0x2C)
                                if (isinstance(_c2, tuple) and len(_c2) >= 3
                                        and isinstance(_c2[2], int)):
                                    _rec["cb2_cur_off"] = _c2[2]
                        except Exception as _e:
                            _rec["cb2_err"] = repr(_e)
                        with open(_cvt_log, "a") as _cf:
                            _cf.write(_cjson.dumps(_rec) + "\n")

                    FUN_0040bb55(converter_selector_cell, coefficient_table_a,
                                 p_e8, p_c4)
                    _cvt_dump("a", 100)
                    FUN_0040bb55(converter_selector_cell, coefficient_table_b,
                                 p_e8, p_c4)
                    _cvt_dump("b", 10100)
                    FUN_0040bb55(converter_selector_cell, coefficient_table_c,
                                 p_e8, p_c4)
                    _cvt_dump("c", 20100)
                    if _cvt_log:
                        pressure_force_moment_integrate._cvt_iter = (
                            getattr(pressure_force_moment_integrate,
                                    "_cvt_iter", 0) + 1)
                    # local_fc = CONCAT44(local_c.hi, local_fc.lo)
                    fc_hi = local_c.hi
                    if 0 < local_c.hi:
                        # native local_fc.lo (=[EBP-0xf8]) is a BYTE offset
                        # into the influence plane: LEA EAX,[EAX+0x1dcae60]
                        # at 0x422e50 with EAX=0x320 -> 0x1dcb180 (= mA
                        # base); row-end ADD EDI,0x320 at 0x422f83
                        # (0x422f7d-0x422f8a).  0x320 bytes = 100 float64
                        # elements -> element index 100, advancing 100/row.
                        fc_lo = 100            # local_fc._0_4_ = 0x320 (bytes)
                        pdVar8_i = local_ec    # &element_scale_weights+local_ec
                        flag_le4 = 1 if int(local_e8) < 4 else 0
                        iVar10 = local_c.hi
                        while True:
                            pdVar8_i = _i32(pdVar8_i + 1)
                            if 0 < int(local_e8):
                                fVar21 = element_scale_weights[pdVar8_i]
                                pdVar18_i = fc_lo      # &influence_mirror+fc_lo
                                pdVar9_i = fc_lo
                                puVar14 = local_e8     # column counter
                                pdVar16_i = local_c.lo  # &flow_accum_matrix+..
                                pdVar15_i = local_c.lo
                                # 2026-11-25 cycle-6 FIX: the old rendering
                                # `int(local_e8) < 4 == 0` is a PYTHON
                                # CHAINED COMPARISON ((x<4) and (4==0)) ->
                                # ALWAYS FALSE, so the entire ×4 fill never
                                # executed.  Native flag is SETLE (cols<=3)
                                # and the unrolled path runs iff flag==0
                                # (0x40bd93-0x40bdb9), i.e. cols > 3.
                                if not (int(local_e8) <= 3):
                                    # unrolled-by-4 fill (0x422e63-0x422f3d);
                                    # 12 native stores per group, kept 1:1
                                    while True:
                                        # 2026-11-25 cycle-11 FIX (cdb-verified
                                        # at 0x422e65): the group loop counter
                                        # steps by FOUR columns per iteration
                                        # (native `sub ebx,0x4`); the port
                                        # stepped by 1, so with 58 cols it ran
                                        # 55 iterations per row instead of the
                                        # native 14, writing mirror columns
                                        # 56..219 into flow_accum slots the
                                        # native never touches (evidence:
                                        # validation/debug/rowfill_fpu_20261125/
                                        # port trace 3190 groups/sub-iter vs
                                        # native 812 cdb hits at 0x422e63).
                                        puVar14 = _i32(puVar14 + -4)
                                        pdVar18_i = _i32(pdVar9_i + 4)
                                        pdVar16_i = _i32(pdVar15_i + 4)
                                        # env-gated cycle-11 evidence hook
                                        # (inert without env): dump the 12
                                        # product-sum inputs (mirror m, scale
                                        # weight w, accumulator a_in) of each
                                        # unrolled fill group, for native cdb
                                        # comparison at 0x422e63
                                        # (validation/debug/rowfill_fpu_20261125/).
                                        _fill_off_m = (0, 10000, 20000, 1,
                                                       10001, 20001, 2,
                                                       10002, 20002, 3,
                                                       10003, 20003)
                                        _fill_off_a = (1, 2000, 3999, 2,
                                                       2001, 4000, 3,
                                                       2002, 4001, 4,
                                                       2003, 4002)
                                        if _cvt_log:
                                            _fill_m = [
                                                influence_mirror_matrix[
                                                    _i32(pdVar9_i + _o)]
                                                for _o in _fill_off_m]
                                            _fill_a_in = [
                                                flow_accum_matrix[
                                                    _i32(pdVar15_i + _o)]
                                                for _o in _fill_off_a]
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 1)] = (
                                            influence_mirror_matrix[pdVar9_i]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 1)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 2000)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 10000)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 2000)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 3999)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 20000)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 3999)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 2)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 1)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 2)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 0x7d1)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 0x2711)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 0x7d1)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 4000)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 0x4e21)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 4000)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 3)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 2)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 3)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 0x7d2)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 0x2712)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 0x7d2)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 0xfa1)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 0x4e22)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 0xfa1)])
                                        flow_accum_matrix[pdVar16_i] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 3)]
                                            * fVar21
                                            + flow_accum_matrix[pdVar16_i])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 0x7d3)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 0x2713)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 0x7d3)])
                                        flow_accum_matrix[
                                            _i32(pdVar15_i + 0xfa2)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar9_i + 0x4e23)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar15_i + 0xfa2)])
                                        if _cvt_log:
                                            # stored results (a_out) of this
                                            # group: the port's f64 evaluation
                                            # now resident in the accum slots
                                            # (native results are captured at
                                            # 0x422f38 by cdb, same slots).
                                            # NOTE: unique alias _filljson -
                                            # a later 'import json as _json'
                                            # in this function body would
                                            # otherwise shadow the module-level
                                            # alias here (UnboundLocalError).
                                            import json as _filljson
                                            _fill_rec = {
                                                "event": "fill",
                                                "iter": getattr(
                                                    pressure_force_moment_integrate,
                                                    "_cvt_iter", 0),
                                                "row": int(fc_hi - iVar10),
                                                "grp": (int(local_e8)
                                                        - int(puVar14) - 1)
                                                // 4,
                                                "mi": int(pdVar9_i),
                                                "ai": int(pdVar15_i),
                                                "w": struct.pack(
                                                    "<d", fVar21).hex(),
                                                "m": [struct.pack(
                                                    "<d", _v).hex()
                                                    for _v in _fill_m],
                                                "a_in": [struct.pack(
                                                    "<d", _v).hex()
                                                    for _v in _fill_a_in],
                                                "a_out": [struct.pack(
                                                    "<d", flow_accum_matrix[
                                                        _i32(pdVar15_i + _o)]
                                                    ).hex()
                                                    for _o in _fill_off_a],
                                            }
                                            with open(_cvt_log, "a") as _ff:
                                                _ff.write(_filljson.dumps(
                                                    _fill_rec) + "\n")
                                        pdVar9_i = pdVar18_i
                                        pdVar15_i = pdVar16_i
                                        if not (3 < puVar14):
                                            break
                                    if int(puVar14) < 1:
                                        pass   # goto LAB_00422f7d
                                    else:
                                        while True:  # remainder 0x422f42+
                                            puVar14 = _i32(puVar14 + -1)
                                            pdVar9_i = _i32(pdVar16_i + 1)
                                            flow_accum_matrix[pdVar9_i] = (
                                                influence_mirror_matrix[
                                                    pdVar18_i] * fVar21
                                                + flow_accum_matrix[pdVar9_i])
                                            flow_accum_matrix[
                                                _i32(pdVar16_i + 2000)] = (
                                                influence_mirror_matrix[
                                                    _i32(pdVar18_i + 10000)]
                                                * fVar21
                                                + flow_accum_matrix[
                                                    _i32(pdVar16_i + 2000)])
                                            flow_accum_matrix[
                                                _i32(pdVar16_i + 3999)] = (
                                                influence_mirror_matrix[
                                                    _i32(pdVar18_i + 20000)]
                                                * fVar21
                                                + flow_accum_matrix[
                                                    _i32(pdVar16_i + 3999)])
                                            pdVar18_i = _i32(pdVar18_i + 1)
                                            pdVar16_i = pdVar9_i
                                            if not (0 < int(puVar14)):
                                                break
                                else:
                                    while True:  # small-count scalar loop
                                        puVar14 = _i32(puVar14 + -1)
                                        pdVar9_i = _i32(pdVar16_i + 1)
                                        flow_accum_matrix[pdVar9_i] = (
                                            influence_mirror_matrix[
                                                pdVar18_i] * fVar21
                                            + flow_accum_matrix[pdVar9_i])
                                        flow_accum_matrix[
                                            _i32(pdVar16_i + 2000)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar18_i + 10000)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar16_i + 2000)])
                                        flow_accum_matrix[
                                            _i32(pdVar16_i + 3999)] = (
                                            influence_mirror_matrix[
                                                _i32(pdVar18_i + 20000)]
                                            * fVar21
                                            + flow_accum_matrix[
                                                _i32(pdVar16_i + 3999)])
                                        pdVar18_i = _i32(pdVar18_i + 1)
                                        pdVar16_i = pdVar9_i
                                        if not (0 < int(puVar14)):
                                            break
                            # LAB_00422f7d:
                            iVar10 = _i32(iVar10 + -1)
                            fc_lo = _i32(fc_lo + 100)   # +0x320 bytes/row
                            if not (0 < iVar10):
                                break
                    # env-gated cycle-10 evidence hook (inert without env):
                    # trace the converter accumulator [EBP-0xe8] (= local_ec,
                    # native 0x422e0b read / 0x422fa4-0x422fba add) so the
                    # accumulated addend (row count vs sub-loop counter) can
                    # be compared against native cdb captures.
                    if _cvt_log:
                        import json as _ecjson
                        with open(_cvt_log, "a") as _ecf:
                            _ecf.write(_ecjson.dumps({
                                "event": "acc",
                                "iter": getattr(
                                    pressure_force_moment_integrate,
                                    "_cvt_iter", 0),
                                "local_ec_before": local_ec,
                                "addend_fc_hi": fc_hi,
                                "rows_local_c_hi": local_c.hi,
                            }) + "\n")
                    local_ec = _i32(local_ec + fc_hi)
                    f4_lo = _i32(f4_lo + 1)
                    f4_hi = _i32(f4_hi + -1)
                    if not (0 < f4_hi):
                        break

            # 0x422d5c-0x422e2e: debug print of row data (if enabled) ----
            if 0 < debug_report_enable.value:
                if local_40 != 0:
                    # FUN_00444f80(local_60, 0x42, 0x784ff00, &0x47a8e8,
                    #              &local_f4, &0x4820e0); local_f4 dword view
                    lf4 = [local_d8]
                    local_60 = [0]
                    FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a8e8,
                                 lf4, DAT_004820e0)
                    lf4 = [row_point_counts[_i32(e0_i + 0x168)]]
                    FUN_004455e0(local_60, DAT_0047a8e8, lf4)
                    lf4 = [local_114]
                    FUN_004455e0(local_60, DAT_0047a90c, lf4)
                    lf4 = [local_e8]
                    FUN_004455e0(local_60, DAT_0047a8e0, lf4)

                if local_40 != 0:
                    # FUN_00444f80(local_60, 0x42, 0x784ff00, &0x47a9d4, 0,
                    #              &0x482024)
                    FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a9d4,
                                 0, DAT_00482024)

            # ---- 0x422e31-0x423741: per-point force/moment integration ----
            local_ec = local_e8
            f4_lo = f4_lo          # local_f4._0_4_ (advanced pointer)
            f4_hi = 1              # local_f4 = CONCAT44(1, local_f4._0_4_)
            if 0 < int(local_e8):
                local_114 = local_14 * local_24      # @ -0x110 slot
                f4_lo = local_c.lo   # &point_weight_row + local_c.lo (element)
                local_124 = local_1c * local_24      # @ -0x120 slot
                fc_hi = local_c.lo   # &point_load_row + local_c.lo (element)
                fc_lo = local_c.lo   # &panel_cp_row + local_c.lo (element)
                pdVar8_i = local_c.lo        # &flow_accum_matrix + local_c.lo
                piVar17_i = local_c.lo       # &point_flag_row + local_c.lo*4
                pdVar18_i = local_c.lo       # &panel_normal_row + local_c.lo
                while True:  # do .. while (0 < local_ec)
                    iVar10 = fc_hi           # local_fc._4_4_ (0x2643e18 idx)
                    iVar13 = f4_lo           # local_f4._0_4_ (0xd739b8 idx)
                    pdVar16_i = _i32(pdVar8_i + 1)
                    pdVar9_i = _i32(fc_hi + 1)      # (double*)(fc.hi + 8)
                    pdVar15_i = _i32(f4_lo + 1)     # (double*)(f4.lo + 8)
                    f4_lo = pdVar15_i               # local_f4.lo := pdVar15
                    piVar1_i = _i32(piVar17_i + 1)
                    pdVar2_i = _i32(pdVar18_i + 1)
                    fc_hi = pdVar9_i                # local_fc.hi := pdVar9
                    fc_lo = _i32(fc_lo + 1)         # local_fc.lo += 1 elem
                    # 0x423188-0x4231e5: optional strip adds (strip_add_flag_a);
                    # sources read through the PRE-bump cursors iVar13 /
                    # iVar10 (= +1999 / +3998 elements past the bump, per
                    # the [EDX+0x3e78] / [ECX+0x7cf0] listings)
                    if strip_add_flag_a.value != 0:
                        flow_accum_matrix[pdVar16_i] = (
                            flow_accum_matrix[pdVar16_i]
                            + point_weight_row[pdVar15_i])
                        flow_accum_matrix[_i32(pdVar8_i + 2000)] = (
                            flow_accum_matrix[_i32(pdVar8_i + 2000)]
                            + point_weight_row[_i32(iVar13 + 2000)])
                        flow_accum_matrix[_i32(pdVar8_i + 3999)] = (
                            flow_accum_matrix[_i32(pdVar8_i + 3999)]
                            + point_weight_row[_i32(iVar13 + 3999)])
                    # 0x4231e7-0x423229: optional strip adds (strip_add_flag_b)
                    if strip_add_flag_b.value != 0:
                        flow_accum_matrix[pdVar16_i] = (
                            flow_accum_matrix[pdVar16_i]
                            + point_load_row[pdVar9_i])
                        flow_accum_matrix[_i32(pdVar8_i + 2000)] = (
                            flow_accum_matrix[_i32(pdVar8_i + 2000)]
                            + point_load_row[_i32(iVar10 + 2000)])
                        flow_accum_matrix[_i32(pdVar8_i + 3999)] = (
                            flow_accum_matrix[_i32(pdVar8_i + 3999)]
                            + point_load_row[_i32(iVar10 + 3999)])
                    # 0x42322c-0x42329b: velocity vector and its norm
                    local_12c = (freestream_magnitude.value * local_114
                                 + flow_accum_matrix[pdVar16_i])
                    local_134 = (freestream_magnitude.value * local_124
                                 + flow_accum_matrix[_i32(pdVar8_i + 2000)])
                    local_13c = (freestream_magnitude.value * local_2c
                                 + flow_accum_matrix[_i32(pdVar8_i + 3999)])
                    fVar21 = (local_12c * local_12c
                              + local_134 * local_134)
                    local_144 = local_13c * local_13c + fVar21
                    # 0x4232a2-0x4232b6: sqrt_wait_stub(); VERIFY iteration-21
                    # FIX (capstone-verified 0x42322c-0x4232b6): the FFREE
                    # chain leaves the three-term velocity ssq in ST0:
                    # local_144 = local_13c^2 + local_12c^2 + local_134^2.
                    # Result stored at local_fc.hi + 0xbb68 (+0x176d elems)
                    fVar21 = sqrt_wait_stub(local_144)
                    point_load_row[_i32(fc_hi + 0x176d)] = fVar21
                    if _trace.enabled("PANSYM_TRACE_VROW"):
                        # 2026-11-25 cycle-4 evidence hook (env-gated):
                        # dump the velocity triple + direction cosines +
                        # flow_accum row + influence_mirror stride planes
                        # for native comparison at 0x4232ed.
                        import json as _json
                        _vr = {"l12c": local_12c, "l134": local_134,
                               "l13c": local_13c, "l114": local_114,
                               "l124": local_124, "l2c": local_2c,
                               "fs": freestream_magnitude.value,
                               "fa0": flow_accum_matrix[pdVar16_i],
                               "fa1": flow_accum_matrix[
                                   _i32(pdVar8_i + 2000)],
                               "fa2": flow_accum_matrix[
                                   _i32(pdVar8_i + 3999)],
                               "l34": local_34,
                               "l144": local_144}
                        _vr["imm_at_pdVar9"] = [
                            influence_mirror_matrix[_i32(pdVar9_i + s)]
                            for s in (0, 10000, 20000)]
                        _vr["imm_base_ae60"] = [
                            influence_mirror_matrix[_i32(s)]
                            for s in range(4)]
                        from pansym.native.arena import image_arena as _ia2
                        _ar2 = _ia2()
                        import struct as _st
                        _vr["native_base_b180"] = [
                            _st.unpack("<d", bytes(
                                _ar2.get((0x1DCB180 + (s * 8) + k) & 0xFFFFFFFF, 0)
                                for k in range(8)))[0]
                            for s in range(4)]
                        if not hasattr(pressure_force_moment_integrate,
                                       "_streams_dumped"):
                            pressure_force_moment_integrate._streams_dumped = True
                            _c3 = _SI32(0x24E47F0).value
                            _c4 = _SI32(0x24E47F4).value
                            _s3 = _SF32Arr(0xD8CBFC)
                            _s4 = _SF32Arr(0x1CCEFFC)
                            _vr["counter_3"] = _c3
                            _vr["counter_4"] = _c4
                            _vr["stream_3_head"] = [_s3[i]
                                                    for i in range(min(max(0, _c3), 8))]
                            _vr["stream_4_head"] = [_s4[i]
                                                    for i in range(min(max(0, _c4), 8))]
                            _vr["scratch_head"] = [_SF32Arr(0x4B39B4)[i]
                                                   for i in range(8)]
                            _vr["coef_a_head"] = [_SF64Arr(0x1DCB180)[i]
                                                  for i in range(8)]
                        with open(_trace.path("PANSYM_TRACE_VROW"), "a") as _vf:
                            _vf.write(_json.dumps(_vr) + "\n")
                    # 0x4232bc-0x4232e7: dVar3/dVar5/dVar4 dot products
                    dVar3 = local_134 * panel_normal_row[pdVar2_i]
                    dVar5 = local_12c * panel_normal_row[
                        _i32(pdVar18_i - 0x7ce)]
                    dVar4 = local_13c * panel_normal_row[
                        _i32(pdVar18_i + 2000)]
                    # 0x4232ed-0x42360e: local_154 (panel load) selection --
                    # branch polarities verified against the annotated
                    # listing (see header notes).
                    if (math.isnan(local_34) or math.isnan(_DAT_0047a950.value)
                            or ((local_34 < _DAT_0047a950.value)
                                == (local_34 == _DAT_0047a950.value))):
                        # then: load from the local_144 blend / random pool
                        dVar7 = ((C_ONE - local_144) * local_34
                                 * _DAT_0047a940.value + C_ONE)
                        dVar6 = C_ZERO
                        if (math.isnan(dVar7) or math.isnan(dVar6)
                                or ((dVar7 < dVar6) == (dVar7 == dVar6))):
                            # 2026-11-25 cdb capture (native_arms census:
                            # ONLY this store, 0x4233d3, fires - 116/116
                            # rows; all 11 cascade arms 0 hits): native
                            # 0x4233a8-0x4233cb loads 3.5 (0x47a928) and
                            # calls 0x4504ff, whose body 0x46f490 is the x87
                            # POW idiom (FYL2X y*log2(x) + 2^t completion in
                            # the 0x607780=1 WAIT path) with ST0=3.5 and
                            # ST1=dVar7, i.e. it returns dVar7**3.5.
                            # Verified: row 1 (1-0.010716)*0.0245+1 =
                            # 1.024235 -> **3.5 = 1.0874235 -> local_154 =
                            # 1.01962 (archived ou); row 2 -> 0.683127.
                            # The one-argument WAIT stub dropped BOTH the
                            # dVar7 operand and the exponentiation (returned
                            # a constant -> CP printed 0.00000).
                            fVar21 = ((dVar7 ** 3.5 - C_ONE)
                                      / _DAT_0047a920.value) / local_34
                        else:
                            fVar21 = -(_DAT_0047a930.value / local_34)
                        if freestream_magnitude.value < _DAT_0047aaf0.value:
                            fVar21 = ((math_wait_stub_op24(3.5) - C_ONE)
                                      / _DAT_0047a920.value) / local_34
                            # cascade (goto structure of pseudo lines
                            # 541-571 rendered in the verified merged form;
                            # native 0x4245be chain, arm-by-arm equal):
                            #   *piVar1 != 0  -> redraw
                            #   point_flag_row[piVar17+2000] != 0 -> redraw
                            #   iVar10 = point_flag_row[piVar17+3999];
                            #   != 0 -> one more draw
                            if point_flag_row[piVar1_i] != 0:
                                fVar21 = ((math_wait_stub_op24(3.5) - C_ONE)
                                          / _DAT_0047a920.value) / local_34
                            if point_flag_row[_i32(piVar17_i + 2000)] != 0:
                                fVar21 = ((math_wait_stub_op24(3.5) - C_ONE)
                                          / _DAT_0047a920.value) / local_34
                            iVar10 = point_flag_row[
                                _i32(piVar17_i + 3999)]
                            if iVar10 != 0:
                                fVar25 = math_wait_stub_op24(3.5)
                                fVar21 = ((fVar25 - C_ONE)
                                          / _DAT_0047a920.value) / local_34
                        else:
                            # entry when *piVar1 == 0; the first draw is
                            # skipped (fVar21 keeps the dVar7-branch value --
                            # native JMP 0x423456 path leaves it untouched).
                            if point_flag_row[piVar1_i] != 0:
                                fVar21 = ((math_wait_stub_op24(3.5) - C_ONE)
                                          / _DAT_0047a920.value) / local_34
                            if point_flag_row[_i32(piVar17_i + 2000)] != 0:
                                fVar21 = ((math_wait_stub_op24(3.5) - C_ONE)
                                          / _DAT_0047a920.value) / local_34
                            iVar10 = point_flag_row[
                                _i32(piVar17_i + 3999)]
                            if iVar10 != 0:
                                fVar25 = math_wait_stub_op24(3.5)
                                fVar21 = ((fVar25 - C_ONE)
                                          / _DAT_0047a920.value) / local_34
                        local_154 = fVar21
                        if load_blend_enable.value != 0:
                            local_154 = ((local_154 * local_3c)
                                         / (((C_ONE - local_3c) * local_154
                                             * local_3c
                                             * _DAT_0047a9d8.value
                                             + local_3c)))
                    else:
                        # else: load from the load_pool_a/b/c pool.
                        # cascade (pseudo lines 592-611) in the verified
                        # merged form; native JZ/JNZ chains at 0x42332b /
                        # 0x424502, arm-by-arm equal.  The `- local_144`
                        # (pseudo line 612) is hoisted into every native
                        # assignment (load = sq - [EBP-0x140]); applied once
                        # here, which is equivalent because exactly one
                        # assignment survives to this point.
                        local_154 = C_ONE
                        if freestream_magnitude.value < _DAT_0047aaf0.value:
                            # JNP taken: 0x424502 chain (initial sq_a drawn)
                            local_154 = load_pool_a.value * load_pool_a.value
                            if point_flag_row[piVar1_i] != 0:
                                local_154 = load_pool_a.value \
                                    * load_pool_a.value
                            if point_flag_row[_i32(piVar17_i + 2000)] != 0:
                                local_154 = load_pool_b.value \
                                    * load_pool_b.value
                            iVar10 = point_flag_row[
                                _i32(piVar17_i + 3999)]
                            if iVar10 != 0:
                                local_154 = load_pool_c.value \
                                    * load_pool_c.value
                        else:
                            # fall-through: JNZ chain, initial value 1.0
                            if point_flag_row[piVar1_i] != 0:
                                local_154 = load_pool_a.value \
                                    * load_pool_a.value
                            if point_flag_row[_i32(piVar17_i + 2000)] != 0:
                                local_154 = load_pool_b.value \
                                    * load_pool_b.value
                            iVar10 = point_flag_row[
                                _i32(piVar17_i + 3999)]
                            if iVar10 != 0:
                                local_154 = load_pool_c.value \
                                    * load_pool_c.value
                        local_154 = local_154 - local_144
                        if load_blend_enable.value != 0:
                            local_154 = ((local_154 * local_3c)
                                         / (((C_ONE - local_3c) * local_154
                                             * local_3c
                                             * _DAT_0047a9d8.value
                                             + local_3c)))
                    # 0x423456-0x423470: store the panel load (Cp)
                    panel_cp_row[fc_lo] = local_154
                    # 0x423476-0x423614: force/moment accumulation into the
                    # force_strip.  NOTE (assembly authoritative): the first
                    # factor of fVar21 below is native
                    # [EDI+0xffffc188] = pdVar18 - 1998 elements; Ghidra's
                    # pseudo renders it pdVar18[-0xf9d] (off by one row),
                    # which does NOT match the listing.
                    fVar21 = -(panel_normal_row[_i32(pdVar18_i - 0x7ce)]
                               * panel_normal_row[_i32(pdVar18_i + 3999)]
                               * local_154)
                    fVar23 = -(panel_normal_row[pdVar2_i]
                               * panel_normal_row[_i32(pdVar18_i + 3999)]
                               * local_154)
                    fVar25 = -(panel_normal_row[_i32(pdVar18_i + 2000)]
                               * panel_normal_row[_i32(pdVar18_i + 3999)]
                               * local_154)
                    force_strip[_i32(e4_i - 0x5a0)] = (
                        fVar21 + force_strip[_i32(e4_i - 0x5a0)])
                    fVar22 = panel_normal_row[_i32(pdVar18_i - 0xf9d)]
                    in_ST5 = panel_normal_row[_i32(pdVar18_i - 0x176c)]
                    force_strip[_i32(e4_i - 0x654)] = (
                        ((fVar22 - local_11c) * fVar23
                         + force_strip[_i32(e4_i - 0x654)])
                        - (in_ST5 - local_10c) * fVar25)
                    in_ST4 = panel_normal_row[_i32(pdVar18_i - 0x1f3b)]
                    force_strip[_i32(e4_i - 0x708)] = (
                        ((in_ST4 - local_104) * fVar25
                         + force_strip[_i32(e4_i - 0x708)])
                        - (fVar22 - local_11c) * fVar21)
                    force_strip[_i32(e4_i - 0x7bc)] = (
                        ((in_ST5 - local_10c) * fVar21
                         + force_strip[_i32(e4_i - 0x7bc)])
                        - (in_ST4 - local_104) * fVar23)
                    force_strip[_i32(e4_i - 0x870)] = (
                        ((fVar22 - moment_ref_c.value) * fVar23
                         + force_strip[_i32(e4_i - 0x870)])
                        - (in_ST5 - moment_ref_b.value) * fVar25)
                    force_strip[_i32(e4_i - 0x924)] = (
                        fVar23 + force_strip[_i32(e4_i - 0x924)])
                    fVar20 = ((in_ST4 - moment_ref_a.value) * fVar25
                              + force_strip[_i32(e4_i - 0x9d8)])
                    force_strip[_i32(e4_i - 0x9d8)] = (
                        fVar20 - (fVar22 - moment_ref_c.value) * fVar21)
                    force_strip[_i32(e4_i - 0xb40)] = (
                        fVar25 + force_strip[_i32(e4_i - 0xb40)])
                    fVar21 = ((in_ST5 - moment_ref_b.value) * fVar21
                              + force_strip[_i32(e4_i - 0xa8c)])
                    bVar19 = 0 < debug_report_enable.value
                    force_strip[_i32(e4_i - 0xa8c)] = (
                        fVar21 - (in_ST4 - moment_ref_a.value) * fVar23)
                    # 0x423614-0x423741: per-point debug print (if enabled)
                    if (bVar19 & (local_40 != 0)):
                        # env-gated cycle-32 evidence hook (inert without
                        # PANSYM_TRACE_PNROW): dump the printed X/Y/Z cell
                        # VAs+values and the VN dot-product operands for
                        # native cdb comparison at the 0x423614 print.
                        if _trace.enabled("PANSYM_TRACE_PNROW"):
                            import json as _pnj
                            _pnb = 0x26B2078
                            _rec32 = {
                                "blk": int(local_d8), "pt": int(f4_hi),
                                "x_va": (_pnb + _i32(pdVar18_i - 0x1f3b) * 8) & 0xFFFFFFFF,
                                "y_va": (_pnb + _i32(pdVar18_i - 0x176c) * 8) & 0xFFFFFFFF,
                                "z_va": (_pnb + _i32(pdVar18_i - 0xf9d) * 8) & 0xFFFFFFFF,
                                "x": panel_normal_row[_i32(pdVar18_i - 0x1f3b)],
                                "y": panel_normal_row[_i32(pdVar18_i - 0x176c)],
                                "z": panel_normal_row[_i32(pdVar18_i - 0xf9d)],
                                "u": local_12c, "v": local_134, "w": local_13c,
                                "cp": local_154,
                                "vn": dVar4 + dVar5 + dVar3,
                                "nx": panel_normal_row[pdVar2_i],
                                "ny": panel_normal_row[_i32(pdVar18_i - 0x7ce)],
                                "nz": panel_normal_row[_i32(pdVar18_i + 2000)],
                                "nx_va": (_pnb + pdVar2_i * 8) & 0xFFFFFFFF,
                                "ny_va": (_pnb + _i32(pdVar18_i - 0x7ce) * 8) & 0xFFFFFFFF,
                                "nz_va": (_pnb + _i32(pdVar18_i + 2000) * 8) & 0xFFFFFFFF,
                            }
                            with open(_trace.path("PANSYM_TRACE_PNROW"),
                                      "a") as _pf:
                                _pf.write(_pnj.dumps(_rec32) + "\n")
                        # item cell = &local_f4 (the per-point counter
                        # local_f4._4_4_, incremented at 0x423741)
                        lp = [f4_hi]
                        local_60 = [0]
                        FUN_00444f80(local_60, 0x42, 0x784FF00,
                                     DAT_0047a8e8, lp, DAT_00481f6c)
                        lp = [panel_normal_row[
                            _i32(pdVar18_i - 0x1f3b)]]
                        FUN_004455e0(local_60, DAT_0047a90c, lp)
                        lp = [panel_normal_row[
                            _i32(pdVar18_i - 0x176c)]]
                        FUN_004455e0(local_60, DAT_0047a90c, lp)
                        lp = [panel_normal_row[
                            _i32(pdVar18_i - 0xf9d)]]
                        FUN_004455e0(local_60, DAT_0047a90c, lp)
                        lp = [local_12c]
                        FUN_004455e0(local_60, DAT_0047a90c, lp)
                        lp = [local_134]
                        FUN_004455e0(local_60, DAT_0047a90c, lp)
                        lp = [local_13c]
                        FUN_004455e0(local_60, DAT_0047a90c, lp)
                        lp = [local_154]
                        FUN_004455e0(local_60, DAT_0047a90c, lp)
                        lp = [dVar4 + dVar5 + dVar3]
                        FUN_004455e0(local_60, DAT_0047a8d8, lp)
                    # 0x423741-0x423766: advance the per-point cursors
                    local_ec = _i32(local_ec + -1)
                    f4_hi = _i32(f4_hi + 1)      # local_f4.hi += 1
                    f4_lo = _i32(f4_lo + 1)      # local_f4.lo += 1 elem
                    pdVar8_i = pdVar16_i
                    piVar17_i = piVar1_i
                    pdVar18_i = pdVar2_i
                    if not (0 < int(local_ec)):
                        break

            # ---- 0x423766-0x4238ff: six accumulator updates + cursor
            #      advance (do-while tail of the main loop) ----
            acc_ac = acc_ac + force_strip[_i32(e4_i - 0x5a0)]
            acc_c4 = acc_c4 + force_strip[_i32(e4_i - 0x870)]
            acc_b4 = acc_b4 + force_strip[_i32(e4_i - 0x924)]
            acc_cc = acc_cc + force_strip[_i32(e4_i - 0x9d8)]
            local_c.lo = _i32(local_c.lo + local_e8)
            acc_bc = acc_bc + force_strip[_i32(e4_i - 0xb40)]
            local_d8 = _i32(local_d8 + 1)
            acc_d4 = acc_d4 + force_strip[_i32(e4_i - 0xa8c)]
            dc_i = _i32(dc_i + 1)
            e0_i = _i32(e0_i + 1)
            e4_i = _i32(e4_i + 1)
            local_64 = _i32(local_64 + -1)
            if not (0 < local_64):
                break

    # ---- 0x4238ff-0x42391f: report separator (if local_40) ----
    if local_40 != 0:
        if _trace.enabled("PANSYM_TRACE_VEL"):
            from pansym.native.arena import image_arena as _ia2
            _ar2 = _ia2()
            _rdq2 = lambda va: struct.unpack("<d", bytes(
                _ar2.get((va + k) & 0xFFFFFFFF, 0) for k in range(8)))[0]
            _nz = 0
            _first = -1
            for _i in range(11600):
                if _rdq2(0x26382A0 + _i * 8) != 0.0:
                    _nz += 1
                    if _first < 0:
                        _first = _i
            _infl_scan = [0, -1, []]
            for _i in range(30000):
                _iv = _rdq2(0x1DCAE60 + _i * 8)
                if _iv != 0.0:
                    _infl_scan[0] += 1
                    if _infl_scan[1] < 0:
                        _infl_scan[1] = _i
                    if len(_infl_scan[2]) < 8:
                        _infl_scan[2].append((_i, _iv))
            _v = {"fs": _rdq2(0x2673508), "flow_nz": _nz, "flow_first": _first,
                  "flow_head": [_rdq2(0x26382A0 + e * 8) for e in range(8)],
                  "flow_mid": [_rdq2(0x26382A0 + 2000 * 8 + e * 8)
                               for e in range(8)],
                  "infl_mirror_head": [_rdq2(0x1DCAE60 + e * 8)
                                       for e in range(4)],
                  "esw_head": [_rdq2(0x261CD58 + e * 8) for e in range(4)],
                  "cd60_row0": [_rdq2(0x261CD60 + e * 8) for e in range(6)],
                  "infl_nz_scan": _infl_scan[0], "infl_first": _infl_scan[1],
                  "infl_vals": _infl_scan[2],
                  "flow_full": [_rdq2(0x26382A0 + e * 8) for e in range(116)]}
            with open(_trace.path("PANSYM_TRACE_VEL"), "a") as _vf:
                _vf.write("VEL2 %r\n" % (_v,))
        FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a9d4,
                     0, DAT_00481e6c)

    # ---- 0x42391f-0x423bcf: per-row resultant store into row_resultant_row
    local_c.hi = 1                              # local_c._4_4_ = 1
    if 0 < group_size_table.value:
        res_i = 0        # &row_resultant_row
        local_c.lo = 0   # &row_selector_row (int element index)
        local_c.hi = 1
        p8b_i = 0        # pdVar8 = &force_strip_b
        iVar10 = group_size_table.value
        while True:
            local_14 = force_strip_b[p8b_i]             # @ EBP-0x10 reuse
            local_1c = force_strip_b[_i32(p8b_i - 900)]
            local_24 = force_strip_b[_i32(p8b_i - 0x5a0)]
            if local_40 != 0:
                # 0x42398a-0x423b04: debug print of the row data
                l2c = [local_c.hi]
                local_60 = [0]
                FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a8e8,
                             l2c, DAT_00481e14)
                l2c = [local_14]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                l2c = [local_1c]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                l2c = [local_24]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                l2c = [-(pass_count_total.value
                         * force_strip_b[_i32(p8b_i - 0x2d0)])
                        / dyn_pressure_cell.value]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                l2c = [(pass_count_total.value
                        * force_strip_b[_i32(p8b_i - 0x438)])
                       / dyn_pressure_cell.value]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                l2c = [force_strip_b[_i32(p8b_i - 0x4ec)]]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                l2c = [local_14 * force_strip_b[_i32(p8b_i + 0xb4)]]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                l2c = [local_1c * force_strip_b[_i32(p8b_i + 0xb4)]]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                l2c = [local_24 * force_strip_b[_i32(p8b_i + 0xb4)]]
                FUN_004455e0(local_60, DAT_0047a90c, l2c)
                # dword item: *(undefined4*)local_c = row_selector_row[..]
                l2c = [row_selector_row[local_c.lo]]
                FUN_004455e0(local_60, DAT_0047a8e0, l2c)
            # 0x423b04-0x423b31: *pdVar18 = (local_24*0.0 - local_74*
            #                   local_14 + local_6c*local_1c) *
            #                   pdVar8[0xb4]
            row_resultant_row[res_i] = (
                (local_24 * C_ZERO + -(local_74 * local_14)
                 + local_6c * local_1c)
                * force_strip_b[_i32(p8b_i + 0xb4)])
            fVar23 = local_24
            # 0x423b36-0x423b61: sqrt_wait_stub(); cycle-34 evidence
            # (validation/debug/nbl_cn_20261127/): ST0 = local_24^2 +
            # (local_14^2 + local_1c^2) — THREE terms. Raw bytes:
            # 0x423b3a fld [ebp-0x18]; 0x423b3f fmul st,st(0) (l1c^2);
            # 0x423b41 fld [ebp-0x10]; 0x423b46 fmul st,st(2) (l14^2);
            # 0x423b48 faddp st(1),st -> S = l1c^2 + l14^2;
            # 0x423b4a fld [ebp-0x20]; 0x423b4f fmul st,st(2) (l24^2);
            # 0x423b51 fadd st,st(1) -> ST0 = l24^2 + S; the ffree chain
            # 0x423b53-0x423b5f clears st(1..7) only. cdb captures: row-1
            # inputs l14=0xbf9631d3ab0bc845, l1c=0x4015dc7162e245e9,
            # l24=0x3fa773eb30cafbab -> stored CN 0x4015dcaef8ed5d39
            # (native_tbl.log/native_arg.log); binary64-stepwise
            # three-term replay matches both rows bit-exactly; the old
            # two-term reading reproduces the pre-fix port value.
            # Strip store at force_strip_b[p8b_i + 0x654].
            fVar21 = _strip_norm(local_14, local_1c, local_24)
            force_strip_b[_i32(p8b_i + 0x654)] = fVar21
            local_c.hi = _i32(local_c.hi + 1)
            local_c.lo = _i32(local_c.lo + 1)
            res_i = _i32(res_i + 1)
            p8b_i = _i32(p8b_i + 1)
            iVar10 = _i32(iVar10 + -1)
            if not (0 < iVar10):
                break

    # ---- 0x423bcf-0x423bef: report separator (if local_40) ----
    if local_40 != 0:
        FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a9d4,
                     0, DAT_00481d84)

    # ---- 0x423bef-0x423fa3: per-row load report (selector-dependent) ----
    local_c.hi = 1
    if 0 < group_size_table.value:
        p8c_i = 0        # pdVar8 = &force_strip_c
        local_c.lo = 0   # &load_store_row (element index)
        local_c.hi = 1
        piVar17_i = 0    # &row_selector_row
        iVar10 = group_size_table.value
        while True:
            if (local_40 != 0) and (row_selector_row[piVar17_i] == 1):
                # 0x423c20-0x423da2: *piVar17 == 1 form
                l14 = [local_c.hi]
                local_60 = [0]
                FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a8e8,
                             l14, DAT_00481d2c)
                l14 = [-(pass_count_total.value * force_strip_c[p8c_i])
                       / dyn_pressure_cell.value]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [(pass_count_total.value
                        * force_strip_c[_i32(p8c_i - 0xb4)])
                       / dyn_pressure_cell.value]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i - 0x168)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i + 0x708)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i + 0x21c)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [load_store_row[local_c.lo]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i + 0x5a0)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i + 0x4ec)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i + 0x654)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [row_selector_row[piVar17_i]]
                FUN_004455e0(local_60, DAT_0047a8e0, l14)
            if (local_40 != 0) and (row_selector_row[piVar17_i] != 1):
                # 0x423ddc-0x423f5b: *piVar17 != 1 form
                l14 = [local_c.hi]
                local_60 = [0]
                FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a8e8,
                             l14, DAT_00481d2c)
                l14 = [-(pass_count_total.value * force_strip_c[p8c_i])
                       / dyn_pressure_cell.value]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [(pass_count_total.value
                        * force_strip_c[_i32(p8c_i - 0xb4)])
                       / dyn_pressure_cell.value]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i - 0x168)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i + 0x708)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [force_strip_c[_i32(p8c_i + 0x21c)]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [load_store_row[local_c.lo]]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [(force_strip_c[_i32(p8c_i + 0x438)]
                        + force_strip_c[_i32(p8c_i + 0x5a0)])
                       * _DAT_0047a9d8.value]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [(force_strip_c[_i32(p8c_i + 900)]
                        + force_strip_c[_i32(p8c_i + 0x4ec)])
                       * _DAT_0047a9d8.value]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [(force_strip_c[_i32(p8c_i + 0x2d0)]
                        + force_strip_c[_i32(p8c_i + 0x654)])
                       * _DAT_0047a9d8.value]
                FUN_004455e0(local_60, DAT_0047a90c, l14)
                l14 = [row_selector_row[piVar17_i]]
                FUN_004455e0(local_60, DAT_0047a8e0, l14)
            local_c.hi = _i32(local_c.hi + 1)
            local_c.lo = _i32(local_c.lo + 1)
            p8c_i = _i32(p8c_i + 1)
            piVar17_i = _i32(piVar17_i + 1)
            iVar10 = _i32(iVar10 + -1)
            if not (0 < iVar10):
                break

    # ---- 0x423fc2-0x4240ba: final totals report + axis transform ----
    FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a9d4,
                 0, DAT_00481cd0)
    # 0x4240c0-0x424129: normalize the six accumulators by the ref length
    fVar25 = state_scale_divisor.value
    local_60 = [0]
    # local_3c here is a (length, pointer) format token CONCAT44(0x47aae4,
    # 0xb) -- Ghidra mis-renders it as the tiny double 2.6331e-307 (dword
    # stores at 0x4240e5-0x4240e8).
    _tok = _Pair8(0xB, 0x47AAE4)
    local_c = acc_ac / fVar25
    local_14 = acc_b4 / fVar25
    local_1c = acc_bc / fVar25
    local_24 = -((acc_c4 / pass_count_total.value) / fVar25)
    local_2c = ((acc_cc / pass_count_total.value) / fVar25)
    local_34 = ((acc_d4 / pass_count_total.value) / fVar25)
    # ffree(fVar25) -- stack housekeeping
    FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047aa30,
                 _tok, DAT_004823c8)
    l3c = [state_scale_divisor.value]
    FUN_004455e0(local_60, DAT_0047a8d8, l3c)
    l3c = [local_c]
    local_60 = [0]
    FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a90c,
                 l3c, DAT_00481c08)
    l3c = [local_14]
    FUN_004455e0(local_60, DAT_0047a90c, l3c)
    l3c = [local_1c]
    FUN_004455e0(local_60, DAT_0047a90c, l3c)
    l3c = [(local_24 * pass_count_total.value) / dyn_pressure_cell.value]
    FUN_004455e0(local_60, DAT_0047a90c, l3c)
    l3c = [(local_2c * pass_count_total.value) / dyn_pressure_cell.value]
    FUN_004455e0(local_60, DAT_0047a90c, l3c)
    l3c = [local_34]
    FUN_004455e0(local_60, DAT_0047a8d8, l3c)
    # 0x424163-0x4241e0: the same six values via mode-0x25 call
    local_60 = [0]
    l3c = [local_14]
    FUN_00444f80(local_60, 0x25, 0x784FF00, DAT_0047a90c,
                 l3c, DAT_004823e0)
    l3c = [local_1c]
    FUN_004455e0(local_60, DAT_0047a90c, l3c)
    l3c = [(local_24 * pass_count_total.value) / dyn_pressure_cell.value]
    FUN_004455e0(local_60, DAT_0047a90c, l3c)
    l3c = [(local_2c * pass_count_total.value) / dyn_pressure_cell.value]
    FUN_004455e0(local_60, DAT_0047a90c, l3c)
    l3c = [local_34]
    FUN_004455e0(local_60, DAT_0047a8d8, l3c)
    # 0x424246-0x424323: axis transform of the resultant
    local_3c = ((local_8c * local_c - local_94 * local_14)
                - local_84 * local_1c)
    local_ac = (local_1c * C_ZERO + -(local_c * local_74)
                + local_14 * local_6c)
    local_c = (local_7c * local_1c + -(local_9c * local_c)
               + local_a4 * local_14)
    local_14 = (local_84 * local_34 + local_8c * local_24
                + local_94 * local_2c)
    local_60 = [0]
    local_1c = (local_34 * C_ZERO + local_24 * local_74
                + local_2c * local_6c)
    fVar25 = local_9c * local_24 + local_a4 * local_2c
    local_24 = local_7c * local_34 + fVar25
    FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a9d4,
                 0, DAT_00481c74)
    local_2c = local_3c
    local_60 = [0]
    FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a90c,
                 [local_2c], DAT_00481c08)
    local_2c = local_ac
    FUN_004455e0(local_60, DAT_0047a90c, [local_2c])
    local_2c = local_c
    FUN_004455e0(local_60, DAT_0047a90c, [local_2c])
    local_c = (pass_count_total.value * local_14) / dyn_pressure_cell.value
    FUN_004455e0(local_60, DAT_0047a90c, [local_c])
    local_c = (pass_count_total.value * local_1c) / dyn_pressure_cell.value
    FUN_004455e0(local_60, DAT_0047a90c, [local_c])
    local_c = local_24
    FUN_004455e0(local_60, DAT_0047a8d8, [local_c])
    local_c = float(report_value_a.value)
    local_60 = [0]
    FUN_00444f80(local_60, 0x42, 0x784FF00, DAT_0047a90c,
                 [local_c], DAT_00481c28)
    local_c = float(report_value_b.value)
    FUN_004455e0(local_60, DAT_0047a8d8, [local_c])
    # 0x4244c0-0x4244f9: optional store of the transformed Y-component
    if y_store_gate.value == 0:
        if y_store_selector.value == 1:
            y_component_store_1.value = local_ac
        if y_store_selector.value == 2:
            y_component_store_2.value = local_ac
        if y_store_selector.value == 3:
            y_component_store_3.value = local_ac
    return


FUN_004223f8 = pressure_force_moment_integrate  # legacy alias for callers
