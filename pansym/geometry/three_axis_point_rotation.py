"""three_axis_point_rotation (FUN_0042aa02) — polished translation of
Pansym98.exe code at 0x42aa02.

Native address range: 0x42aa02 .. 0x42acaa (exclusive end), 680 addresses,
15 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042aa02(int *param_1, double *param_2,
                   double *param_3, double *param_4)  [stdcall, RET 0x10]
Callers:           0x42f99e, 0x42b357, 0x40b8dd, 0x440def.
Callees:           none.
Constants:         double@0x47ab50 = 0.0 (the near-zero clamp value,
                   written as the dword pair 0x47ab50/0x47ab54),
                   double@0x47ab10 = 1e-05 (clamp threshold).

Semantics:
  Near-zero clamps the rotation parameter block, then rotates each of the
  param_1-count points (x/y/z taken from the three parallel arrays
  param_2/3/4) through three successive axis rotations about
  (pivot, center_y, center_z) by angles a1/a2/a3, writing the result back
  into the same arrays.  Callers pre-fill the 0x1dc3240 parameter block.

Globals (all @ named addresses, zero-init data; this module owns the
canonical cells — FUN_0042b357 / FUN_0042f99e inject their own instances
into this namespace at call time, the Python equivalent of the shared
native addresses):
  rotation_offset_x @ 0x1dc3240   x offset double (dword pair cell)
  rotation_offset_y @ 0x1dc3248   y offset double
  rotation_offset_z @ 0x1dc3250   z offset double
  rotation_pivot    @ 0x1dc3258   pivot double
  rotation_center_y @ 0x1dc3260   center y (fVar7)
  rotation_center_z @ 0x1dc3268   center z (fVar6)
  rotation_angle_a1 @ 0x1dc3270   angle a1 (FSINCOS)
  rotation_angle_a2 @ 0x1dc3278   angle a2 (FSINCOS)
  rotation_angle_a3 @ 0x1dc3280   angle a3 (FSINCOS)

Parameter model:     param_1 _Cell32 (count, read via .value);
                     param_2/3/4 _F64Arr (element cursor, walked +1 per
                     iteration; written back in place).

Translation notes (preserved verbatim from the raw translation):
- FSINCOS pairs: cos at ST0, sin at ST1 after each FSINCOS (Intel
  semantics: sine replaces ST0, cosine is pushed).  Ghidra's fVar3 =
  fcos(a1), fVar9 = fsin(a1), fVar4 = fcos(a2), fVar10 = fsin(a2),
  fVar12 = fcos(a3), fVar11 = fsin(a3); the intervening FINCSTP/FSTP
  ST(k) stack-shuffle instructions only reposition those values and are
  modelled by the plain Python locals (dVar1 = fVar12 = cos(a3),
  dVar2 = fVar11 = sin(a3), fVar14 = fVar11).
- Clamp arms verified: FABS/FCOMP/AND AH,0x5/JNP at 0x42aa29-0x42aad0 —
  clamp iff ABS(x) < 1e-5 or unordered; Ghidra's `ABS(x) < c` is exact.
- The loop body was cross-checked store-by-store against the listing
  (0x42ab3a-0x42abff): loads x'=rotation_offset_x+param_2[k],
  y'=rotation_offset_y+param_3[k], z'=rotation_offset_z+param_4[k];
  stores *param_4 (0x42ab7a), *param_2 (0x42ab96), *param_3 (0x42aba3)
  in that order, matching the pseudo.
- PRECISION MODEL (evidence-captured, cycle 18, validation/debug/
  fam6_trace_20261126/): the process x87 control word runs with PC=53
  (double precision control, Delphi default CW): FADD/FSUB/FMUL round to
  a 53-bit significand, i.e. plain binary64 — but FSINCOS is NOT subject
  to PC and delivers 64-bit-significand results that FMUL then consumes.
  Replay classification over four native-constrained elements (post-rotation
  fam6[4/5/6] and the group-B round trip) matches PC=53 + RN with
  64-bit-significand sin/cos bit-exactly, and rejects f64-transcendentals
  (the old model, off by 1 ULP), true-80-bit registers (off by 1 ULP on
  the round trip), and RZ/RD/RU rounding modes.  Therefore sin/cos are
  computed correctly rounded to a 64-bit significand (double-double hi/lo
  pairs) and every data*transcendental product uses an fma-based
  single-rounding binary64 multiply (_mul53); all sums stay plain f64.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0042aa02.py`` to
``pansym/geometry/three_axis_point_rotation.py`` (deep-refactor step 21,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042aa02.py``
is now a module-alias transition shim resolving to this
module object."""

import math
import struct
import decimal
from functools import lru_cache

# Deep-refactor step 18 (ARCHITECTURE 2.11 consolidation): the
# 64-bit-significand helpers (_D2, _PI_DEC, _decimal_ctx/prec=120,
# _rn64_dec_split, _rn53_dec, _sincos64, _sincos64_of, _mul53) moved
# verbatim to pansym/native/crtmath.py; this module re-imports them
# so every existing `from FUN_0042aa02 import ...` keeps working.
# The import-time `_decimal_ctx.prec = 120` side effect is kept here
# as well (idempotent).
from pansym.native.crtmath import (
    _D2, _PI_DEC, _decimal_ctx, _rn64_dec_split, _rn53_dec,
    _sincos64, _sincos64_of, _mul53)
_decimal_ctx.prec = 120
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _Cell32:
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)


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
class _Pair8:
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)

    def as_double(self) -> float:
        return struct.unpack(
            "<d", struct.pack("<II", self.lo & 0xFFFFFFFF,
                               self.hi & 0xFFFFFFFF))[0]

    def set_double(self, v: float) -> None:
        bits = struct.unpack("<Q", struct.pack("<d", float(v)))[0]
        self.lo = _i32(bits & 0xFFFFFFFF)
        self.hi = _i32(bits >> 32)


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


C_1EM5 = 1e-05           # double at 0x47ab10
C_ZERO = 0.0             # double at 0x47ab50

# ------------------------------------------------------------- globals
rotation_offset_x = _Pair8()     # @ 0x1dc3240 (x offset double)
rotation_offset_y = _Pair8()     # @ 0x1dc3248 (y offset double)
rotation_offset_z = _Pair8()     # @ 0x1dc3250 (z offset double)
rotation_pivot = _SF64(0x1DC3258)          # @ 0x1dc3258 (pivot) (arena-backed: shared native cell)
rotation_center_y = _SF64(0x1DC3260)       # @ 0x1dc3260 (center y) (arena-backed: shared native cell)
rotation_center_z = _SF64(0x1DC3268)       # @ 0x1dc3268 (center z) (arena-backed: shared native cell)
rotation_angle_a1 = _SF64(0x1DC3270)       # @ 0x1dc3270 (angle a1) (arena-backed: shared native cell)
rotation_angle_a2 = _SF64(0x1DC3278)       # @ 0x1dc3278 (angle a2) (arena-backed: shared native cell)
rotation_angle_a3 = _SF64(0x1DC3280)       # @ 0x1dc3280 (angle a3) (arena-backed: shared native cell)


# ------------------------------------------------------------- x87 FSINCOS
# Native runs with the x87 precision control PC=53 (cycle-18 replay
# classification, validation/debug/fam6_trace_20261126/): FADD/FSUB/FMUL
# round to a 53-bit significand (plain binary64, exactly what Python float
# arithmetic does), but FSINCOS is not subject to PC and its results carry
# a 64-bit significand into the FMUL products.  sin/cos are therefore
# computed correctly rounded to a 64-bit significand and held as
# double-double (hi, lo) pairs; each data*transcendental product is then
# RN53 of the exact product via an fma-based multiply (_mul53).















def three_axis_point_rotation(param_1, param_2, param_3, param_4) -> None:
    fVar6 = rotation_center_z.value        # 0x42aa17
    fVar7 = rotation_center_y.value        # 0x42aa1a
    # 0x42aa20-0x42aad0: near-zero clamps (JNP skips iff ABS(x) >= 1e-5
    # ordered).
    if not (abs(rotation_offset_x.as_double()) >= C_1EM5):
        rotation_offset_x.set_double(C_ZERO)
    if not (abs(rotation_offset_y.as_double()) >= C_1EM5):
        rotation_offset_y.set_double(C_ZERO)
    if not (abs(rotation_offset_z.as_double()) >= C_1EM5):
        rotation_offset_z.set_double(C_ZERO)
    if not (abs(rotation_angle_a1.value) >= C_1EM5):
        rotation_angle_a1.value = C_ZERO
    if not (abs(rotation_angle_a2.value) >= C_1EM5):
        rotation_angle_a2.value = C_ZERO
    fVar8 = rotation_angle_a3.value        # 0x42aab9
    if not (abs(fVar8) >= C_1EM5):
        rotation_angle_a3.value = C_ZERO
    iVar5 = param_1.value                  # 0x42aad9
    # 0x42aadf-0x42ab14: the three FSINCOS pairs.  Each yields a 64-bit
    # significand value (PC does not apply to FSINCOS); the products
    # below use _mul53 to reproduce the native PC=53 FMUL rounding.
    s1, c1 = _sincos64_of(rotation_angle_a1.value)
    s2, c2 = _sincos64_of(rotation_angle_a2.value)
    s3, c3 = _sincos64_of(rotation_angle_a3.value)
    fVar3 = c1                     # fcos(rotation_angle_a1)
    fVar9 = s1                     # fsin(rotation_angle_a1)
    fVar4 = c2                     # fcos(rotation_angle_a2)
    fVar10 = s2                    # fsin(rotation_angle_a2)
    fVar12 = c3                    # fcos(rotation_angle_a3)
    fVar11 = s3                    # fsin(rotation_angle_a3)
    dVar1 = fVar12
    dVar2 = fVar11
    fVar14 = fVar11
    # 0x42ab37-0x42abff: per-point rotation loop.
    k = 0
    while 0 < iVar5:
        fVar8 = rotation_offset_x.as_double() + param_2[k]
        fVar12 = rotation_offset_y.as_double() + param_3[k]
        fVar11 = rotation_offset_z.as_double() + param_4[k]
        fVar13 = _mul53(fVar11 - fVar6, fVar9) + fVar7 \
            + _mul53(fVar12 - fVar7, fVar3)
        fVar12 = (_mul53(fVar11 - fVar6, fVar3) + fVar6) \
            - _mul53(fVar12 - fVar7, fVar9)
        fVar11 = _mul53(fVar8 - rotation_pivot.value, fVar10)
        param_4[k] = (_mul53(fVar12 - fVar6, fVar4) + fVar6) - fVar11
        fVar14 = _mul53(fVar12 - fVar6, fVar10) + rotation_pivot.value \
            + _mul53(fVar8 - rotation_pivot.value, fVar4)
        fVar12 = _mul53(fVar13 - fVar7, dVar2)
        param_2[k] = (_mul53(fVar14 - rotation_pivot.value, dVar1)
                      + rotation_pivot.value) - fVar12
        fVar8 = _mul53(fVar13 - fVar7, dVar1)
        param_3[k] = _mul53(fVar14 - rotation_pivot.value, dVar2) + fVar7 \
            + fVar8
        k += 1
        iVar5 -= 1
    # 0x42ac0a: ffree / RET 0x10.
    return


FUN_0042aa02 = three_axis_point_rotation  # legacy alias used by FUN_0042b357
                                          # / FUN_0042f99e / FUN_0040b8dd


if __name__ == "__main__":
    raise SystemExit("FUN_0042aa02 is a library function; call it with "
                     "the 4-parameter convention from the header.")
