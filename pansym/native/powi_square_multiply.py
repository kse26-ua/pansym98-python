"""powi_square_multiply (FUN_004528d0) — x87 float power helper
param_1 ** param_2 by square-and-multiply.

Native address range: 0x4528d0 .. 0x452958 (exclusive end), 136 addresses,
18 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_004528d0(float param_1, uint param_2)
                   [cdecl]
Globals touched:   _DAT_0047b1bc = 0.0 (0x47b1bc), _DAT_0047b1c0 = 1.0
                   (0x47b1c0) (.rdata, verified via evidence/dump_consts_s1.py).
Calls:             FUN_00457670.
Callers:           0x42155e.

Translation notes:
- Float power helper param_1 ** param_2 by square-and-multiply (x87
  float10 rendered as Python float; the 32-bit float constants are exact).
  base == 0.0 with exponent 0 -> 1.0; base == 0.0 with (int)exponent < 0 ->
  FUN_00457670(0x9c, 0x10) then return base; exponent 0 -> 1.0; negative
  exponent -> base = 1.0/base, exponent = -(int)exponent.  param_2 sign
  tests use the native (int) reinterpretation (_i32 < 0); the exponent
  negation is a native uint negate (_u32).  The shift is the native
  arithmetic (int)>>1.


Moved from the flat ``port_sync/FUN_004528d0.py`` to
``pansym/native/powi_square_multiply.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004528d0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.report_indexed_error import FUN_00457670  # native 0x457670 (pending)

DAT_0047B1BC = 0.0
DAT_0047B1C0 = 1.0


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def powi_square_multiply(param_1: float, param_2: int) -> float:
    """Mirror of 0x4528d0..0x452957.

    param_1: float base.  param_2: uint exponent.  Returns: float result.
    """
    if (param_1 == DAT_0047B1BC) and (param_2 == 0):
        return DAT_0047B1C0
    if (param_1 == DAT_0047B1BC) and (_i32(param_2) < 0):
        FUN_00457670(0x9C, 0x10)
        return param_1
    if param_2 == 0:
        return DAT_0047B1C0
    if _i32(param_2) < 0:
        param_1 = DAT_0047B1C0 / param_1
        param_2 = _u32(-param_2)
    fVar1 = DAT_0047B1C0
    fVar2 = param_1
    while True:
        if (param_2 & 1) != 0:
            fVar1 = fVar1 * fVar2
        param_2 = _i32(param_2) >> 1
        if param_2 == 0:
            break
        fVar2 = fVar2 * fVar2
    return fVar1
