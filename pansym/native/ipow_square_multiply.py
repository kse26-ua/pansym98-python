"""ipow_square_multiply (FUN_00454120) — integer power helper base**exp
by square-and-multiply with native 32-bit wrapping multiplies.

Native address range: 0x454120 .. 0x45419b (exclusive end), 123 addresses,
20 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00454120(int param_1, uint param_2)   [cdecl]
Globals touched:   none.
Calls:             FUN_00457670 (0x457670, error reporter).
Callers:           0x42b357, 0x435e68.

Translation notes:
- Integer power helper param_1 ** param_2 by square-and-multiply.  Negative
  exponent: base 0 -> FUN_00457670(0xaa, 0x10) then 0; base 1 -> 1; base -1
  -> (-(exp & 1) & 0xfffffffe) + 1 (1 when even, 0xffffffff when odd);
  otherwise 0.  Non-negative exponent: 0**0 -> 1, base**0 -> 1, else the
  loop with native 32-bit wrapping multiplies (_i32) and arithmetic shift.


Moved from the flat ``port_sync/FUN_00454120.py`` to
``pansym/native/ipow_square_multiply.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00454120.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.report_indexed_error import FUN_00457670  # native 0x457670 (pending)


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def ipow_square_multiply(base: int, exp: int) -> int:
    """Mirror of 0x454120..0x45419a.

    base: int base.  exp: uint exponent.  Returns: int result.
    """
    if _i32(exp) < 0:
        if base != 0:
            if base == 1:
                return 1
            if base == -1:
                # native int return: (-(exp&1) & 0xfffffffe) + 1 -> -1 odd / 1 even
                return _i32((-(1 if (exp & 1) != 0 else 0) & 0xFFFFFFFE) + 1)
            return 0
        FUN_00457670(0xAA, 0x10)
        result = 0
    else:
        if base == 0:
            if exp == 0:
                return 1
        elif exp == 0:
            return 1
        result = 1
        while True:
            if (exp & 1) != 0:
                result = _i32(result * base)
            exp = _i32(exp) >> 1
            if exp == 0:
                break
            base = _i32(base * base)
    return result


# Backward-compat alias (named export retained for registry stability).
FUN_00454120 = ipow_square_multiply
