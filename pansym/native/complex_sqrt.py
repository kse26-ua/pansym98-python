"""complex_sqrt (FUN_00450a46) — complex square root, csqrt (op tag 0x10).

Native address range: 0x450a46 .. 0x450ac2 (exclusive end), 124 addresses,
9 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_00450a46(void)   [unknown]
Globals touched:   math op-code slot @ 0x489c0c,
                   busy/in-progress flag @ 0x607780,
                   double constant 0.5 @ 0x483e78,
                   double constant 2.0 @ 0x483e88.
Calls:             complex_abs_scaled (0x44c4ee).
Callers:           none (referenced only through pointer tables).

Translation notes:
- x87 complex square-root helper: tags (0x10, busy) set, then
  complex_abs_scaled computes cabs((in_ST0, in_ST1)) -- the asm duplicates
  the operand pair with FLD ST1; FLD ST1 so the callee sees (a, b) at
  ST0/ST1; the on-disk callee takes the x87 list and returns
  (result, carry).  extraout_ST1 is the surviving ST1 = in_ST1.
- fVar1 == 0 -> in_ST0 = in_ST0 - in_ST0 (native FSUB ST0,ST0 twice;
  preserves NaN).  extraout_ST1 <= 0 ->
  fVar1 = SQRT((fVar1 - extraout_ST1) * 0.5), negated when in_ST0 < 0
  (asm FCHS under JNC), then in_ST0 = (in_ST0 / fVar1) / 2.0.  Otherwise
  in_ST0 = SQRT((extraout_ST1 + fVar1) * 0.5).  Constants read from the
  binary: 0x483e78 = 0.5, 0x483e88 = 2.0.
- float10 is modelled as Python float (binary64; UNRESOLVED 80-bit
  precision).  DAT globals are per-module 1-element cells (UNRESOLVED
  per-module convention).


Moved from the flat ``port_sync/FUN_00450a46.py`` to
``pansym/native/complex_sqrt.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00450a46.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math

from pansym.native.complex_abs_scaled import complex_abs_scaled  # native 0x44c4ee

# Per-module global cells (native initial values not present in the export
# artifacts -> zero placeholders; UNRESOLVED per-module convention).
math_op_code_slot = [0]
math_op_busy_flag = [0]

# 0x483e78: native double constant 0.5; 0x483e88: native double constant
# 2.0 (both read from binary).
CONST_HALF_00483E78 = 0.5
CONST_TWO_00483E88 = 2.0


def complex_sqrt(a: float = 0.0, b: float = 0.0) -> float:
    """Mirror of 0x450a46..0x450ac1.

    a/b: x87 ST0/ST1 at entry (binary64 models of the 80-bit values).
    Returns: native ST0 (in_ST0).
    """
    in_ST0 = a
    in_ST1 = b
    # 0x4504f4-0x4504ff: tag pair set (0x450a4b-0x450a56)
    math_op_code_slot[0] = 0x10
    math_op_busy_flag[0] = 1
    # 0x450a57-0x450a59: FLD ST1; FLD ST1 -- callee sees (a, b) at ST0/ST1
    cabs_res = complex_abs_scaled([in_ST0, in_ST1, in_ST0, in_ST1])
    if isinstance(cabs_res, tuple):
        fVar1, _carry = cabs_res
    else:
        fVar1 = cabs_res              # UNRESOLVED non-tuple callee shape
    extraout_ST1 = in_ST1             # surviving ST1 after the call
    # 0x450a66-0x450a72: FTST; FSTSW; SAHF; JNZ -> nonzero modulus
    if fVar1 == 0:
        # 0x450a7c-0x450a86: FSUB ST0,ST0; FXCH; FSUB ST0,ST0
        in_ST0 = in_ST0 - in_ST0
    elif extraout_ST1 <= 0:
        # 0x450a9d-0x450ab4: FSUBR (fVar1 - ST1); FMUL 0.5; FSQRT; FXCH;
        #                   FTST/FCHS on in_ST0; FDIV; FDIV 2.0
        fVar1 = math.sqrt((fVar1 - extraout_ST1) * CONST_HALF_00483E78)
        if in_ST0 < 0:
            fVar1 = -fVar1
        in_ST0 = (in_ST0 / fVar1) / CONST_TWO_00483E88
    else:
        # 0x450a88-0x450a97: FADD (ST1 + fVar1); FMUL 0.5; FSQRT
        in_ST0 = math.sqrt((extraout_ST1 + fVar1) * CONST_HALF_00483E78)
    # 0x450ac0: LEAVE; RET
    return in_ST0
