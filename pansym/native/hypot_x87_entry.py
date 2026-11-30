"""hypot_x87_entry (FUN_004508ba) — x87 hypot-style helper,
|b|*sqrt((a/b)^2+1) form, op tag 0xa.

Native address range: 0x4508ba .. 0x45090b (exclusive end), 81 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_004508ba(void)   [unknown]
Globals touched:   math op-code slot @ 0x489c0c,
                   busy/in-progress flag @ 0x607780,
                   double constant 1.0 @ 0x483e80.
Calls:             none.
Callers:           none (referenced only through pointer tables).

Translation notes:
- x87 hypot-style helper (|b|*sqrt((a/b)^2+1) form): tags (0xa, busy) are
  set, then FABS/FXCH/FABS order the operands (FCOM/FNSTSW/SAHF; JA ->
  compute branch when |b| > |a|).  The equal/quick path (asm 0x4508ec
  FSTP ST1) returns the (double) rounding of the LARGER operand; the
  compute path (asm 0x4508e3/0x4508f8) is
  fVar2 = SQRT((fVar1/fVar2)^2 + 1.0) * fVar2 with fVar2 = (double)max
  and fVar1 = min, taken when max+min != (double)max (asm FADD/FCOMP
  against the (double) spill at [EBP-8] -- equivalent to the pseudo's
  (double)fVar3 under the caller's |b| >= |a| precondition).  CLC on both
  exit paths (carry cleared -> success, per the complex_abs_scaled tuple
  convention this family uses elsewhere).
- Constant @ 0x483e80 = 1.0 (read from the binary, see iteration-17 notes;
  same cell complex_abs_scaled uses).
- float10 is modelled as Python float (binary64; UNRESOLVED 80-bit
  precision).  DAT globals are per-module 1-element cells (UNRESOLVED
  per-module convention).


Moved from the flat ``port_sync/FUN_004508ba.py`` to
``pansym/native/hypot_x87_entry.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004508ba.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math

# Per-module global cells (native initial values not present in the export
# artifacts -> zero placeholders; UNRESOLVED per-module convention).
math_op_code_slot = [0]
math_op_busy_flag = [0]

# 0x483e80: native double constant 1.0 (bytes 00 00 00 00 00 00 f0 3f).
CONST_ONE_00483E80 = 1.0


def hypot_x87_entry(a: float = 0.0, b: float = 0.0) -> float:
    """Mirror of 0x4508ba..0x45090a.

    a/b: x87 ST0/ST1 at entry (binary64 models of the 80-bit values).
    Returns: native ST0 (fVar2); native CLC (success) is implied.
    """
    # 0x4508bf-0x4508ca: tag pair set
    math_op_code_slot[0] = 0xA
    math_op_busy_flag[0] = 1
    # 0x450813-0x45081c: FABS; FXCH; FABS; FCOM; FNSTSW; SAHF; JA
    in_ST0 = a
    in_ST1 = b
    fVar1 = abs(in_ST0)                   # native FABS of ST0
    fVar2 = abs(in_ST1)                   # native FABS of ST1 (post-FXCH)
    fVar3 = fVar2
    if fVar2 <= fVar1:
        fVar3 = fVar1
        fVar1 = fVar2
    fVar2 = float(fVar3)                  # native (float10)(double)fVar3
    if fVar3 + fVar1 != fVar2:
        # 0x4508e3-0x450906 / 0x4508f8-0x450906: FDIV; FMUL; FADD 1.0;
        #                                        FSQRT; FMULP
        fVar2 = math.sqrt((fVar1 / fVar2) * (fVar1 / fVar2) + CONST_ONE_00483E80) * fVar2
    # 0x450907-0x450909: CLC; LEAVE; RET
    return fVar2
