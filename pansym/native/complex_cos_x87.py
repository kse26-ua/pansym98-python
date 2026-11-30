"""complex_cos_x87 (FUN_004507fc) — complex trig helper (FSIN discarded,
FCOS kept, final multiply), op tag 0x11.

Native address range: 0x4507fc .. 0x4508a2 (exclusive end), 166 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_004507fc(void)   [unknown]
Globals touched:   math op-code slot @ 0x489c0c,
                   busy/in-progress flag @ 0x607780.
Calls:             complex_abs_scaled (0x44c4ee), log_entry_thunk (0x46f300),
                   crt_cintrindisp2_thunk (0x46f25a),
                   crt_cintrindisp1_thunk (0x46f2aa).
Callers:           none (referenced only through pointer tables).

Translation notes:
- x87 complex helper (sin/cos of a complex argument, per the FTST/FSIN/
  FCOS sequence): sets the tag pair (0x11, busy), tests ST0 and ST1 for
  zero (FTST/FSTSW/SAHF; JNZ on ST0, then FXCH and JZ on ST1 -- the asm
  forms (ST0==0 && ST1==0) per the pseudo).  Both zero -> FLDZ; FLD1 ->
  return 1.0f.  Otherwise the x87 stack holds (ST0=re, ST1=im, ST2, ST3):
  complex_abs_scaled((double)ST2, (double)ST3) computes cabs (the asm
  spills ST2/ST3 to [EBP-8]/[EBP-0x10] before the call; pseudo renders
  them as in_ST2/in_ST3).
- Nonzero modulus: log_entry_thunk() (ST0 spill thunk),
  crt_cintrindisp2_thunk() and crt_cintrindisp1_thunk() (descriptor
  thunks) feed the reduction
  fVar1 = extraout_ST1 * dVar3 + fVar1 * dVar4, then fsin/FCOS and a
  final multiply by fVar2.  The extraout_ST1 juggling (native stack
  leftovers after void thunks) is UNRESOLVED; modelled explicitly from
  the pseudo with float math.
- x87 register stack is modelled as the explicit `x87` list parameter
  (x87-stack-as-list convention, x87[0] = ST0); the function RETURNS the
  native ST0 (fVar1) like the on-disk x87 wrappers consume/return values
  directly.  DAT globals are per-module 1-element cells (UNRESOLVED
  per-module convention).
- Name note: op tag 0x11 is shared with complex_power (0x44c3f8); the
  FSIN result is discarded and the FCOS result drives the final FMULP,
  hence the "complex cosine family" name.


Moved from the flat ``port_sync/FUN_004507fc.py`` to
``pansym/native/complex_cos_x87.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004507fc.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math

from pansym.native.complex_abs_scaled import complex_abs_scaled  # native 0x44c4ee
from pansym.runtime.crt.math import log_entry_thunk  # native 0x46f300
from pansym.runtime.crt.math import crt_cintrindisp2_thunk  # native 0x46f25a
from pansym.runtime.crt.math import crt_cintrindisp1_thunk  # native 0x46f2aa

# Per-module global cells (native initial values not present in the export
# artifacts -> zero placeholders; UNRESOLVED per-module convention).
math_op_code_slot = [0]
math_op_busy_flag = [0]


def complex_cos_x87(x87: list[float]) -> float:
    """Mirror of 0x4507fc..0x4508a1.

    x87: list modelling the x87 register stack at entry (x87[0] = ST0);
         the complex operand is (x87[0], x87[1]) = (re, im), with x87[2]/
         x87[3] the cabs arguments spilled by the asm.
    Returns: native ST0 (fVar1).
    """
    in_ST0 = x87[0] if len(x87) > 0 else 0.0
    in_ST1 = x87[1] if len(x87) > 1 else 0.0
    in_ST2 = x87[2] if len(x87) > 2 else 0.0
    in_ST3 = x87[3] if len(x87) > 3 else 0.0
    # 0x450804-0x45080f: tag pair set
    math_op_code_slot[0] = 0x11
    math_op_busy_flag[0] = 1
    # 0x450810-0x450832: FTST/FSTSW/SAHF on ST0 (JNZ), FXCH, FTST on ST1
    #                    (JZ) -- pseudo: (in_ST0 == 0) && (in_ST1 == 0)
    if (in_ST0 == 0) and (in_ST1 == 0):
        # 0x450824-0x450832: FSTP ST0 x4; FLDZ; FLD1 -> 1.0
        fVar1 = 1.0
    else:
        # 0x45083a-0x450846: spill ST2/ST3, CALL 0x44c4ee
        cabs_res = complex_abs_scaled([in_ST2, in_ST3, 0.0, 0.0])
        carry = False
        fVar1 = 0.0
        if isinstance(cabs_res, tuple):
            fVar1, carry = cabs_res
        else:
            fVar1 = cabs_res  # UNRESOLVED non-tuple callee shape
        if fVar1 != 0:
            # 0x45085d-0x450893: reduction thunks + fsin/fcos
            fVar1 = log_entry_thunk(in_ST0)
            dVar4 = float(fVar1) if isinstance(fVar1, (int, float)) else 0.0
            fVar1 = in_ST1                  # extraout_ST1: UNRESOLVED
            fVar2 = crt_cintrindisp2_thunk()
            dVar3 = float(fVar2) if isinstance(fVar2, (int, float)) else 0.0
            fVar2 = crt_cintrindisp1_thunk()
            fVar2 = float(fVar2) if isinstance(fVar2, (int, float)) else 0.0
            fVar1 = in_ST1 * dVar3 + fVar1 * dVar4
            # 0x450889-0x450893: FSIN (result discarded); FCOS; FMULP
            math.sin(fVar1)                 # native FSIN side effect only
            fVar1 = math.cos(fVar1)
            fVar1 = fVar1 * fVar2
    # 0x4508a0: LEAVE; RET -- ST0 = fVar1
    return fVar1
