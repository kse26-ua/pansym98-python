"""compose_three_axis_rotation (FUN_0043f28c) — readable translation of
Pansym98.exe code at 0x43f28c.

Native address range: 0x43f28c .. 0x43f39f (exclusive end), 275 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void FUN_0043f28c(double *p1 .. double *p15)
                   [cdecl, RET 0x3c — 15 pointer args]  (Ghidra renders the
                   arg names param_1..param_15)
Callers:           0x43aa85.
Callees:           -.
Translation notes:
- Pure x87 expression leaf (three-axis transform composition).  Translated
  literally from the Ghidra pseudocode; the assembly is one basic block
  with the expected structure (three FMUL/FADD stage groups separated by
  FSUBRP boundaries; final three stores FSTP [p3-slot]/FST [p2]/FSTP [p1]...
  i.e. *param_1 = fVar5, *param_2 = fVar4, *param_3 = fVar7 per Ghidra).
- UNRESOLVED: the intermediate FLD/FSTP ST(k) keep-copy chain was NOT
  exhaustively re-traced against the listing (two independent hand traces
  of the ST-slot bookkeeping both reached degenerate slot states,
  indicating trace error rather than pseudocode error; the pseudocode is
  the deterministic export and is trusted as at the verified sites in
  FUN_0042aa02).  The operand groupings visible in the asm (stage
  multipliers [p10,p11], [p12,p13], [p15,p14]; addends p8/p9, p7) match
  the pseudocode's.
- ffree(fVarN) tail is dead x87 bookkeeping (modeled as no-ops).
- float10 modelled as binary64.


Moved from the flat ``port_sync/FUN_0043f28c.py`` to
``pansym/geometry/compose_three_axis_rotation.py`` (deep-refactor step 29b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043f28c.py``
is now a module-alias transition shim resolving to this
module object."""

from typing import List


def compose_three_axis_rotation(
    param_1: List[float], param_2: List[float], param_3: List[float],
    param_4: List[float], param_5: List[float], param_6: List[float],
    param_7: List[float], param_8: List[float], param_9: List[float],
    param_10: List[float], param_11: List[float], param_12: List[float],
    param_13: List[float], param_14: List[float], param_15: List[float],
) -> None:
    """Compose the three-axis rotation transform: reads the pivot triple
    (p1..p3), offsets (p4..p6), addends (p7..p9) and sin/cos stage
    multipliers (p10..p15); writes the transformed triple back through
    p1..p3.  x87 expression order preserved exactly."""
    fVar1 = float(param_8[0])          # FLD double ptr [param_8]
    fVar2 = float(param_9[0])          # FLD double ptr [param_9]
    fVar6 = (((float(param_6[0]) + float(param_3[0])) - fVar2)
             * float(param_10[0]) + fVar1
             + ((float(param_2[0]) + float(param_5[0])) - fVar1)
             * float(param_11[0]))
    fVar4 = ((((float(param_6[0]) + float(param_3[0])) - fVar2)
              * float(param_11[0]) + fVar2)
             - ((float(param_2[0]) + float(param_5[0])) - fVar1)
             * float(param_10[0]))
    fVar3 = float(param_7[0])          # FLD double ptr [param_7]
    fVar7 = (((fVar4 - fVar2) * float(param_13[0]) + fVar2)
             - ((float(param_1[0]) + float(param_4[0])) - fVar3)
             * float(param_12[0]))
    fVar4 = ((fVar4 - fVar2) * float(param_12[0]) + fVar3
             + ((float(param_1[0]) + float(param_4[0])) - fVar3)
             * float(param_13[0]))
    fVar5 = (((fVar4 - fVar3) * float(param_15[0]) + fVar3)
             - (fVar6 - fVar1) * float(param_14[0]))
    fVar6 = (fVar6 - fVar1) * float(param_15[0])
    fVar4 = (fVar4 - fVar3) * float(param_14[0]) + fVar1 + fVar6
    param_1[0] = float(fVar5)          # FSTP double ptr [param_1]
    param_2[0] = float(fVar4)          # FST    double ptr [param_2]
    param_3[0] = float(fVar7)          # FSTP double ptr [param_3]
    # ffree(fVar7/fVar2/fVar6/fVar1/fVar5/fVar3/fVar4) — dead x87 tail.
    return


FUN_0043f28c = compose_three_axis_rotation  # legacy alias
