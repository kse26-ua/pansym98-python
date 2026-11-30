"""fp_induce_x87_condition — polished from FUN_004782b7 (Pansym98.exe @ 0x4782b7).

Native address range: 0x4782b7 .. 0x47830d (exclusive end), 86 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004782b7()  [frame: PUSH EBP; LEAVE; RET]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX; PUSH ECX; ...
Globals touched:   _DAT_0048b268 (80-bit x87 constant @ 0x48b268, loaded;
                   UNRESOLVED value — image data not present in the
                   artifacts); _DAT_0048b274 (80-bit x87 constant @ 0x48b274,
                   UNRESOLVED)
Calls:            -
Caller:           0x47803a

What it does (literal):
  x87 condition inducer.  The low byte of the argument selects which x87
  exceptional condition to force (each body performs the load/convert that
  raises the corresponding x87 status flag natively):
      arg & 0x01: FLD extended [0x48b268]; FISTP dword [EBP+8]; WAIT
                  (integer conversion of the constant -> invalid/overflow)
      arg & 0x08: FSTSW AX; FLD extended [0x48b268]; FSTP double [EBP-8];
                  WAIT; FSTSW AX   (80->64 store, results discarded)
      arg & 0x10: FLD extended [0x48b274]; FSTP double [EBP-8]; WAIT
      arg & 0x04: FLDZ; FLD1; FDIVRP; FSTP ST0; WAIT   (computes 1.0/0.0)
      arg & 0x20: FLDPI; FSTP double [EBP-8]; WAIT
  The [EBP+8] FISTP store overwrites the argument's stack slot (dead on
  return; the caller cleans the stack).

Translation notes:
- The Ghidra pseudocode for this function is WRONG (it shows an empty
  `void FUN_004782b7(void) { return; }`); the translation follows the ASSEMBLY.
- The 80-bit constants at 0x48b268 / 0x48b274 are image data not present in
  the decompiled artifacts: UNRESOLVED, modelled as None.  Loads/stores of
  them are kept as explicit scratch ops; the FISTP dword result for the
  UNRESOLVED constant is modelled as 0x80000000 (the x86 integer indefinite
  value, produced whenever the FISTP conversion is invalid — which is the
  native purpose of this body; still marked UNRESOLVED since the constant is
  unknown).
- The 1.0/0.0 division is modelled with the x87/IEEE result (+inf; the ZE
  flag side effect is x87 state and is not modelled — Python float division
  raises ZeroDivisionError, which the helper guards).
- The status-word reads (FSTSW AX) are reads of live x87 state with the
  results discarded; they are kept as comments (no model state).
- POLISH NOTE: function renamed fp_induce_x87_condition.  No behavioural
  change.


Moved from the flat ``port_sync/FUN_004782b7.py`` to
``pansym/native/fp_induce_x87_condition.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004782b7.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


# 80-bit x87 constants at their native addresses.
# UNRESOLVED: image data not present in the decompiled artifacts.
_L80_0048b268 = None   # @ 0x48b268 (loaded by the & 1 and & 8 bodies)
_L80_0048b274 = None   # @ 0x48b274 (loaded by the & 0x10 body)


def _fistp32(x) -> int:
    """Model of FISTP dword: truncated int32 of the 80-bit value.

    UNRESOLVED for the unknown constant: returns the x86 integer indefinite
    value 0x80000000, which is what FISTP stores when the conversion is
    invalid/unrepresentable (the native purpose of the & 1 body).
    """
    if x is None:
        return 0x80000000    # UNRESOLVED constant -> integer indefinite
    try:
        v = int(x)           # x87 FISTP truncates toward zero
    except (OverflowError, ValueError):
        return 0x80000000
    if v < -0x80000000 or v > 0x7FFFFFFF:
        return 0x80000000
    return _u32(v)


def _to_f64(x):
    """Model of FLD extended + FSTP double (80->64 conversion, scratch)."""
    if x is None:
        return None          # UNRESOLVED constant
    return float(x)          # Python float is binary64


def _x87_div(a: float, b: float) -> float:
    """Model of FDIVRP with x87 semantics (IEEE quotient, no Python raise)."""
    if b == 0.0:
        if a == 0.0 or math.isnan(a):
            return math.nan  # 0/0 -> invalid (IE), NaN result
        sign = math.copysign(1.0, a) * math.copysign(1.0, b)
        return math.copysign(math.inf, sign)
    if math.isnan(a) or math.isnan(b):
        return math.nan
    return a / b


def fp_induce_x87_condition(param_1: int) -> None:
    """Mirror of 0x4782b7..0x47830d.

    param_1: int (u32) — native stack argument; only the low byte (CL) is
             tested.  The & 1 body overwrites the argument's stack slot with
             the FISTP result (modelled as the local `slot`; dead on return).
    Returns: None (void).
    """
    cl = param_1 & 0xFF
    slot = _u32(param_1)      # native [EBP+8] stack slot (FISTP target)

    # 0x4782c0-0x4782cb: TEST CL,0x1; JZ 0x4782ce;
    #                   FLD extended double [0x48b268]; FISTP dword [EBP+8]; WAIT
    if (cl & 0x1) != 0:
        slot = _fistp32(_L80_0048b268)

    # 0x4782ce-0x4782e3: TEST CL,0x8; JZ 0x4782e3;
    #                   FSTSW AX (discarded); FLD extended double [0x48b268];
    #                   FSTP double [EBP-8] (scratch, dead); WAIT; FSTSW AX
    if (cl & 0x8) != 0:
        _scratch = _to_f64(_L80_0048b268)   # FSTP double [EBP-8]; dead store

    # 0x4782e5-0x4782f2: TEST CL,0x10; JZ 0x4782f2;
    #                   FLD extended double [0x48b274]; FSTP double [EBP-8]; WAIT
    if (cl & 0x10) != 0:
        _scratch = _to_f64(_L80_0048b274)   # FSTP double [EBP-8]; dead store

    # 0x4782f4-0x478300: TEST CL,0x4; JZ 0x478300;
    #                   FLDZ; FLD1; FDIVRP (ST1 = ST1/ST0 = 1.0/0.0, pop);
    #                   FSTP ST0 (pop the result); WAIT
    if (cl & 0x4) != 0:
        _quot = _x87_div(1.0, 0.0)          # native: +inf, ZE flag set (not modelled)

    # 0x478302-0x47830b: TEST CL,0x20; JZ 0x47830b;
    #                   FLDPI; FSTP double [EBP-8]; WAIT
    if (cl & 0x20) != 0:
        _scratch = math.pi                  # FLDPI stored as binary64 (exact store rounds)

    # 0x47830b-0x47830d: LEAVE; RET
    return


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_004782b7 = fp_induce_x87_condition
