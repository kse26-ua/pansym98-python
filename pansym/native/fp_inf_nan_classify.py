"""fp_inf_nan_classify — classify the all-ones-exponent class of a double
bit pattern (Pansym98.exe @ 0x476b69).

Native address range: 0x476b69 .. 0x476bc3 (exclusive end), 90 addresses,
14 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00476b69(int param_1, uint param_2)
                   [__cdecl: plain RET, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Globals touched:  none
Calls:            -
Caller:           fp_classify (0x476c96)

What it does (literal):
  Classifies the 8-byte value (param_1:lo, param_2:hi) — the bit pattern of
  an IEEE-754 double — and returns a small code (helper for fp_classify,
  which only calls it on the all-ones-exponent path):
      +INF  (hi==0x7ff00000, lo==0)              -> 1
      -INF  (hi==0xfff00000, lo==0)              -> 2
      QNAN  ((hi>>16)&0x7ff8 == 0x7ff8)          -> 3
      SNAN  ((hi>>16)&0x7ff8 == 0x7ff0 and
             ((hi&0x7ffff)!=0 or lo!=0))         -> 4
      anything else (zero, finite, subnormal)    -> 0
  Code 4 is reachable only for an all-ones exponent with the quiet bit
  clear and a non-zero mantissa; any non-INF value outside the all-ones
  class returns 0 (fp_classify pre-filters that class before calling).

Translation notes:
- `param_2._2_2_` in the pseudocode is the high word of param_2:
  (param_2 >> 16) & 0xffff.  The asm loads dword [EBP+0xe] (byte offset 14,
  the high word of the dword at [EBP+0xc]) and masks with 0x7ff8.
- The comparisons of the full dwords (param_2 == 0x7ff00000 etc.) are exact
  dword equality per the asm CMP/JNZ.
- Returns are native EAX dwords (PUSH imm; POP EAX / XOR EAX,EAX idiom).
- Note the quiet/signaling NaN split: (hi16 & 0x7ff8) == 0x7ff8 requires the
  quiet bit (0x0008 of the top word); an all-ones exponent with the quiet
  bit clear and a non-zero mantissa falls through to code 4 (SNAN, or
  finite-nonzero on paths where the caller did not pre-filter).


Moved from the flat ``port_sync/FUN_00476b69.py`` to
``pansym/native/fp_inf_nan_classify.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476b69.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def fp_inf_nan_classify(lo: int, hi: int) -> int:
    """Mirror of 0x476b69..0x476bc3.

    lo: int (u32 semantics) — low dword of the 8-byte double at [EBP+8].
    hi: int (u32 semantics) — high dword of the 8-byte double at [EBP+0xc].
    Returns: int code (native EAX): 0 zero/finite-nonzero outside the
             all-ones class, 1 +INF, 2 -INF, 3 QNAN, 4 SNAN.
    """
    lo = _u32(lo)
    hi = _u32(hi)

    # 0x476b6e-0x476b7e: CMP [EBP+0xc],0x7ff00000; JNZ 0x476b80;
    #                   CMP [EBP+8],0; JNZ 0x476b92; PUSH 1; JMP ret
    if hi == 0x7FF00000:
        if lo == 0:
            return 1
    # 0x476b80-0x476b90: CMP [EBP+0xc],0xfff00000; JNZ 0x476b92;
    #                   CMP [EBP+8],0; JNZ 0x476b92; PUSH 2; JMP ret
    elif hi == 0xFFF00000 and lo == 0:
        return 2

    # 0x476b92-0x476b9e: ECX=[EBP+0xe]; EAX=0x7ff8; ECX&=EAX; CMP CX,AX;
    #                   JNZ 0x476ba5; PUSH 3; JMP ret
    hi16 = (hi >> 16) & 0xFFFF
    if (hi16 & 0x7FF8) == 0x7FF8:
        return 3

    # 0x476ba5-0x476bd8: CMP CX,0x7ff0; JNZ ret0;
    #                   TEST [EBP+0xc],0x7ffff; JNZ ret4;
    #                   CMP [EBP+8],0; JZ ret0; ret4: PUSH 4; POP EAX
    if (hi16 & 0x7FF8) != 0x7FF0:
        return 0
    if (hi & 0x7FFFF) == 0 and lo == 0:
        return 0
    return 4


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476b69 = fp_inf_nan_classify
