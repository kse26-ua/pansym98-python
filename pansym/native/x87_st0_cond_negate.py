"""x87_st0_cond_negate — readable translation of Pansym98.exe code at
0x472a93 (conditional x87 sign flip inside the transcendental
jump-table region).

Native address range: 0x472a93 .. 0x472a9a (exclusive end), 7 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00472a93()  [unknown]
Frame:             leaf (no stack frame)
Globals touched:   none
Calls:            -
Callers:          - (orphan inside the transcendental jump-table region
                   0x472a80..0x472b28; reached only via the UNRESOLVED
                   dispatch tables of __trandisp1/__trandisp2)

What it does (literal):
  OR CL,CL ; JZ 0x472a99 ; FCHS ; RET — negates ST0 when CL != 0.
  The JZ target block at 0x472a99 is a bare RET: Ghidra's asm listing
  export omits it, but the address arithmetic is exact (see below).

Translation notes:
- 0x472a93..0x472a9a is 7 addresses; the exported listing covers
  0x472a93..0x472a98 (OR CL,CL = 2 bytes, JZ = 2 bytes, FCHS = 2 bytes,
  RET = 1 byte).  The single remaining byte at 0x472a99 must terminate the
  fall-through block and is modelled as RET (the only 1-byte terminator
  consistent with the pseudocode's `return;`).
- FCHS models the x87 sign flip on ST0 (binary64 model).


Moved from the flat ``port_sync/FUN_00472a93.py`` to
``pansym/native/x87_st0_cond_negate.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472a93.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def x87_st0_cond_negate(cl: int = 0, st0: float = 0.0) -> float:
    """Mirror of 0x472a93..0x472a99.

    cl:   int — native CL (the sign-select flag; tested by OR CL,CL).
    st0:  float — x87 ST0 at entry (binary64 model).
    Returns: float — ST0 after the conditional FCHS.
    """
    cl &= 0xFF
    # 0x472a93: OR CL,CL  (sets ZF iff CL == 0)
    # 0x472a95: JZ 0x472a99
    if cl == 0:
        # 0x472a99: RET (single byte; omitted from Ghidra's listing export,
        #            implied by the 7-address body range 0x472a93..0x472a9a)
        return st0
    # 0x472a97: FCHS — ST0 = -ST0
    st0 = -st0
    # 0x472a98: RET
    return st0


# Backward-compatibility alias for raw-name importers.
FUN_00472a93 = x87_st0_cond_negate
