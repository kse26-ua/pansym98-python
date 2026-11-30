"""fp_remainder_threshold_test — readable translation of Pansym98.exe
code at 0x471ad8 (floating remainder threshold test).

Native address range: 0x471ad8 .. 0x471b16 (exclusive end), 62 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471ad8()  [unknown]
Frame:             EBP frame, 0x18 locals (x87 spill slots)
Globals touched:   reads three doubles: 0x0047d3f8 (divisor y),
                   0x0047d3f0 (dividend x), 0x0047bba0 (threshold)
Calls:            -
Caller:           0x471b16 (processor_feature_probe)

What it does (literal):
  Computes r = x - (x / y) * y on the x87 (FSUBR form: ST0 = x -
  ST0 after FDIV/FMUL), compares r with the threshold double at 0x47bba0
  (FCOMP ; FNSTSW AX ; SAHF ; JBE), and returns 1 when r > threshold, else
  0.  This is the pseudocode's `_DAT_0047bba0 < x - (x / y) * y` test.

Translation notes (preserved from the raw translation):
- The three double constants were not read in the recovery session (REA
  was used for other constants and then closed); they are modelled as
  module globals defaulting to None — UNRESOLVED.  Set them (or override
  the globals) before calling.
- Python mirrors the FDIV/FMUL/FSUBR operation order in binary64; the
  native computes in 80-bit — UNRESOLVED rounding difference.


Moved from the flat ``port_sync/FUN_00471ad8.py`` to
``pansym/native/fp_remainder_threshold_test.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471ad8.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

_DAT_0047d3f8 = None       # @ 0x47d3f8, double divisor y (UNRESOLVED)
_DAT_0047d3f0 = None       # @ 0x47d3f0, double dividend x (UNRESOLVED)
_DAT_0047bba0 = None       # @ 0x47bba0, double threshold (UNRESOLVED)


def fp_remainder_threshold_test() -> int:
    """Mirror of 0x471ad8..0x471b15.  Returns 1 or 0 (native EAX)."""
    # 0x471add-0x471ae4: FLD [0x47d3f8] ; FSTP [EBP-8]
    y = _DAT_0047d3f8
    # 0x471ae7-0x471aee: FLD [0x47d3f0] ; FSTP [EBP-0x10]
    x = _DAT_0047d3f0
    # 0x471af1-0x471b01: FLD [EBP-0x10] ; FDIV [EBP-8] ; FMUL [EBP-8] ;
    #                    FSUBR [EBP-0x10] ; FSTP [EBP-0x18]
    r = x - (x / y) * y                          # FDIV ; FMUL ; FSUBR
    # 0x471b04-0x471b0d: FLD [EBP-0x18] ; FCOMP [0x47bba0] ;
    #                    FNSTSW AX ; SAHF ; JBE -> return 0
    if _DAT_0047bba0 < r:
        # 0x471b0f-0x471b12: PUSH 0x1 ; POP EAX ; LEAVE ; RET
        return 1
    # 0x471b14-0x471b16: XOR EAX,EAX ; LEAVE ; RET
    return 0


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00471ad8 import FUN_00471ad8').
FUN_00471ad8 = fp_remainder_threshold_test
