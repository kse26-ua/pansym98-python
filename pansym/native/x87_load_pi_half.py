"""x87_load_pi_half — literal Python translation of Pansym98.exe code at
0x472f0c (discards the caller's ST0 and pushes the 80-bit pi/2 constant).

Native address range: 0x472f0c .. 0x472f15 (exclusive end), 9 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_00472f0c()  [unknown]; Ghidra's recovered
                  body signature: unkbyte10 FUN_00472f0c(void)
Callers:          -   (referenced by the __trandisp2 jump table region /
                  CRT transcendentals; no direct call references exported)
Callees:          -

Globals touched:
  0x0048abfa  (80-bit extended constant; ext80 bytes
               35 c2 68 21 a2 da 0f c9 ff 3f = mantissa 0xc90fdaa22168c235,
               sign/exp word 0x3fff -> +pi/2.  Loaded with FLD.)

Translation notes:
- ASM (authoritative, whole body):
      FSTP ST0                                  ; pop caller's ST0
      FLD  extended double ptr [0x0048abfa]     ; push the 80-bit constant
      RET
  The function discards whatever was on the x87 stack and returns the
  80-bit value stored at 0x48abfa in ST0.
- Pseudocode `return _DAT_0048abfa;` matches.
- The constant models as math.pi/2 in binary64; the native value is the
  80-bit float10 with mantissa 0xc90fdaa22168c235 (UNRESOLVED rounding:
  binary64 != float10 low bits).


Moved from the flat ``port_sync/FUN_00472f0c.py`` to
``pansym/native/x87_load_pi_half.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472f0c.py``
is now a module-alias transition shim resolving to this
module object."""

from math import pi as _pi

U32: int = 0xFFFFFFFF

# Globals at their native addresses.
# ext80(0x3fff, 0xc90fdaa22168c235): bytes 35 c2 68 21 a2 da 0f c9 ff 3f.
PI_HALF_48ABFA: float = _pi / 2.0   # @ 0x48abfa, 80-bit float10 pi/2 (binary64 model)


def x87_load_pi_half() -> float:
    """Mirror of 0x472f0c..0x472f14.

    Returns the x87 ST0 result per the pseudocode: the 80-bit constant at
    0x48abfa (binary64 model of the float10 value).
    """
    # 0x472f0c: FSTP ST0            — caller's ST0 discarded
    # 0x472f0e: FLD extended [0x48abfa]
    # 0x472f14: RET
    return PI_HALF_48ABFA


# Native-name alias (registry keeps FUN_00472f0c canonical for address
# lookups; deferred __trandisp-region caller models import this spelling).
FUN_00472f0c = x87_load_pi_half
