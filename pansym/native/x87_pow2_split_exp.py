"""x87_pow2_split_exp — literal Python translation of Pansym98.exe code at
0x472aa0 (computes 2**ST0 by integer/fraction splitting on the x87).

Native address range: 0x472aa0 .. 0x472ab5 (exclusive end), 21 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_00472aa0()  [unknown]; Ghidra body type
                   float10 (80-bit x87 result returned on the FPU stack)
Frame:             leaf (operates entirely on the x87 register stack)
Globals touched:   none
Calls:             -
Callers:           0x46f4b2 (crt_fpow, the pow/log wrapper: FYL2X then
                   CALL 0x472aa0 then CMP CL,0x1)

What it does (literal):
  FLD ST0 ; FRNDINT ; FSUBR ST1,ST0 ; FXCH ; FCHS ; F2XM1 ; FLD1 ; FADDP ;
  FSCALE ; FSTP ST1 ; RET — i.e. computes 2**ST0 as
  2**(rnd + frac) = 2**frac * 2**rnd with frac = ST0 - ROUND(ST0), matching
  Ghidra's pseudocode
  `fscale(1 + f2xm1(-(ROUND(in_ST0) - in_ST0)), ROUND(in_ST0))`.

Translation notes:
- float10 (80-bit x87) is modelled as binary64 per slice convention; the
  intermediate values here (an integer rnd and a fraction with |frac| <= 0.5
  under the default RC=nearest-even control word) are exactly representable,
  so the binary64 model is exact.
- The caller at 0x46f506 executes CMP CL,0x1 immediately after the RET; CL
  is caller register state that this leaf leaves untouched.  The deferred
  caller model crt_fpow unpacks `uVar1, cl = <this>(uVar1)`, so this
  translation returns (result, cl) with cl echoed back unchanged
  (documented; not produced by the native body).
- FRNDINT rounds per the x87 RC field; default control word 0x27F is
  round-to-nearest-even == Python round() (same UNRESOLVED-RC caveat as
  the clean __frnd.py helper).


Moved from the flat ``port_sync/FUN_00472aa0.py`` to
``pansym/native/x87_pow2_split_exp.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472aa0.py``
is now a module-alias transition shim resolving to this
module object."""

U32: int = 0xFFFFFFFF


def x87_pow2_split_exp(st0: float = 0.0, cl: int = 0) -> tuple[float, int]:
    """Mirror of 0x472aa0..0x472ab4.

    st0: x87 ST0 at entry (binary64 model).
    cl:  native CL at the call site (echoed back for the deferred
         caller model; unchanged by the native body).
    Returns: (ST0 after the sequence, CL).
    """
    st0 = float(st0)

    # 0x472aa0: FLD ST0          — ST1 = ST0 = x
    x = st0
    # 0x472aa2: FRNDINT          — ST0 = ROUND(x)   (RC=nearest-even modelled)
    rnd = float(round(x))
    # 0x472aa4: FSUBR ST1,ST0    — ST1 = ST0 - ST1 = rnd - x
    # 0x472aa6: FXCH             — ST0 = rnd - x ; ST1 = rnd
    # 0x472aa8: FCHS             — ST0 = x - rnd  (= frac)
    frac = x - rnd
    # 0x472aaa: F2XM1            — ST0 = 2**frac - 1   (|frac| < 1 required)
    f = (2.0 ** frac) - 1.0
    # 0x472aac: FLD1             — ST0 = 1 ; ST1 = 2**frac - 1
    # 0x472aae: FADDP            — ST1 = (2**frac - 1) + 1 ; pop
    f = f + 1.0
    # 0x472ab0: FSCALE           — ST0 = 2**frac * 2**rnd
    #           (FSCALE uses RoundTowardZero(ST1); ST1 = rnd is integral)
    result = f * (2.0 ** rnd)
    # 0x472ab2: FSTP ST1         — pop rnd
    # 0x472ab4: RET
    return result, cl & 0xFF


# Native-name alias (registry keeps FUN_00472aa0 canonical for address
# lookups; clean caller crt_fpow imports this spelling).
FUN_00472aa0 = x87_pow2_split_exp
