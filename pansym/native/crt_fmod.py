"""crt_fmod — CRT fmod core (Pansym98.exe @ 0x473cac; spills ST0/ST1,
pre-scales and reduces via crt_fmod_reduction_helper (0x473aa6); VS 1998+).

Native address range: 0x473cac .. 0x473d5e (exclusive end), 178 addresses,
10 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00473cac()  [unknown]; Ghidra's recovered
                  body signature: float10 FUN_00473cac(void)
Callers:          -   (dispatched from the CRT __trandisp jump tables)
Callees:          crt_fmod_reduction_helper (0x473aa6)

Globals touched:
  0x0048ad84 scale_up_2_pow_64  (double 2^64 = 1.8446744073709552e+19,
                   000000000000f043 — operand pre-scaling factor)

What it does (literal):
  PUSH EDX; SUB ESP,0x30; spills ST0 (the DIVIDEND y) to [ESP+0x18] and
  ST1 (the DIVISOR x) to [ESP]; XOR EDX,EDX.
  If x's exponent ([ESP+6] & 0x7fff0000) != 0 -> CALL 0x473aa6 with
  EDX = 0 and return its result.
  Else (x exponent == 0: x is zero or denormal):
    FLD x; FLD y; if x's 64-bit mantissa is zero -> FPREM (y prem x with
    x == +/-0 -> NaN/invalid) and return.
    Otherwise save x at [ESP+0xc] (the helper's [ESP+0x1c] slot), restore
    the stack order (ST0 = y, ST1 = x), set EDX |= 2, force the CW to
    |0x33f (extended precision, exceptions masked), and:
      - y_exp <= 0x7fbe: EDX |= 1; scale BOTH y and x by 2^64
        (FMUL scale_up_2_pow_64), store them back to their slots, restore
        the CW (FLDCW [ESP+0x24]) and call the helper (EDX = 3).
      - y_exp > 0x7fbe: force only |0x300 (precision), drop y, scale x
        alone by 2^64, store it back, restore the CW and call the helper
        (EDX = 2).
    Either call returns through ADD ESP,0x30; POP EDX; RET.
  Plain path (x == +/-0): FPREM directly, ADD ESP,0x30; POP EDX; RET.

Translation notes:
- Entry FPU convention: ST0 = dividend y, ST1 = divisor x; the result of
  y prem x is left in ST0.
- x87 FPREM model: ST0 <- ST0 prem ST1 (see crt_fmod_reduction_helper
  notes).
- The pseudocode's `in_ST0 - (float10)(unkint10)(in_ST0 / in_ST1) * in_ST1`
  for the zero-mantissa case is Ghidra's formula substitution for the
  0x473d57 FPREM; the ASM is authoritative.
- EDX bit semantics (consumed by 0x473aa6): bit 0 = both operands were
  scaled by 2^64 -> result rescaled by 2^-64; bit 1 = x saved at the
  [ESP+0xc]/[ESP+0x1c] slot by THIS function.
- CW values (FNSTCW/FLDCW) have no Python-visible effect; the OR masks
  0x33f / 0x300 are kept as literal data flow comments.
- _F80 / _fprem are imported from crt_fmod_reduction_helper (same native
  cluster).
- POLISH NOTE: function renamed crt_fmod; the scale global renamed
  scale_up_2_pow_64; no behavioural change.


Moved from the flat ``port_sync/FUN_00473cac.py`` to
``pansym/native/crt_fmod.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00473cac.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crt_fmod_reduction_helper import _F80, _fprem, crt_fmod_reduction_helper  # 0x473aa6


U32 = 0xFFFFFFFF

# Globals at their native addresses (byte-verified value).
scale_up_2_pow_64 = 1.8446744073709552e+19    # @ 0x48ad84, double 2^64


def crt_fmod(st0: float = 0.0, st1: float = 0.0, cw: int = 0x027F) -> float:
    """Mirror of 0x473cac..0x473d5d.

    st0: x87 ST0 at entry = DIVIDEND y (binary64 model of the 80-bit
         value).
    st1: x87 ST1 at entry = DIVISOR x.
    cw:  current x87 control word model (FNSTCW source).
    Returns fmod(y, x) as the resulting ST0 (binary64 model).
    """
    # 0x473cac-0x473cb4: PUSH EDX ; SUB ESP,0x30 ; FSTP extended [ESP+0x18]
    #                    ; FSTP extended [ESP]
    y = _F80.from_float(st0)              # dividend, spilled at [ESP+0x18]
    x = _F80.from_float(st1)              # divisor,  spilled at [ESP]
    # 0x473cb7-0x473cc2: XOR EDX,EDX ; MOV EAX,[ESP+6] ; TEST EAX,0x7fff0000
    #                    ; JE 0x473cce
    edx = 0
    x_d6 = ((x.man >> 48) & 0xFFFF) | ((x.se & 0xFFFF) << 16)
    if (x_d6 & 0x7FFF0000) != 0:
        # 0x473cc4-0x473ccd: CALL 0x473aa6 ; ADD ESP,0x30 ; POP EDX ; RET
        return crt_fmod_reduction_helper(edx, x, y, None, cw)
    # 0x473cce-0x473cd1: FLD x ; FLD y      (ST0 = y, ST1 = x)
    # 0x473cd5-0x473cdc: MOV EAX,[ESP] ; OR EAX,[ESP+4] ; JE 0x473d57
    if x.man == 0:
        # 0x473d57-0x473d5d: FPREM ; ADD ESP,0x30 ; POP EDX ; RET
        #   (x == +/-0: y prem 0 -> NaN/invalid per IEEE)
        return _fprem(y.to_float(), x.to_float())
    # 0x473cde-0x473ce7: FXCH ; FSTP [ESP+0xc] ; FLD x ; FXCH
    saved_x = x                           # caller's save -> helper's
    #                                     # [ESP+0x1c] slot
    # 0x473ce9-0x473cfd: OR EDX,2 ; FNSTCW [ESP+0x24] ; EAX = CW|0x33f ;
    #                    [ESP+0x28] = EAX ; FLDCW [ESP+0x28]
    edx |= 2
    _ = (cw & 0xFFFF) | 0x33F             # FLDCW source (no Python effect)
    # 0x473d01-0x473d0f: EAX = [ESP+0x20] & 0x7fff (y exponent) ;
    #                    CMP EAX,0x7fbe ; JA 0x473d29
    if (y.se & 0x7FFF) <= 0x7FBE:
        # 0x473d11-0x473d27: OR EDX,1 ; FMUL [0x48ad84](2^64) ;
        #                    FSTP [ESP+0x18] ; FMUL [0x48ad84] ;
        #                    FSTP [ESP] ; JMP 0x473d49
        edx |= 1
        y = _F80.from_float(y.to_float() * scale_up_2_pow_64)
        x = _F80.from_float(x.to_float() * scale_up_2_pow_64)
        # 0x473d49-0x473d4c: FLDCW [ESP+0x24]  (restore CW)
        # 0x473d4d-0x473d56: CALL 0x473aa6 ; ADD ESP,0x30 ; POP EDX ; RET
        return crt_fmod_reduction_helper(edx, x, y, saved_x, cw)
    # 0x473d29-0x473d3e: FNSTCW [ESP+0x24] ; EAX = CW|0x300 ;
    #                    [ESP+0x28] = EAX ; FLDCW ; FSTP ST0 (drop y)
    _ = (cw & 0xFFFF) | 0x300             # FLDCW source (no Python effect)
    # 0x473d40-0x473d48: FMUL [0x48ad84](2^64) ; FSTP [ESP]
    x = _F80.from_float(x.to_float() * scale_up_2_pow_64)
    # 0x473d49-0x473d4c: FLDCW [ESP+0x24]  (restore CW)
    # 0x473d4d-0x473d56: CALL 0x473aa6 ; ADD ESP,0x30 ; POP EDX ; RET
    return crt_fmod_reduction_helper(edx, x, y, saved_x, cw)


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00473cac = crt_fmod
