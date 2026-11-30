"""complex_abs_scaled (FUN_0044c4ee) — scaled complex absolute value, cabs (op 0xa).

Native address range: 0x44c4ee .. 0x44c562 (exclusive end), 116 addresses,
14 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_0044c4ee(void)  [unknown; complex operand in
                   ST0/ST1, scalar result in ST0; status returned in CF]
Globals touched:   one constant @ 0x483e80 (double constant 1.0);
                   error-code slot @ 0x489bd0 and dispatcher flag @
                   0x489c10 (both in the shared state block owned by
                   FUN_0045c4d0).
Calls:             FUN_0046ee80 (0x46ee80), FUN_0045c910 (0x45c910),
                   FUN_0045c990 (0x45c990).
Callers:           0x44c6d7, 0x44c3f8, 0x4507fc, 0x450a46.

Translation notes:
- Scaled complex absolute value (op 0xa = "cabs"): with a = ST0, b = ST1,
  the result is max(|a|,|b|) * sqrt(1 + (min/max)**2), computed on the
  larger-magnitude branch; the "addition underflow" early-out returns
  |b| directly when |a|+|b| == |b| (i.e. |a| lost against |b|).
- ASM order (authoritative, matches pseudo): CALL FUN_0045c910(4,10,1);
  FABS; FXCH; FABS; FCOM; FSTSW; SAHF; JP -> 0x44c549 (NaN error);
  JA -> 0x44c513 (|b| > |a| branch); else FST [EBP-0x8]; FADD ST0,ST1;
  FCOMP [EBP-0x8]; FLD [EBP-0x8]; FSTSW; SAHF; JP -> error; JNZ -> 0x44c52a
  (compute); equal -> FSTP ST1 (result = |b|), CLC, RET.
  0x44c52a / 0x44c513: FXCH; FDIV ST0,ST1; FMUL ST0; FADD [0x483e80];
  CALL 0x46ee80; CMP [0x489c10],0; JNZ -> 0x44c553; FMULP; CLC; RET.
- Carry flag: CLC on success, STC on both error paths; the native caller
  tests JC right after the CALL.  Modelled as a (result, carry) tuple
  (carry=True == native CF set == error reported).
- Error paths: 0x44c549: MOV [0x489bd0],1; FSTP ST1; PUSH 0xa;
  CALL FUN_0045c990; STC; RET.  0x44c553 (dispatcher flag set): MOV
  [0x489bd0],1; PUSH 0xa; CALL FUN_0045c990; STC; RET (no FSTP here).
- 0x483e80 = 1.0 (bytes 00 00 00 00 00 00 f0 3f at 0x483e80, read via
  REA).
- FUN_0046ee80 spills ST0 to the stack and tails into the FSQRT wrapper;
  its on-disk Python model returns None (UNRESOLVED x87-through-memory
  return), so the multiply below uses its return verbatim per the
  pseudocode's `fVar1 = FUN_0046ee80(); return fVar1 * ...`.
- x87 values are Python floats (binary64); native arithmetic is 80-bit.
  [80-bit]


Moved from the flat ``port_sync/FUN_0044c4ee.py`` to
``pansym/native/complex_abs_scaled.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044c4ee.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math

# 0x483e80: double constant 1.0 (bytes 00 00 00 00 00 00 f0 3f).
CONST_ONE_00483E80 = 1.0


def complex_abs_scaled(x87: list[float]) -> tuple[float | None, bool]:
    """Mirror of 0x44c4ee..0x44c561.

    x87: list modelling the x87 register stack (x87[0] is ST0); the complex
         operand is (x87[0], x87[1]) = (a, b).
    Returns: (result, carry) where carry models the native CF (False = CLC
             success, True = STC error); result is the native ST0 (None on
             the error-report path, matching FUN_0045c990's model).
    """
    from pansym.runtime.crt.math_operation_dispatch import _r32g, _w32g  # native 0x45c4d0 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c910  # native 0x45c910 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c990  # native 0x45c990 (polished separately)
    from pansym.runtime.crt.math import FUN_0046ee80  # native 0x46ee80 (polished separately)

    # 0x44c4f3-0x44c501: PUSH 0x1; PUSH 0xa; PUSH 0x4; CALL 0x45c910;
    #                    ADD ESP,0xc -> FUN_0045c910(4, 10, 1, x87)
    FUN_0045c910(4, 10, 1, x87)
    # ST0/ST1 unchanged by the callee snapshot.
    # 0x44c501-0x44c505: FABS; FXCH; FABS -> ST0 = |b|, ST1 = |a|
    fa = abs(x87[0])            # |a|
    fb = abs(x87[1])            # |b|
    # 0x44c505-0x44c50b: FCOM; FNSTSW AX; SAHF (compare |b| vs |a|)
    if math.isnan(fb) or math.isnan(fa):
        # 0x44c549: JP 0x0044c549 (unordered)
        _w32g(0x489BD0, 1)
        # 0x44c549-0x44c54f: FSTP ST1
        if len(x87) > 1:
            del x87[1]          # FSTP ST1 (pop slot 1)
        # 0x44c54f-0x44c55b: PUSH 0xa; CALL 0x45c990; ADD ESP,0x4; STC
        FUN_0045c990([10], x87)
        return None, True
    if fb > fa:
        # ---- 0x44c513 (JA): |b| > |a| ----
        # 0x44c513-0x44c515: FXCH -> ST0 = |a|, ST1 = |b|
        # 0x44c515-0x44c517: FDIV ST0,ST1 -> q = |a|/|b|
        q = fa / fb
        # 0x44c517-0x44c518: FMUL ST0 -> q*q
        # 0x44c518-0x44c51b: FADD double ptr [0x483e80] -> q*q + 1.0
        # 0x44c51b-0x44c51d: CALL 0x46ee80 (spill+FSQRT dispatch chain)
        fVar1 = FUN_0046ee80(q * q + CONST_ONE_00483E80)
        # 0x44c51d-0x44c523: CMP dword ptr [0x489c10],0x0; JNZ 0x44c553
        if _r32g(0x489C10) != 0:
            _w32g(0x489BD0, 1)
            FUN_0045c990([10], x87)
            return None, True
        # 0x44c529-0x44c52a: FMULP -> ST0 = |b| * fVar1; CLC; RET
        return fb * fVar1, False
    # ---- fall-through: |b| <= |a| ----
    # 0x44c50d-0x44c50f: FST double ptr [EBP-0x8] (m = |b|, no pop)
    local_8 = fb
    # 0x44c50f-0x44c510: FADD ST0,ST1 -> ST0 = |b| + |a|
    # 0x44c510-0x44c512: FCOMP double ptr [EBP-0x8]; FLD double ptr [EBP-0x8]
    #   (compare (|a|+|b|) vs |b|, pop both, push |b| back)
    # 0x44c512-0x44c518: FNSTSW AX; SAHF
    if math.isnan(fa + fb) or math.isnan(local_8):
        # 0x44c549: JP 0x0044c549
        _w32g(0x489BD0, 1)
        if len(x87) > 1:
            del x87[1]          # FSTP ST1
        FUN_0045c990([10], x87)
        return None, True
    if (fa + fb) != local_8:
        # ---- 0x44c52a (JNZ): normal compute path ----
        # 0x44c52a-0x44c52c: FXCH -> ST0 = |a|, ST1 = |b|
        # 0x44c52c-0x44c52e: FDIV ST0,ST1 -> q = |b|/|a|
        q = fb / fa
        # 0x44c52e-0x44c52f: FMUL ST0 -> q*q
        # 0x44c52f-0x44c532: FADD double ptr [0x483e80] -> q*q + 1.0
        # 0x44c532-0x44c534: CALL 0x46ee80
        fVar1 = FUN_0046ee80(q * q + CONST_ONE_00483E80)
        # 0x44c534-0x44c53a: CMP dword ptr [0x489c10],0x0; JNZ 0x44c553
        if _r32g(0x489C10) != 0:
            _w32g(0x489BD0, 1)
            FUN_0045c990([10], x87)
            return None, True
        # 0x44c53e-0x44c53f: FMULP -> ST0 = |a| * fVar1; CLC; RET
        return fa * fVar1, False
    # equal: |a|+|b| == |b| -> result is |b| (0x44c524-0x44c528):
    #   FSTP ST1 (pop ST1, leaving |b| in ST0); CLC; JMP 0x44c547 (RET)
    return local_8, False
