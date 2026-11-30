"""decompose_double — MSVCRT-style binary exponent decomposition
(Pansym98.exe @ 0x476bc3).

Native address range: 0x476bc3 .. 0x476c84 (exclusive end), 193 addresses,
19 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_00476bc3(uint param_1, uint param_2,
                                          int *param_3)
                   [__cdecl: callee does PUSH ECX/PUSH ECX for the by-value
                   8-byte arg to mantissa_to_double; ADD ESP,0xc after
                   those calls]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX; PUSH ECX; PUSH ESI;
                   ... POP ESI; LEAVE; RET
Globals touched:   FP_CONST_47ACE0 (double compare constant at 0x47ace0;
                   UNRESOLVED value — not present in the .pseudo/.asm
                   artifacts, modelled as 0.0)
Calls:            mantissa_to_double (0x476b40)
Caller:           FUN_0047803a (0x47803a)

What it does (literal):
  Decomposes the double (param_1:lo, param_2:hi) in the style of a binary
  exponent extraction:  *param_3 receives a signed exponent adjustment and
  the 80-bit return value is the input scaled to a fixed exponent window.
    - input == FP_CONST_47ACE0        -> *param_3 = 0,      return 0.0
    - input subnormal (exp==0, mant!=0) -> normalize the 64-bit pattern
      left until bit 52 appears, *param_3 = -0x3fd - shift_count, return
      mantissa_to_double(normalized, 0); bit 0x10 of byte [EBP+0xe] is the
      loop test (bit 52 of the 64-bit pattern)
    - input zero / normal             -> return mantissa_to_double(input, 0),
      *param_3 = ((hi>>4)&0x7ff) - 0x3fe  == unbiased_exponent + 1
  The returned mantissa double lies in [0.5, 1) and the pair satisfies
  input == mantissa * 2^(*param_3) for zero/normal inputs (verified: 1.0 ->
  (0.5, 1); the minimum subnormal 2^-1074 -> (0.5, -1073)).
  In the subnormal path the sign bit is re-applied (OR byte [EBP+0xf],0x80)
  only when the input is below FP_CONST_47ACE0 (FCOMP carry flag).

Translation notes:
- The 8-byte stack copy of the double is modified in place (SHL/OR on the
  dword slots) — modelled with local u32 copies, which is exactly the
  by-value stack semantics.
- x87 FCOMP + FNSTSW/SAHF flag semantics are modelled by _fcomp_flags():
  unordered (NaN) sets both C3 (ZF) and C0 (CF), matching the native
  branches (JNZ = not ZF; JNC = not CF).
- float10 locals are modelled as Python floats (binary64);
  mantissa_to_double's return is already a converted double.
- FP_CONST_47ACE0 is modelled as an _F64 slot; its bit value is UNRESOLVED
  (image constant not exported; modelled 0.0, so the equality branch fires
  for +0.0).  fp_classify (0x476c96) compares against the same address and
  carries its own _F64 slot for it.


Moved from the flat ``port_sync/FUN_00476bc3.py`` to
``pansym/native/decompose_double.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476bc3.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _fcomp_flags(a: float, b: float) -> tuple:
    """Flags produced by FCOMP b after FLD a, via FNSTSW AX / SAHF.

    Maps to condition codes C3 (ZF) and C0 (CF):
      a > b      -> ZF=0, CF=0
      a < b      -> ZF=0, CF=1
      a == b     -> ZF=1, CF=0
      unordered  -> ZF=1, CF=1   (any NaN operand)
    """
    if math.isnan(a) or math.isnan(b):
        return 1, 1
    if a == b:
        return 1, 0
    if a < b:
        return 0, 1
    return 0, 0


def _dbl(lo: int, hi: int) -> float:
    """Reinterpret (lo, hi) u32 halves as an IEEE-754 double."""
    return struct.unpack("<d", struct.pack("<II", lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


class _F64:
    """One float64 slot; models the `_DAT_` double constant global."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0) -> None:
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32:
    """One signed 32-bit slot; models the native `int *param_3` target."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Global at its native address.
# UNRESOLVED: the double constant at 0x47ace0 is image data not present in
# the decompiled artifacts; modelled as 0.0.  fp_classify (0x476c96) keeps
# its own slot for the same native address.
FP_CONST_47ACE0 = _F64(0.0)   # @ 0x47ace0


def decompose_double(lo: int, hi: int, exp_out: _I32) -> float:
    """Mirror of 0x476bc3..0x476c84.

    lo:      int (u32) — low dword of the 8-byte double at [EBP+8].
    hi:      int (u32) — high dword of the 8-byte double at [EBP+0xc].
    exp_out: _I32 — native `int *param_3` (receives the exponent code).
    Returns: float — the 80-bit x87 result (modelled as binary64).
    """
    from pansym.native.mantissa_to_double import mantissa_to_double  # native 0x476b40

    lo = _u32(lo)
    hi = _u32(hi)

    # 0x476bd1-0x476bda: FLD double [EBP+8]; FCOMP [0x47ace0]; FNSTSW AX;
    #                   SAHF; JNZ 0x476be3 (not equal / unordered -> other)
    zf, cf = _fcomp_flags(_dbl(lo, hi), FP_CONST_47ACE0.value)
    if zf:
        # 0x476bdc-0x476be1: FLDZ; XOR ESI,ESI; FSTP [EBP-8]; JMP 0x476c79
        exp_code = 0
        result = 0.0
    else:
        # 0x476be3-0x476bee: ECX=0; TEST word [EBP+0xe],0x7ff0;
        #                   JNZ 0x476c52 (normal path)
        if (hi & 0x7FF00000) != 0:
            # normal path 0x476c52:
            # FLD double [EBP+8]; PUSH ECX x3; FSTP [ESP]; CALL 0x476b40
            result = float(mantissa_to_double((lo, hi), 0))
            # MOV EAX,word [EBP+0xe] (top word); SHR EAX,4; AND AX,0x7ff;
            # MOVSX ESI,AX; SUB ESI,0x3fe   ==  ((hi >> 20) & 0x7ff) - 0x3fe
            exp_code = _i32(((hi >> 0x14) & 0x7FF) - 0x3FE)
        else:
            # 0x476bf0-0x476bf9: TEST [EBP+0xc],0xfffff; JNZ 0x476bfb;
            #                   CMP [EBP+8],0; JZ 0x476c52 (zero -> normal)
            if (hi & 0xFFFFF) == 0 and lo == 0:
                result = float(mantissa_to_double((lo, hi), 0))
                exp_code = _i32(((hi >> 0x14) & 0x7FF) - 0x3FE)
            else:
                # subnormal path 0x476bfb:
                # FLD double [EBP+8]; FCOMP [0x47ace0]; ESI=0xfffffc03
                # FNSTSW AX; SAHF; JNC 0x476c13 (not below -> below=False)
                _zf, _cf = _fcomp_flags(_dbl(lo, hi), FP_CONST_47ACE0.value)
                exp_code = _i32(0xFFFFFC03)          # -0x3fd
                below = _cf == 1                     # native CF (below/unordered)
                # 0x476c13 normalization loop:
                #   TEST byte [EBP+0xe],0x10; JNZ 0x476c2e (bit 52 present)
                while ((hi >> 16) & 0x10) == 0:
                    # SHL dword [EBP+0xc],1
                    hi = _u32(hi << 1)
                    # TEST byte [EBP+0xb],0x80; JZ skip; OR [EBP+0xc],1
                    if lo & 0x80000000:
                        hi = _u32(hi | 1)
                    # SHL dword [EBP+8],1
                    lo = _u32(lo << 1)
                    # DEC ESI
                    exp_code = _i32(exp_code - 1)
                # 0x476c2e: AND word [EBP+0xe],0xffef (clear bit 52)
                hi = _u32(hi & 0xFFEFFFFF)
                # CMP EAX(below),ECX(0); JZ skip; OR byte [EBP+0xf],0x80
                if below:
                    hi = _u32(hi | 0x80000000)
                # FLD double [EBP+8]; PUSH ECX x3; FSTP [ESP]; CALL 0x476b40;
                # FSTP [EBP-8]; ADD ESP,0xc
                result = float(mantissa_to_double((lo, hi), 0))

    # 0x476c79: EAX=[EBP+0x10] (param_3); FLD [EBP-8] (return value);
    #          MOV [EAX],ESI; POP ESI; LEAVE; RET
    exp_out.value = _i32(exp_code)
    return result


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476bc3 = decompose_double
