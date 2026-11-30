"""fp_classify — MSVCRT `_fpclass` equivalent (Pansym98.exe @ 0x476c96).

Native address range: 0x476c96 .. 0x476d28 (exclusive end), 146 addresses,
17 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00476c96(int param_1, uint param_2)
                   [__cdecl: plain RETs, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Globals touched:   FP_CONST_47ACE0 (double compare constant at 0x47ace0;
                   UNRESOLVED value, modelled as 0.0 — the equality test
                   is the zero test)
Calls:            fp_inf_nan_classify (0x476b69)
Caller:           0x47415b

What it does (literal):
  Classifies the double bit pattern (param_1:lo, param_2:hi) and returns a
  bitmask-style status code (fpclass-like):
    exp all-ones (any INF/NAN)  -> code from fp_inf_nan_classify:
                                   1 (+INF) -> 0x200
                                   2 (-INF) -> 4
                                   3 (QNAN) -> 2
                                   4 (SNAN) -> 1
    subnormal                   -> 0x80 (positive) / 0x10 (negative)
    equal to FP_CONST_47ACE0    -> 0x40 (positive) / 0x20 (negative)
    normal                      -> 0x100 (positive) / 0x08 (negative)
  The negative-side codes follow the 32-bit wrap of the
  NEG/SBB/AND-AL/ADD idiom (see translation notes); the positive codes are
  the plain ADD constants.

Translation notes:
- ASM AUTHORITY on the sign-mixing idioms (verified against
  decompiled/FUN_00476c96.asm.txt): the native code does
  NEG EAX; SBB EAX,EAX; AND AL,imm8; ADD EAX,imm.  After SBB, EAX is
  0x00000000 (positive input) or 0xFFFFFFFF (negative input); `AND AL,imm8`
  only rewrites the LOW BYTE, so for negatives EAX keeps its 0xFFFFFF top
  bits (e.g. 0xFFFFFF90), and the following ADD wraps at 32 bits:
      negative subnormal: 0xFFFFFF90 + 0x80   -> 0x10
      negative zero:      0xFFFFFFE0 + 0x40   -> 0x20
      negative normal:    0xFFFFFF08 + 0x100  -> 0x08
  The raw translation applied the imm8 to a zero-extended 0/-1 and produced
  0x110/0x20/0x108; that contradicts the asm and is corrected here.
  UNRESOLVED: the true runtime intent of the 0x10/0xF8 results (which do
  not match the documented MSVCRT _FPCLASS_NDENORM/_FPCLASS_NNORM codes)
  cannot be established from the artifacts; the code follows the asm
  bit-for-bit.
- The fp_inf_nan_classify call site pushes the caller's own (param_1,
  param_2) double onto the stack (PUSH ECX; PUSH ECX; FSTP [ESP]) — Ghidra's
  pseudocode shows `FUN_00476b69()` with no args because its signature was
  unknown; the Python call passes the two dwords.
- x87 FCOMP + FNSTSW/SAHF flags are modelled by _fcomp_flags (ZF=C3, CF=C0,
  unordered sets both).
- UNRESOLVED: FP_CONST_47ACE0 is image data not present in the artifacts,
  modelled as 0.0 (see decompose_double, which keeps its own slot).


Moved from the flat ``port_sync/FUN_00476c96.py`` to
``pansym/native/fp_classify.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476c96.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct

from pansym.native.fp_inf_nan_classify import fp_inf_nan_classify  # native 0x476b69 (this batch)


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
# Global at its native address.
# UNRESOLVED: the double constant at 0x47ace0 is image data not present in
# the decompiled artifacts; modelled as 0.0 (the equality branch is the
# +-0 test).  decompose_double (0x476bc3) keeps its own slot for it.
FP_CONST_47ACE0 = _F64(0.0)   # @ 0x47ace0


def _sign_mix(sign16: int, and_imm: int, add_imm: int) -> int:
    """Mirror of NEG EAX; SBB EAX,EAX; AND AL,imm8; ADD EAX,imm (native EAX
    holds 0 or 0x8000 according to the sign bit of the double's top word).

    After SBB, EAX is 0 (input sign clear) or 0xFFFFFFFF (sign set); AND on
    AL only rewrites the low byte, then the ADD wraps at 32 bits.  The full
    32-bit semantics are kept so the native wraparound is reproduced:
      sign clear -> 0 + add_imm
      sign set   -> (0xFFFFFF00 | and_imm) + add_imm, wrapped to 32 bits.
    """
    eax = 0 if sign16 == 0 else 0xFFFFFFFF
    eax = (eax & 0xFFFFFF00) | (eax & and_imm)
    return _i32(eax + add_imm)


def fp_classify(lo: int, hi: int) -> int:
    """Mirror of 0x476c96..0x476d28 (fpclass-like classifier).

    lo: int (u32) — low dword of the 8-byte double at [EBP+8].
    hi: int (u32) — high dword of the 8-byte double at [EBP+0xc].
    Returns: int status code (native EAX); see module docstring for the
             sign-dependent code table.
    """
    lo = _u32(lo)
    hi = _u32(hi)

    # 0x476c9b-0x476ca3: EAX=[EBP+0xe] (top word of hi dword);
    #                   ECX=0x7ff0; EDX=EAX&ECX; CMP DX,CX;
    #                   JNZ 0x476cd6 (not all-ones exponent -> other paths)
    if ((hi >> 16) & 0xFFFF) & 0x7FF0 == 0x7FF0:
        # 0x476ca5-0x476cb2: FLD double [EBP+8]; PUSH ECX x2; FSTP [ESP];
        #                   CALL 0x476b69; POP ECX x2
        cls = fp_inf_nan_classify(lo, hi)
        # 0x476cb7-0x476cc6: DEC EAX; JZ -> 0x200 (was 1, +INF);
        #                   DEC; JZ -> 2 (was 3, QNAN); DEC; JZ -> 4 (was 2,
        #                   -INF); else -> 1 (was 4, SNAN)
        if cls == 1:
            return 0x200
        if cls == 3:
            return 2
        if cls == 2:
            return 4
        return 1

    # 0x476cd6-0x476cdd: AND EAX,0x8000 (sign of the top word);
    #                   TEST DX,DX (exponent field); MOV ECX,EAX;
    #                   JNZ 0x476d00 (exponent != 0 -> normal/zero path)
    sign16 = ((hi >> 16) & 0xFFFF) & 0x8000
    exp_field = ((hi >> 16) & 0xFFFF) & 0x7FF0
    if exp_field == 0:
        # 0x476ce0-0x476ce9: TEST [EBP+0xc],0xfffff; JNZ subnormal;
        #                   CMP [EBP+8],0; JZ 0x476d00 (zero -> normal path)
        if (hi & 0xFFFFF) != 0 or lo != 0:
            # subnormal 0x476cf1: EAX=ECX; NEG EAX; SBB EAX,EAX (0 or -1);
            #                     AND AL,0x90; ADD EAX,0x80
            return _sign_mix(sign16, 0x90, 0x80)

    # 0x476d00 (normal or zero): FLD double [EBP+8]; FCOMP [0x47ace0];
    #          FNSTSW AX; SAHF; MOV EAX,ECX; JNZ 0x476d1b (not equal)
    zf, _cf = _fcomp_flags(_dbl(lo, hi), FP_CONST_47ACE0.value)
    if zf:
        # equal 0x476d0f: NEG EAX; SBB EAX,EAX; AND AL,0xe0; ADD EAX,0x40
        return _sign_mix(sign16, 0xE0, 0x40)
    # 0x476d1b: NEG EAX; SBB EAX,EAX; AND AL,0x8; ADD EAX,0x100
    return _sign_mix(sign16, 0x08, 0x100)


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476c96 = fp_classify
