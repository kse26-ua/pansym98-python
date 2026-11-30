"""crt_pow_special_cases — CRT pow two-double special-case table reduction
(Pansym98.exe @ 0x47402b; caller crt_fpow (0x46f4b2); VS 1998+ CRT).

Native address range: 0x47402b .. 0x47415b (exclusive end), 304 addresses,
33 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0047402b(int param_1, int param_2,
                   double param_3, double *param_4)   [__cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ECX; PUSH ECX; PUSH ESI;
                  ... POP ESI; LEAVE; RET
Globals touched:   pow_threshold_lo (double compare constant @ 0x47ace0),
                   pow_threshold_hi (double compare constant @ 0x47bba0),
                   pow_result_pos_one / pow_result_neg_one /
                   pow_result_half (double result constants @
                   0x48b160/0x48b168/0x48b180)
                   — all five are image data not present in the export
                   artifacts (UNRESOLVED values, modelled as 0.0 slots).
Calls:            crt_pow_exponent_classify (0x47415b)
Caller:           0x46f4b2 (crt_fpow)

What it does (literal):
  Computes a two-double special-case table reduction.  x is the double
  formed by (param_1:lo, param_2:hi); dVar1 starts as |x|-style value
  (negated when x < pow_threshold_lo).  Dispatch on the bit-pattern
  classes of y = param_3 and x:
    - y == +inf (hi 0x7ff00000, lo 0): compare dVar1 against
      pow_threshold_hi -> dVar1 > : pow_result_pos_one; dVar1 < : 0.0;
      dVar1 == : pow_result_neg_one with return value 1.
    - y == -inf (hi 0xfff00000, lo 0): compare dVar1 against
      pow_threshold_hi -> dVar1 > : 0.0; dVar1 < : pow_result_pos_one;
      dVar1 == : pow_result_neg_one with return value 1; unordered:
      pow_result_pos_one.
    - x == +inf: compare y against pow_threshold_lo -> y > :
      pow_result_pos_one; y < : 0.0; y == : 1.0.
    - x == -inf: iVar2 = crt_pow_exponent_classify(y); y > : +/-
      pow_result_pos_one by iVar2 == 1; y < : pow_result_half if
      iVar2 == 1 else 0.0; y == : 1.0.
    - any NaN bit pattern (y or x with a nonzero payload/quiet bit, or
      any other hi pattern) reaches LAB_004740b6 too; the checks there
      return 0 unless x is exactly +/-inf.
  On the value paths *param_4 receives dVar1 and 0 is returned.

Translation notes:
- x87 FCOMP + FNSTSW/SAHF flags are modelled by _fcomp_flags()
  (ZF=C3, CF=C0, unordered sets both), matching the native branches
  (JA = CF==0 and ZF==0, JBE = CF|ZF==1, JC/JNC = CF).
- All branches follow the assembly's explicit jump targets; the
  Ghidra pseudocode's `goto LAB_004740b6` for NaN payloads is the same
  target as the plain fall-through in the asm (0x474062 JNZ 0x47408e ->
  0x47408e JNZ 0x4740b6).
- The double constants are zero-initialised bss in the image; their
  runtime values are UNRESOLVED (no-guessing protocol: unrecovered
  runtime values are never approximated).
- POLISH NOTE: globals renamed pow_threshold_lo / pow_threshold_hi /
  pow_result_pos_one / pow_result_neg_one / pow_result_half (native
  addresses kept in comments); function renamed crt_pow_special_cases;
  callee wired to clean crt_pow_exponent_classify (0x47415b, this
  batch); no behavioural change.
- KNOWN CONSUMER DISCREPANCY (not retro-edited): clean crt_fpow
  (FUN_0046f4b2.py) lazy-imports this module by raw stem and calls it
  as FUN_0047402b(float, float, None) — a 3-arg call that cannot bind
  this 4-arg native signature; the raw caller side had the same model
  gap.  Kept structural here.


Moved from the flat ``port_sync/FUN_0047402b.py`` to
``pansym/native/crt_pow_special_cases.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047402b.py``
is now a module-alias transition shim resolving to this
module object."""

import math
import struct

from pansym.native.crt_pow_exponent_classify import crt_pow_exponent_classify  # native 0x47415b (this batch)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _fcomp_flags(a: float, b: float) -> tuple[int, int]:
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


def _hi(param_3: float) -> int:
    """High u32 dword of the binary64 param_3."""
    return struct.unpack("<II", struct.pack("<d", param_3))[1]


def _lo(param_3: float) -> int:
    """Low u32 dword of the binary64 param_3."""
    return struct.unpack("<II", struct.pack("<d", param_3))[0]


class _F64:
    """One float64 slot; models the `_DAT_` double constant global."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Globals at their native addresses.
# UNRESOLVED: all five double constants are image bss not present in the
# decompiled artifacts; modelled as 0.0 slots.
pow_threshold_lo = _F64(0.0)      # @ 0x47ace0
pow_threshold_hi = _F64(0.0)      # @ 0x47bba0
pow_result_pos_one = _F64(0.0)    # @ 0x48b160
pow_result_neg_one = _F64(0.0)    # @ 0x48b168
pow_result_half = _F64(0.0)       # @ 0x48b180


def crt_pow_special_cases(param_1: int, param_2: int, param_3: float,
                          param_4: _F64) -> int:
    """Mirror of 0x47402b..0x47415b.

    param_1: int (u32) — low dword of x at [EBP+8].
    param_2: int (u32) — high dword of x at [EBP+0xc].
    param_3: float — the double y at [EBP+0x10].
    param_4: _F64 — native `double *param_4` at [EBP+0x18].
    Returns: int — ESI (1 only on the two y-side "equal" arms, else 0).
    """
    param_1 = _u32(param_1)
    param_2 = _u32(param_2)

    # 0x47402b-0x474032: FLD double [EBP+8]; FCOMP [0x47ace0]; FLD [EBP+8]
    # 0x47403a-0x474048: FNSTSW AX; SAHF; JNC 0x474048 (not below -> skip)
    _zf, _cf = _fcomp_flags(_dbl(param_1, param_2), pow_threshold_lo.value)
    dVar1 = _dbl(param_1, param_2)
    if _cf == 1:
        # 0x474046: FCHS — dVar1 = -dVar1 (x < pow_threshold_lo)
        dVar1 = -dVar1
    # 0x474048-0x47405a: FSTP [EBP-8]; EAX=0x7ff00000; ECX=0xfff00000;
    #                    CMP [EBP+0x14],EAX; JNZ 0x47408e

    if _hi(param_3) == 0x7FF00000:
        # 0x474064-0x474068: CMP [EBP+0x10],EDX; JNZ 0x4740b6 (NaN -> disp)
        if _lo(param_3) == 0:
            # 0x47406d-0x474077: FLD dVar1; FCOMP [0x47bba0]; JA 0x4740d2
            _zf2, _cf2 = _fcomp_flags(dVar1, pow_threshold_hi.value)
            if _cf2 == 0 and _zf2 == 0:
                # 0x4740d2: dVar1 = pow_result_pos_one; -> LAB_00474151
                dVar1 = pow_result_pos_one.value
                param_4.value = dVar1
                return 0
            # 0x47407d-0x474087: FLD dVar1; FCOMP [0x47bba0]; JC 0x4740e8
            _zf3, _cf3 = _fcomp_flags(dVar1, pow_threshold_hi.value)
            if _cf3 == 1:
                # 0x4740e8: dVar1 = 0.0; -> LAB_00474151
                dVar1 = 0.0
                param_4.value = dVar1
                return 0
            # 0x47407b: equal arm — FLD [0x48b168]; ESI=1; FSTP [EAX]
            param_4.value = pow_result_neg_one.value
            return 1
    elif _hi(param_3) == 0xFFF00000:
        # 0x47408e-0x474098: CMP [EBP+0x14],ECX; JNZ->disp handled above;
        #                    CMP [EBP+0x10],EDX; JNZ 0x4740b6 (NaN -> disp)
        if _lo(param_3) == 0:
            # 0x4740a1-0x4740ab: FLD dVar1; FCOMP [0x47bba0]; JA 0x4740e8
            _zf2, _cf2 = _fcomp_flags(dVar1, pow_threshold_hi.value)
            if _cf2 == 0 and _zf2 == 0:
                # 0x4740e8: dVar1 = 0.0; -> LAB_00474151
                dVar1 = 0.0
                param_4.value = dVar1
                return 0
            # 0x4740b1-0x4740bb: FLD dVar1; FCOMP [0x47bba0]; JC 0x4740d2
            _zf3, _cf3 = _fcomp_flags(dVar1, pow_threshold_hi.value)
            if _cf3 == 1:
                # 0x4740d2: dVar1 = pow_result_pos_one; -> LAB_00474151
                dVar1 = pow_result_pos_one.value
                param_4.value = dVar1
                return 0
            if not (_cf3 == 0 and _zf3 == 0):
                # JNC 0x47407b taken: equal arm
                param_4.value = pow_result_neg_one.value
                return 1
            # fall-through JMP 0x4740d2 (unordered with pow_threshold_hi)
            dVar1 = pow_result_pos_one.value
            param_4.value = dVar1
            return 0
    # else: fall through to LAB_004740b6

    # LAB_004740b6 (0x4740b6): x bit-pattern dispatch
    # 0x4740b6-0x4740bd: CMP [EBP+0xc],EAX(0x7ff00000); JNZ 0x4740ec
    if param_2 == 0x7FF00000:
        # 0x4740c3-0x4740c7: CMP [EBP+0x8],EDX; JNZ 0x474156 (ret ESI=0)
        if param_1 != 0:
            return 0
        # 0x4740cd-0x4740d7: FLD [EBP+0x10]; FCOMP [0x47ace0]; JBE 0x4740da
        _zf4, _cf4 = _fcomp_flags(param_3, pow_threshold_lo.value)
        if not (_cf4 == 1 or _zf4 == 1):
            # 0x4740da skipped: FLD [0x48b160]; JMP 0x474151
            dVar1 = pow_result_pos_one.value
            param_4.value = dVar1
            return 0
        # 0x4740da-0x4740e4: FLD [EBP+0x10]; FCOMP [0x47ace0];
        #                   JNC 0x47414f
        _zf5, _cf5 = _fcomp_flags(param_3, pow_threshold_lo.value)
        if _cf5 == 0:
            # 0x47414f: FLD1 -> dVar1 = 1.0
            dVar1 = 1.0
        else:
            # 0x4740e6 path: FLDZ -> dVar1 = 0.0
            dVar1 = 0.0
        param_4.value = dVar1
        return 0
    # 0x4740ec-0x4740f0: CMP [EBP+0xc],ECX(0xfff00000); JNZ 0x474156
    if param_2 != 0xFFF00000:
        return 0
    # 0x4740f3-0x4740f7: CMP [EBP+0x8],EDX; JNZ 0x474156
    if param_1 != 0:
        return 0
    # 0x4740fd-0x474107: FLD [EBP+0x10]; PUSH ECX x2; FSTP [ESP];
    #                   CALL 0x47415b
    iVar2 = crt_pow_exponent_classify(param_3)
    # 0x47410c-0x474122: FLD [EBP+0x10]; FCOMP [0x47ace0]; ECX=EAX;
    #                    FNSTSW AX; SAHF; JBE 0x47412a
    _zf6, _cf6 = _fcomp_flags(param_3, pow_threshold_lo.value)
    if not (_cf6 == 1 or _zf6 == 1):
        # y > pow_threshold_lo: FLD [0x48b160]; CMP ECX,1; JNZ 0x474122
        dVar1 = pow_result_pos_one.value
        if iVar2 == 1:
            # 0x474120: FCHS; FSTP [EBP+0x10]; FLD [EBP+0x10]
            dVar1 = -dVar1
        param_4.value = dVar1
        return 0
    # 0x474122-0x47412c: FLD [EBP+0x10]; FCOMP [0x47ace0]; JNC 0x47414f
    _zf7, _cf7 = _fcomp_flags(param_3, pow_threshold_lo.value)
    if _cf7 == 0:
        # 0x47414f: FLD1 -> dVar1 = 1.0
        dVar1 = 1.0
        param_4.value = dVar1
        return 0
    # y < pow_threshold_lo: CMP ECX,1; JNZ 0x474145
    if iVar2 == 1:
        # 0x47412f-0x474134: FLD [0x48b180]
        dVar1 = pow_result_half.value
    else:
        # 0x474145: FLDZ -> dVar1 = 0.0
        dVar1 = 0.0
    param_4.value = dVar1
    return 0


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_0047402b = crt_pow_special_cases
