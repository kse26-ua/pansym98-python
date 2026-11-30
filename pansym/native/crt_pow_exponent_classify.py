"""crt_pow_exponent_classify — CRT pow exponent integrality/parity
classifier (Pansym98.exe @ 0x47415b; caller crt_pow_special_cases
(0x47402b); VS 1998+ CRT).

Native address range: 0x47415b .. 0x4741c0 (exclusive end), 101 addresses,
10 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0047415b(double param_2)   [__cdecl]
                   (Ghidra prints `__thiscall` with a spurious this because
                   the callee FUN_00476c96's prototype was unknown; the asm
                   shows a plain cdecl double argument at [EBP+8].)
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ECX; PUSH ECX; ... LEAVE; RET
Globals touched:   pow_exponent_divisor (double divisor @ 0x47d550;
                   UNRESOLVED image bss, modelled as a 0.0 slot)
Calls:            FUN_00476c96 (0x476c96, fp-classify; other slice — still
                   raw, lazy import kept),
                   __frnd (0x476c84; pansym/native/__frnd.py)
Caller:           crt_pow_special_cases (0x47402b)

What it does (literal):
  Classifies the double y = param_2:
    uVar1 = FUN_00476c96(lo(y), hi(y))
    if (uVar1 & 0x90) != 0            -> return 0
    if __frnd(y) != y                 -> return 0
    y = y / pow_exponent_divisor   (the stack slot [EBP+8] is overwritten
                                    here)
    if __frnd(y) == y                 -> return 2
    else                              -> return 1

Translation notes:
- __frnd models FRNDINT (80-bit, default RC = nearest-even); the input is
  a double so the rounded result is exactly representable in binary64.
- The native FSTP [EBP+8] overwrites the incoming parameter slot with the
  quotient; modelled with a local variable (call-by-value stack slot).
- pow_exponent_divisor is zero-initialised bss in the image; its runtime
  value is UNRESOLVED (no-guessing protocol: unrecovered runtime
  values are never approximated).  With the
  0.0 model slot the division raises ZeroDivisionError on finite integral
  inputs — the raw module has the same behaviour.
- POLISH NOTE: function renamed crt_pow_exponent_classify; the divisor
  global renamed pow_exponent_divisor (native address kept in comment);
  clean __frnd wired directly; FUN_00476c96 stays a deferred raw import;
  no behavioural change.


Moved from the flat ``port_sync/FUN_0047415b.py`` to
``pansym/native/crt_pow_exponent_classify.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047415b.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.native.__frnd import __frnd              # native 0x476c84 (clean)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _f64_bits(x: float) -> tuple[int, int]:
    """Raw (lo, hi) u32 halves of a float64 bit pattern."""
    lo, hi = struct.unpack("<II", struct.pack("<d", float(x)))
    return lo, hi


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
# Global at its native address.
# UNRESOLVED: the double constant at 0x47d550 is image bss not present in
# the decompiled artifacts; modelled as a 0.0 slot.
pow_exponent_divisor = _F64(0.0)   # @ 0x47d550


def crt_pow_exponent_classify(param_2: float) -> int:
    """Mirror of 0x47415b..0x4741c0.

    param_2: float — the double y at [EBP+8].
    Returns: int — 0 (non-finite or non-integral), 1 (odd), or 2 (even)
             per the classification above.
    """
    # 0x47415b-0x47416e: FLD double [EBP+8]; PUSH ECX x2; FSTP [ESP];
    #                   CALL 0x476c96; POP ECX x2
    import pansym.native.fp_classify as _m            # native 0x476c96 (other slice,
    FUN_00476c96 = getattr(_m, "FUN_00476c96",        # still raw)
                           getattr(_m, "FUN_00476c96".upper(), None))
    _lo, _hi = _f64_bits(param_2)
    uVar1 = FUN_00476c96(_lo, _hi)
    # 0x474173-0x474178: TEST AL,0x90; JNZ 0x4741bc
    if (uVar1 & 0x90) != 0:
        # 0x4741bc: XOR EAX,EAX; LEAVE; RET
        return 0
    # 0x47417a-0x474189: FLD double [EBP+8]; PUSH ECX x2; FSTP [ESP];
    #                   CALL 0x476c84 (__frnd); FSTP [EBP-8]
    fVar2 = float(__frnd(_f64_bits(param_2)))
    # 0x47418c-0x474199: FLD [EBP-8]; FCOMP [EBP+8]; FNSTSW AX; SAHF;
    #                   JNZ 0x4741bc
    if fVar2 != param_2:
        return 0
    # 0x47419b-0x4741a6: FLD double [EBP+8]; FDIV [0x47d550];
    #                   PUSH ECX x2; FSTP [EBP+8]  (param slot overwritten)
    param_2 = param_2 / pow_exponent_divisor.value
    # 0x4741a9-0x4741ac: FLD [EBP+8]; FSTP [ESP]
    # 0x4741af: CALL 0x476c84 (__frnd)
    fVar2 = float(__frnd(_f64_bits(param_2)))
    # 0x4741b4-0x4741bb: FCOMP [EBP+8]; POP ECX x2; FNSTSW AX; SAHF;
    #                   JNZ 0x4741b7
    if fVar2 == param_2:
        # 0x4741b5 (taken): PUSH 0x2
        uVar3 = 2
    else:
        # 0x4741b7: PUSH 0x1
        uVar3 = 1
    # 0x4741b9: POP EAX; LEAVE; RET
    return uVar3


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_0047415b = crt_pow_exponent_classify
