"""mantissa_to_double — rebuild a double from a mantissa bit pattern and a
biased exponent word (Pansym98.exe @ 0x476b40).

Native address range: 0x476b40 .. 0x476b69 (exclusive end), 41 addresses,
1 basic block (Ghidra 12.2).
Native signature:  float10 FUN_00476b40(undefined8 param_1, short param_2)
                   [__cdecl; the 80-bit result is returned on the x87 stack]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX; PUSH ECX; ... LEAVE; RET
Globals touched:  none
Calls:            -
Caller:           decompose_double (0x476bc3)

What it does (literal, bit level):
  Builds an 8-byte buffer on the stack holding the low 6 bytes of the input
  pattern with a crafted top word, then loads it as an IEEE-754 double
  (FLD qword) and returns it on the x87 as an 80-bit extended value:
      top_word = ((param_2 + 0x3fe) << 4) | (input_top_word & 0x800f)
  (0x800f keeps the sign bit and the 4 low exponent/mantissa bits of the
  original double's top word; the AND is on CX, so only 16 bits survive.)
  The double's low 48 bits (bytes 0..5) pass through unchanged.  The
  decompose_double caller always passes exp_bias == 0, producing a
  mantissa double in [0.5, 1) (exponent field forced to 0x3fe = 2^-1 times
  the original [1,2) significand).

Translation notes:
- The native sequence stores the original pattern at [EBP-8] (FSTP), then
  overwrites the word at [EBP-2] with the crafted top word, then FLDs the
  qword at [EBP-8] again.  Net effect: reinterpret
  (input low 48 bits) | (top_word << 48) as a double, convert to extended.
- float10 is modelled as a Python float (binary64); the qword->extended
  conversion is exact for any double value, so no rounding comment applies
  here beyond the usual x87 note.
- The FLD/FSTP round trip and the word overwrite are folded into the single
  qword bit assembly below; every bit source is noted in the comments.


Moved from the flat ``port_sync/FUN_00476b40.py`` to
``pansym/native/mantissa_to_double.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476b40.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _u16(x: int) -> int:
    """Wrap to unsigned 16-bit, modelling x86 16-bit register/memory ops."""
    return x & 0xFFFF


def mantissa_to_double(pattern: tuple, exp_bias: int) -> float:
    """Mirror of 0x476b40..0x476b69.

    pattern: (lo, hi) tuple of u32 — native `undefined8 param_1` (8-byte
             bit pattern passed by value at [EBP+8]).
    exp_bias: int — native `short param_2` (at [EBP+0x10]); the exponent
              field becomes (exp_bias + 0x3fe).
    Returns: float — the 80-bit x87 result (modelled as binary64).
    """
    lo, hi = _u32(pattern[0]), _u32(pattern[1])

    # 0x476b4c-0x476b4e: EAX=[EBP+0x10] (param_2); ECX=[EBP+0xe] (word at
    #                   byte offset 0xe = bits 48..63 of the pattern, i.e.
    #                   the double's top word = hi >> 16)
    # 0x476b50: ADD EAX,0x3fe
    eax = _u32(exp_bias + 0x3FE)
    # 0x476b53: AND CX,0x800f  (only the low 16 bits of ECX are kept in the
    #           subsequent OR; the high bits of ECX are ignored by the
    #           word store at 0x476b5e)
    cx = _u16((hi >> 16) & 0xFFFF) & 0x800F
    # 0x476b55-0x476b57: FLD double [EBP+8]; FSTP double [EBP-8]
    #           (the original pattern lands in the 8-byte local)
    # 0x476b58: SHL EAX,0x4
    eax = _u32(eax << 4)
    # 0x476b5b: OR EAX,ECX
    eax = _u32(eax | cx)
    # 0x476b5e: MOV word [EBP-2],AX — overwrite the local's top word
    top_word = _u16(eax)

    # 0x476b62: FLD double [EBP-8] — the local is now:
    #   bytes 0..5 = input bytes 0..5 (low 48 bits, unchanged)
    #   bytes 6..7 = top_word
    qword_bits = (lo & 0xFFFFFFFF) | ((hi & 0xFFFF) << 32) | (top_word << 48)
    result = struct.unpack("<d", struct.pack("<Q", qword_bits))[0]

    # 0x476b65-0x476b69: LEAVE; RET — result on the x87 stack
    return result


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476b40 = mantissa_to_double
