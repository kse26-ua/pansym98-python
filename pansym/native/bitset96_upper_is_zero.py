"""bitset96_upper_is_zero — upper-zero test over a 96-bit MSB-first bitset
(Pansym98.exe @ 0x4763bb).

Native address range: 0x4763bb .. 0x476404 (exclusive end), 73 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004763bb()  [unknown]; Ghidra body
                   signature: undefined4 FUN_004763bb(int param_1,
                   int param_2)  [__cdecl]
Frame:            PUSH ESI save; plain RET
Globals touched:  none (operates on the 12-byte bitset at param_1)
Calls:            -
Callers:          0x47645a (bitset96_clear_bit_borrow)

What it does (literal):
  Upper-zero test over a 3-dword (96-bit) MSB-first bitset at base:
  returns 0 if any bit at index > bit_index is set, else 1 (the
  mask of the containing dword excludes bit bit_index itself — callers
  pass bit_index + 1 to test a strict upper range).  The first
  dword is masked with ~(-1 << (0x1f - (bit_index % 0x20))), i.e. only bits
  at positions below (bit_index % 32) are ignored; dwords above
  bit_index / 0x20 must all be zero.

Translation notes:
- Native IDIV ECX is signed division; modelled with truncating
  (toward-zero) division so negative indices stay literal.  Callers pass
  non-negative bit indexes, where it coincides with // and %.
- Bit-position note: index 0 lives at bit 31 of dword 0 (MSB-first); the
  mask uses 0x1f - (bit_index % 0x20) exactly as the asm computes it.
- base is a native address (u32); `mem` is the flat image.


Moved from the flat ``port_sync/FUN_004763bb.py`` to
``pansym/native/bitset96_upper_is_zero.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004763bb.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Interpret a value as a signed 32-bit register (x86 CDQ/IDIV input)."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _idiv(a: int, b: int) -> tuple[int, int]:
    """x86 IDIV: quotient truncated toward zero, remainder = a - q*b."""
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return q, a - q * b


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def bitset96_upper_is_zero(base: int, bit_index: int,
                           mem: Optional[MutableMapping[int, int]] = None
                           ) -> int:
    """Mirror of 0x4763bb..0x476403.

    base:      int (u32) — native `int param_1` (bitset base address).
    bit_index: int — native `int param_2` (bit index).
    Returns: int (u32) — 0 if any bit > bit_index is set, else 1.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: bitset96_upper_is_zero needs `mem` "
                         "for the bitset at base")
    base = _u32(base)
    # 0x4763bb-0x4763c8: EAX=param_2; PUSH 0x20; CDQ; POP ECX; IDIV ECX
    #                    -> EAX = param_2 / 0x20 (word), kept in ESI
    word, _ = _idiv(_i32(bit_index), 0x20)
    # 0x4763ca-0x4763d2: second IDIV ECX on param_2 -> EDX = param_2 % 0x20
    _, bit = _idiv(_i32(bit_index), 0x20)
    # 0x4763d4-0x4763dc: ECX = 0x1f - EDX; EDX = 0xffffffff; SHL EDX,CL;
    #                    NOT EDX
    ecx = (0x1F - bit) & 0x1F
    upper_mask = _u32(~_u32(0xFFFFFFFF << ecx))
    # 0x4763de-0x4763e0: TEST dword [EAX + ESI*4],EDX ; JNZ 0x476400
    if (_r32(mem, _u32(base + word * 4)) & upper_mask) != 0:
        return 0
    # 0x4763e2-0x4763e6: INC ESI; CMP ESI,3; JGE 0x4763fb (return 1)
    i = word + 1
    if i < 3:
        # 0x4763e8-0x4763f7: walk the remaining dwords, any nonzero -> 0
        piVar1 = _u32(base + i * 4)
        while True:
            if _r32(mem, piVar1) != 0:
                return 0
            i = i + 1
            piVar1 = _u32(piVar1 + 4)
            if not (i < 3):
                break
    # 0x4763fb-0x4763fd: PUSH 0x1; POP EAX (return 1)
    return 1


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_004763bb = bitset96_upper_is_zero
