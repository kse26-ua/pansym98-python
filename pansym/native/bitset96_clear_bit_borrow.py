"""bitset96_clear_bit_borrow — conditional-borrow clear over a 96-bit
MSB-first bitset (Pansym98.exe @ 0x47645a).

Native address range: 0x47645a .. 0x4764e6 (exclusive end), 140 addresses,
9 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0047645a()  [unknown]; Ghidra body
                   signature: undefined4 FUN_0047645a(int param_1,
                   int param_2)  [__cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; SUB-ish (PUSH ECX x2 locals);
                  PUSH EBX/ESI/EDI; ... LEAVE; RET
Globals touched:  none (operates on the 12-byte bitset at param_1)
Calls:            bitset96_upper_is_zero (0x4763bb),
                  bitset96_set_bit_carry (0x476404)
Callers:          0x4765b5 (x87ext_pack_ieee)

What it does (literal):
  Clear-bit-with-borrow over the 3-dword MSB-first bitset at base:
    if bit bit_index was set AND bitset96_upper_is_zero(base, bit_index + 1)
    reports all-higher-bits-zero (== 0), local_8 captures the undefined EAX
    of bitset96_set_bit_carry(base, bit_index - 1) (the carry-propagating
    add — the borrow into the bits below bit_index);
    then dword[bit_index / 0x20] &= -1 << (0x1f - (bit_index % 0x20)) and
    the dwords above bit_index / 0x20 are zeroed (STOSD.REP).
  Returns local_8 (0 unless the set_bit_carry branch ran).

Translation notes:
- Native IDIV ECX is signed division; modelled with truncating
  (toward-zero) division (callers pass non-negative bit indexes).
- bitset96_set_bit_carry returns None natively-equivalent; its EAX on
  return is undefined, and the asm captures it (MOV [EBP-4],EAX after the
  CALL).  The Python models that captured value as the return of the
  Python mirror (None); UNRESOLVED model note, not a semantics change.
- The STOSD.REP zero tail: EDI = base + (word+1)*4, count 3-(word+1)
  dwords, EAX = 0.
- base is a native address (u32); `mem` is the flat image.


Moved from the flat ``port_sync/FUN_0047645a.py`` to
``pansym/native/bitset96_clear_bit_borrow.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047645a.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.bitset96_upper_is_zero import bitset96_upper_is_zero  # native 0x4763bb
from pansym.native.bitset96_set_bit_carry import bitset96_set_bit_carry  # native 0x476404


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Interpret a value as a signed 32-bit register (x86 CDQ/IDIV input)."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _idiv(a: int, b: int) -> tuple[int, int]:
    """x86 IDIV: quotient truncated toward zero, remainder = a - q*b."""
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return q, a - q * b


def bitset96_clear_bit_borrow(base: int, bit_index: int,
                              mem: Optional[MutableMapping[int, int]] = None
                              ) -> Optional[int]:
    """Mirror of 0x47645a..0x4764e5.

    base:      int (u32) — native `int param_1` (bitset base address).
    bit_index: int — native `int param_2` (bit index).
    Returns: local_8 — 0 unless the set_bit_carry branch ran, in which
             case the captured undefined-EAX value (modelled as the
             Python mirror's return, i.e. None).
    """
    if mem is None:
        raise ValueError("UNRESOLVED: bitset96_clear_bit_borrow needs `mem` "
                         "for the bitset at base")
    base = _u32(base)
    # 0x47645a-0x476464: EDI = param_2 - 1; EBX = EDI + 1 (= param_2);
    #                    local_8 ([EBP-4]) = 0
    captured = 0
    # 0x476466-0x476475: EAX=param_2; PUSH 0x20; CDQ; IDIV ECX (ECX=0x20)
    #                    -> ECX = param_2 / 0x20 (kept in [EBP-8])
    word, _ = _idiv(_i32(bit_index), 0x20)
    # 0x476477-0x47647c: second IDIV on param_2 -> EDX = param_2 % 0x20;
    #                    ESI = 0x1f - EDX
    _, bit = _idiv(_i32(bit_index), 0x20)
    shift = (0x1F - bit) & 0x1F
    # 0x476481-0x476488: EAX = param_1 + word*4 (kept in [EBP+0xc]);
    #                    EDX = 1 << CL
    dword_addr = _u32(base + word * 4)
    bit_mask = _u32(1 << shift)
    # 0x47648a-0x47648e: TEST dword [EAX],EDX ; JZ 0x4764be (skip block)
    if (_r32(mem, dword_addr) & bit_mask) != 0:
        # 0x476490-0x47649a: PUSH param_2+1; PUSH param_1;
        #                    CALL 0x4763bb ; TEST EAX,EAX ; JNZ skip
        upper_zero = bitset96_upper_is_zero(base, _u32(bit_index + 1), mem)
        if upper_zero == 0:
            # 0x47649c-0x4764a2: PUSH param_2-1; PUSH param_1;
            #                    CALL 0x476404 ; MOV [EBP-4],EAX
            # UNRESOLVED: native 0x476404 returns void; the EAX it
            # leaves behind is the carry value last returned by
            # add_u32_carry.  Modelled as the Python mirror's return
            # value (always None here) — the captured-value semantics
            # of native EAX is a documented model limitation.
            captured = bitset96_set_bit_carry(base, _u32(bit_index - 1), mem)
    # 0x4764be-0x4764c6: EAX = [EBP+0xc]; EDX = 0xffffffff << CL;
    #                    AND dword [EAX],EDX
    keep_mask = _u32(0xFFFFFFFF << shift)
    _w32(mem, dword_addr, _r32(mem, dword_addr) & keep_mask)
    # 0x4764c8-0x4764ce: EAX = word + 1; CMP EAX,3; JGE done
    i = word + 1
    if i < 3:
        # 0x4764d0-0x4764d8: ECX = 3 - i; EDI = param_1 + i*4;
        #                    EAX = 0; STOSD.REP
        zero_addr = _u32(base + i * 4)
        for _ in range(3 - i):
            _w32(mem, zero_addr, 0)
            zero_addr = _u32(zero_addr + 4)
    # 0x4764da-0x4764e5: MOV EAX,[EBP-4]; POP EDI/ESI/EBX; LEAVE; RET
    return captured


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_0047645a = bitset96_clear_bit_borrow
