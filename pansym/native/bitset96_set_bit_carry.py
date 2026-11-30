"""bitset96_set_bit_carry — carry-propagating bit set over a 96-bit
MSB-first bitset (Pansym98.exe @ 0x476404).

Native address range: 0x476404 .. 0x47645a (exclusive end), 86 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00476404()  [unknown]; Ghidra body
                   signature: void FUN_00476404(int param_1,int param_2)
                   [__cdecl]
Frame:            PUSH EBX/ESI/EDI saves; plain RET (caller cleans 0xc
                  per call site: ADD ESP,0xc after each CALL)
Globals touched:  none (operates on the 12-byte bitset at param_1)
Calls:            add_u32_carry (0x477456)
Callers:          0x47645a (bitset96_clear_bit_borrow)

What it does (literal):
  Carry-propagating add over the 3-dword MSB-first bitset at base:
  dword[bit_index / 0x20] += 1 << (0x1f - (bit_index % 0x20)) via the
  add_u32_carry helper; while the carry out is nonzero,
  dword[i] += 1 walking downward from bit_index / 0x20 - 1 toward dword 0.
  Stops early as soon as a carry does not propagate (carry == 0).

Translation notes:
- Native IDIV ECX is signed division; modelled with truncating
  (toward-zero) division (callers pass non-negative bit indexes).
- The add_u32_carry out-slot is a native dword pointer; modelled with the
  house _U32 cell seeded from / written back to `mem` (same adapter
  pattern as FUN_00478649).
- The native helper returns the carry in EAX; this routine returns void
  (EAX undefined on exit).


Moved from the flat ``port_sync/FUN_00476404.py`` to
``pansym/native/bitset96_set_bit_carry.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476404.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.add_u32_carry import _U32, add_u32_carry  # native 0x477456 (add w/ carry)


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


def bitset96_set_bit_carry(base: int, bit_index: int,
                           mem: Optional[MutableMapping[int, int]] = None
                           ) -> None:
    """Mirror of 0x476404..0x476459.

    base:      int (u32) — native `int param_1` (bitset base address).
    bit_index: int — native `int param_2` (bit index).
    Returns: None (native void; EAX undefined on exit).
    """
    if mem is None:
        raise ValueError("UNRESOLVED: bitset96_set_bit_carry needs `mem` "
                         "for the bitset at base")
    base = _u32(base)
    # 0x476404-0x476414: EAX=param_2; PUSH 0x20; CDQ; POP ECX; IDIV ECX
    #                    (word = EAX, kept in ESI)
    word, _ = _idiv(_i32(bit_index), 0x20)
    # 0x476416-0x47641a: second IDIV on param_2 -> EDX = param_2 % 0x20
    _, bit = _idiv(_i32(bit_index), 0x20)
    # 0x47641c-0x476427: EDI = param_1 + word*4; ECX = 0x1f - EDX;
    #                    EAX = 1 << CL
    dword_addr = _u32(base + word * 4)
    ecx = (0x1F - bit) & 0x1F
    mask = _u32(1 << ecx)
    # 0x476428-0x476431: PUSH EDI; PUSH EAX; PUSH dword [EDI];
    #                    CALL 0x477456; ADD ESP,0xc
    cell = _U32(_r32(mem, dword_addr))
    carry = add_u32_carry(_r32(mem, dword_addr), mask, cell)
    _w32(mem, dword_addr, cell.value)
    # 0x476434-0x476436: DEC ESI; JS 0x476456 (done)
    i = word - 1
    if i >= 0:
        # 0x476438-0x47643a: EDI = param_1 + i*4; TEST EAX,EAX;
        #                    JZ 0x476456 (stop when carry is 0)
        dword_addr = _u32(base + i * 4)
        while True:
            if carry == 0:
                return
            # 0x47643d-0x476446: PUSH EDI; PUSH 1; PUSH dword [EDI];
            #                    CALL 0x477456; ADD ESP,0xc
            cell = _U32(_r32(mem, dword_addr))
            carry = add_u32_carry(_r32(mem, dword_addr), 1, cell)
            _w32(mem, dword_addr, cell.value)
            # 0x47644a-0x476452: DEC ESI; SUB EDI,4; JGE 0x47643d
            i = i - 1
            dword_addr = _u32(dword_addr - 4)
            if not (i >= 0):
                break
    # 0x476456-0x476459: POP EDI/ESI/EBX; RET
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476404 = bitset96_set_bit_carry
