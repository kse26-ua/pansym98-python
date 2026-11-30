"""bitset96_shr — in-place right shift of a 96-bit (3-dword) value
(Pansym98.exe @ 0x476528).

Native address range: 0x476528 .. 0x4765b5 (exclusive end), 141 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00476528()  [unknown]; Ghidra body
                   signature: void FUN_00476528(uint *param_1,uint param_2)
                   [__cdecl]
Frame:            PUSH EBP frame, ESI/EDI/EBX saved, LEAVE/RET
Globals touched:  none
Calls:            -
Callers:          0x4765b5 (x87ext_pack_ieee)

What it does (literal):
  Right-shifts the 96-bit (3-dword) little-endian value at base by
  count bits, in place. First loop shifts right by (count % 32) bits
  with carry propagation from high dword to low dword; second loop shifts
  the dword array right by (count / 32) dwords, zero-filling the freed
  high dwords.

Translation notes:
- IDIV operands are sign-interpreted (CDQ/IDIV on EAX); per slice
  convention for the bitset module, EAX is taken as _i32(count), so the
  quotient and remainder are signed 32-bit values.
- x86 SHL/SHR counts are masked to 5 bits (count & 0x1f); modelled
  explicitly on every shift.
- `mem` is the flat image; dword accesses are little-endian.


Moved from the flat ``port_sync/FUN_00476528.py`` to
``pansym/native/bitset96_shr.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476528.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Interpret a u32 as a signed 32-bit value (two's complement)."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24))


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def bitset96_shr(base: int, count: int,
                 mem: Optional[MutableMapping[int, int]] = None) -> None:
    """Mirror of 0x476528..0x4765b4.

    base:  int (u32) — native `uint *param_1` (3 dwords).
    count: int (u32) — native `uint param_2` (shift count in bits).
    Returns: None.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: bitset96_shr needs `mem` for the "
                         "target buffer")
    base = _u32(base)
    count = _u32(count)
    # 0x476535-0x47653d: EBX=0x20; ESI=0xffffffff; EAX=param_2; CDQ;
    #                    IDIV EBX
    ecx_d = _i32(count)
    # C-style truncating division (IDIV semantics)
    word_shift = int(ecx_d / 32) if abs(ecx_d) < (1 << 52) else 0
    # ^ int() on float truncates toward zero; safe here since |ecx_d| < 2^31
    bit_shift = ecx_d - word_shift * 32   # EDX after second IDIV (remainder)
    # 0x47654d: param_2 register slot cleared (carry-in = 0)
    carry = 0                             # [EBP+0xc] after AND ...,0x0
    remaining = 3                         # [EBP-0x4]
    dword_addr = base                     # EDI
    # 0x476556: SHL ESI,CL ; NOT ESI  ->  mask of the low bit_shift bits
    low_mask = _u32(~_u32(0xFFFFFFFF << (bit_shift & 0x1f)))
    inv_shift = _u32(32 - bit_shift)      # SUB EBX,EDX (0x20 - rem)
    while True:
        # 0x47655e: EAX = *dword_addr ; ECX = EAX & ESI ; [EBP-0x8] = ECX
        value = _r32(mem, dword_addr)
        low_bits = _u32(value & low_mask)
        # 0x476568: ECX = EDX(bit_shift) ; SHR EAX,CL ; OR EAX,carry ;
        #           *dword_addr = EAX
        _w32(mem, dword_addr, _u32((value >> (bit_shift & 0x1f)) | carry))
        # 0x476573: EAX = [EBP-0x8] ; ECX = EBX ; SHL EAX,CL -> new carry
        carry = _u32(low_bits << (inv_shift & 0x1f))
        # 0x47657c: ADD EDI,0x4 ; DEC remaining ; [EBP+0xc] = EAX ; JNZ loop
        dword_addr = _u32(dword_addr + 4)
        remaining = _u32(remaining - 1)
        if remaining == 0:
            break
    # 0x476581-0x47658e: EDI = word_shift; EBX=2; ESI = word_shift*4;
    #                    ECX = 8
    word_shift_s = _i32(word_shift)       # dword slot read as signed int
    slot = 2                              # EBX
    byte_off = 8                          # ECX (byte offset)
    while True:
        # 0x476590: CMP EBX,EDI ; JL 0x4765a3 (zero-fill arm)
        if slot < word_shift_s:
            # 0x4765a3-0x4765a5: AND dword ptr [ECX + param_1],0x0
            _w32(mem, _u32(base + byte_off), 0)
        else:
            # 0x476596-0x4765a0: EAX = [ECX - ESI + param_1];
            #                   [ECX + param_1] = EAX
            _w32(mem, _u32(base + byte_off),
                 _r32(mem, _u32(base + (byte_off - (word_shift_s * 4))
                                & 0xFFFFFFFF)))
        # 0x4765a7-0x4765aa: DEC EBX ; SUB ECX,0x4 ; JNS loop
        slot = _u32(slot - 1)
        byte_off = _u32(byte_off - 4)
        # JNS: continue while sign flag clear, i.e. byte_off as signed >= 0
        if _i32(byte_off) < 0:
            break
    # 0x4765ac-0x4765b4: POP EDI/ESI/EBX ; LEAVE ; RET
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476528 = bitset96_shr
