"""strlen (_strlen) — CRT strlen (Pansym98.exe @ 0x4716a0).

Native range: 0x4716a0 .. 0x47171b (exclusive end) — 123 addresses,
14 basic blocks (Ghidra 12.2).
Native signature: size_t __cdecl _strlen(char *_Str)
Frame: none (leaf)
Globals touched: none
Calls: -
Callers: 0x46ffad, 0x471880, 0x4767a7, 0x4720c3, 0x4700d4,
         0x476390, 0x47072c, 0x46fb6c, 0x46e42e, 0x471f55

Literal behaviour: VS CRT strlen.  Byte-wise prologue until the pointer is
4-aligned, then the dword loop with the classic zero-byte detector
(u ^ 0xffffffff ^ (u + 0x7efefeff)) & 0x81010100; the four byte tests
(AL / AH / 0xff0000 / 0xff000000) pick the exact length.

Translation notes:
- _Str is modelled as a readable bytes-like object; the pointer-alignment
  prologue is kept verbatim under the 4-aligned base model (identical
  observable result).
- Dword loads zero-pad past the buffer end (UNRESOLVED model limitation,
  shared convention).


Moved from the flat ``port_sync/_strlen.py`` to
``pansym/native/strlen.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``_strlen.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct
from typing import Sequence

U32 = 0xFFFFFFFF


def _load_dword(buf: Sequence[int], off: int) -> int:
    """Dword load with zero padding past the end of `buf` (see module notes).

    UNRESOLVED model limitation: bytes past the Python buffer end are
    modelled as 0.
    """
    chunk = bytes(buf[off:off + 4])
    return struct.unpack('<I', chunk.ljust(4, b'\x00'))[0]


def _strlen(_Str: Sequence[int]) -> int:
    """Mirror of 0x4716a0..0x47171a (see docstring).

    _Str: bytes-like — native char *_Str.
    Returns: size_t length (native EAX).
    """
    # 0x4716a0-0x4716a6: MOV ECX,[ESP+0x4] ; TEST ECX,0x3 ; JZ aligned
    _str_addr = 0                            # modelled base alignment
    off = 0                                  # cursor
    if (_str_addr & 3) != 0:
        # ---- unaligned prologue (0x4716ac byte loop; dead under the
        #      aligned-base model, kept verbatim) ----
        while True:
            # 0x4716ac-0x4716ae: MOV AL,[ECX] ; INC ECX ; TEST AL,AL
            dword = _load_dword(_Str, off)
            off += 1
            # 0x4716b1: JZ -> length; 0x4716b5: TEST ECX,0x3 ; JNZ loop
            if (dword & 0xFF) == 0:
                return off - 1
            if (_str_addr + off) & 3 == 0:
                break

    # ---- aligned dword loop (LAB_004716c0) ----
    while True:
        while True:
            # 0x4716c0-0x4716cb: MOV EAX,[ECX] ; MOV EDX,0x7efefeff ;
            #                    ADD EDX,EAX ; XOR EAX,-1 ; XOR EAX,EDX ;
            #                    ADD ECX,4 ; TEST EAX,0x81010100 ; JZ loop
            dword_off = off
            off = dword_off + 4
            dword = _load_dword(_Str, dword_off)
            if ((dword ^ 0xFFFFFFFF ^ _u32(dword + 0x7EFEFEFF))
                    & 0x81010100):
                break
        dword = _load_dword(_Str, dword_off)
        # 0x4716d2: TEST AL,AL ; JZ 0x471711 (len = ECX-1 - base)
        if (dword & 0xFF) == 0:
            return off - 1
        # 0x4716d6: TEST AH,AH ; JZ 0x471707 (len = ECX-2 - base)
        if (dword & 0xFF00) == 0:
            return off - 2
        # 0x4716da: TEST EAX,0xff0000 ; JZ 0x4716fd (len = ECX-3 - base)
        if (dword & 0xFF0000) == 0:
            return off - 3
        # 0x4716e0: TEST EAX,0xff000000 ; JZ 0x4716f3 (len = ECX-4 - base)
        if (dword & 0xFF000000) == 0:
            return off - 4
        # 0x4716e6: JMP 0x4716c0 (next dword)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF
