"""strchr (_strchr) — CRT strchr (Pansym98.exe @ 0x46e4c0).

Native range: 0x46e4b0 .. 0x46e57c (exclusive end) — 193 addresses,
25 basic blocks (Ghidra 12.2).  The listing starts at 0x46e4b0 (a
match-exit tail block); the named entry is 0x46e4c0.
Native signature: char *__cdecl _strchr(char *_Str, int _Val)
Frame: none (leaf; PUSH EBX/EDI/ESI register saves)
Globals touched: none
Calls: -
Callers: 0x47631d

Literal behaviour: VS CRT strchr.  Returns a pointer to the first
occurrence of (char)_Val in _Str, or NULL — with the terminating '\0'
considered a match target like any other byte.  Uses the dword-at-a-time
scheme:
  - EBX = (char)_Val replicated to all four bytes (SHL 8 / OR / SHL 16 /
    OR — kept verbatim)
  - match_mask_input = dword ^ EBX; the zero-byte detector
    (x ^ 0xffffffff ^ (x + 0x7efefeff)) & 0x81010100 applied to it finds
    any byte equal to _Val
  - nul_mask = dword ^ 0xffffffff ^ (dword + 0x7efefeff) finds any '\0'
When the match detector fires, the four bytes are re-checked one by one
(asm reloads the dword with MOV EAX,[EDX-4]).

Translation notes:
- _Str is modelled as a readable bytes-like object with an integer cursor.
  The native return (char *)_Str is modelled as the cursor offset (int),
  and NULL as None — pointer values have no Python equivalent.
- Pointer alignment: the byte-wise prologue branches on (_Str & 3); the
  base is modelled as 4-aligned (address 0), so the prologue is kept
  verbatim but executes zero iterations.  Observable results are identical.
- Dword loads past the end of the Python buffer zero-pad (UNRESOLVED
  model limitation; matches page-zero storage — the local copy is inlined
  below to keep this module self-contained).


Moved from the flat ``port_sync/_strchr.py`` to
``pansym/native/strchr.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``_strchr.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct
from typing import Optional, Sequence

U32 = 0xFFFFFFFF


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _load_dword(buf: Sequence[int], off: int) -> int:
    """Dword load with zero padding past the end of `buf`.

    UNRESOLVED model limitation (see module notes): bytes past the Python
    buffer end are modelled as 0.
    """
    chunk = bytes(buf[off:off + 4])
    return struct.unpack('<I', chunk.ljust(4, b'\x00'))[0]


def _strchr(_Str: Sequence[int], _Val: int) -> Optional[int]:
    """Mirror of 0x46e4c0..0x46e57b (see docstring).

    _Str: bytes-like — native char *_Str.
    _Val: int — native int _Val; only its low byte is used.
    Returns: int cursor offset of the match, or None for NULL.
    """
    val = _Val & 0xFF

    # 0x46e4c0-0x46e4c5: XOR EAX,EAX ; MOV AL,byte [ESP+0x8] (_Val) ;
    #                    PUSH EBX ; MOV EBX,EAX
    ebx = val
    # 0x46e4c9-0x46e4ca: SHL EAX,0x8
    eax = _u32(ebx << 8)
    # 0x46e4cc-0x46e4d1: MOV EDX,[ESP+0x8] (_Str) ; TEST EDX,0x3 ;
    #                    JZ 0x46e4eb
    _str_addr = 0                            # modelled base alignment
    off = 0
    if (_str_addr & 3) != 0:
        # ---- unaligned prologue (0x46e4d8 byte loop; dead under the
        #      aligned-base model, kept verbatim) ----
        while (_str_addr + off) & 3 != 0:
            dword = _load_dword(_Str, off)
            if (dword & 0xFF) == val:
                return off
            off += 1
            if (dword & 0xFF) == 0:
                return None

    # 0x46e4e5-0x46e4f3: OR EBX,EAX ; MOV EAX,EBX ; SHL EBX,0x10 ;
    #                    OR EBX,EAX  (replicate _Val byte to all 4 bytes)
    ebx = ebx | eax
    eax = ebx
    ebx = _u32(_u32(ebx << 16) | eax)

    # 0x46e4f6: PUSH EDI ; PUSH ESI — saves around the dword loop
    while True:
        while True:
            # 0x46e4f8-0x46e507: MOV ECX,[EDX] ; MOV EDI,0x7efefeff ;
            #                    MOV EAX,ECX ; MOV ESI,EDI ; XOR ECX,EBX ;
            #                    ADD ESI,EAX ; ADD EDI,ECX ; XOR ECX,-1 ;
            #                    XOR EAX,-1 ; XOR ECX,EDI ; XOR EAX,ESI ;
            #                    ADD EDX,0x4
            dword = _load_dword(_Str, off)
            match_input = _u32(dword ^ ebx)
            nul_mask = _u32(dword ^ 0xFFFFFFFF ^ _u32(dword + 0x7EFEFEFF))
            next_off = off + 4
            # 0x46e50a: AND ECX,0x81010100 ; JNZ 0x46e538
            if ((_u32(match_input ^ 0xFFFFFFFF ^ _u32(match_input + 0x7EFEFEFF))
                    & 0x81010100) != 0):
                break                       # some byte matches _Val
            off = next_off
            # 0x46e510: AND EAX,0x81010100 ; JZ 0x46e4f6 (next dword)
            if nul_mask & 0x81010100:
                # 0x46e515: AND EAX,0x1010100 ; JNZ 0x46e532
                if nul_mask & 0x1010100:
                    return None             # '\0' in bytes 1..3 -> NULL
                # 0x46e51c: AND ESI,0x80000000 ; JNZ 0x46e4f6
                if (_u32(dword + 0x7EFEFEFF) & 0x80000000) == 0:
                    return None             # '\0' in byte 0 -> NULL
        # 0x46e538: MOV EAX,[EDX-4] — reload the same dword
        dword = _load_dword(_Str, off)
        # 0x46e53b-0x46e53f: CMP AL,BL ; JZ 0x46e575 ; TEST AL,AL ;
        #                    JZ 0x46e532
        if (dword & 0xFF) == val:
            return off
        if (dword & 0xFF) == 0:
            return None
        # 0x46e542-0x46e546: CMP AH,BL ; JZ 0x46e56e ; TEST AH,AH ;
        #                    JZ 0x46e532
        if ((dword >> 8) & 0xFF) == val:
            return off + 1
        if ((dword >> 8) & 0xFF) == 0:
            return None
        # 0x46e549-0x46e54f: SHR EAX,0x10 ; CMP AL,BL ; JZ 0x46e567 ;
        #                    TEST AL,AL ; JZ 0x46e532
        if ((dword >> 16) & 0xFF) == val:
            return off + 2
        if ((dword >> 16) & 0xFF) == 0:
            break                           # outer-loop break -> return NULL
        # 0x46e552-0x46e558: CMP AH,BL ; JZ 0x46e560 ; TEST AH,AH ;
        #                    JZ 0x46e532
        if ((dword >> 24) & 0xFF) == val:
            return off + 3
        # 0x46e55b: JMP 0x46e4f6 via _Str = next_off
        off = next_off
        if ((dword >> 24) & 0xFF) == 0:
            return None
    return None                              # outer-break fallthrough
