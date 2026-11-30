"""__aullshr — CRT 64-bit unsigned shift-right helper. Native 0x46f6e0.

Native address range: 0x46f6e0 .. 0x46f6ff (exclusive end), 31 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  (Ghidra body signature)
                   ulonglong __fastcall __aullshr(byte count, uint value)
                   Visual Studio CRT helper: 64-bit value in EDX:EAX,
                   shift count in CL, unsigned shift right, result EDX:EAX.
Frame:             none (register-only leaf)
Globals touched:   -
Calls:             -
Callers:           0x4620f0, 0x453f10

Semantics (literal):
    CL >= 0x40        -> EAX = 0, EDX = 0
    0x20 <= CL < 0x40 -> EAX = EDX >> (CL & 0x1f), EDX = 0
    CL <  0x20        -> SHRD/SHR pair (classic double shift right)

Translation notes:
- Modelled as returning the (EAX, EDX) register pair as u32 values
  (same convention as __allshl).
- The pseudocode renders the result as CONCAT44/ulonglong; the register
  pair keeps the native layout (EAX = low, EDX = high).


Moved from the flat ``port_sync/__aullshr.py`` to
``pansym/native/__aullshr.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``__aullshr.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Tuple


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def __aullshr(eax: int, edx: int, cl: int) -> Tuple[int, int]:
    """Mirror of 0x46f6e0..0x46f6fe.

    eax: int (u32) — low dword of the 64-bit value (native EAX).
    edx: int (u32) — high dword of the 64-bit value (native EDX).
    cl:  int — shift count (native CL).
    Returns: (eax, edx) u32 pair — result registers EDX:EAX.
    """
    eax = _u32(eax)
    edx = _u32(edx)
    cl = cl & 0xFF  # native byte count

    # 0x46f6e0-0x46f6e3: CMP CL,0x40 ; JNC 0x46f6fa
    if cl >= 0x40:
        # 0x46f6fa-0x46f6fe: XOR EAX,EAX ; XOR EDX,EDX ; RET
        return 0, 0

    # 0x46f6e6-0x46f6e8: CMP CL,0x20 ; JNC 0x46f6f0
    if cl >= 0x20:
        # 0x46f6f0-0x46f6f5: MOV EAX,EDX ; XOR EDX,EDX ; AND CL,0x1f ;
        #                    SHR EAX,CL ; RET
        eax = _u32(edx >> (cl & 0x1F))
        edx = 0
        return eax, edx

    # 0x46f6ec-0x46f6ee: SHRD EAX,EDX,CL ; SHR EDX,CL ; RET
    n = cl & 0x1F
    # SHRD EAX,EDX,CL: EAX = (EAX >> n) | (EDX << (32 - n))  (n != 0 here)
    if n == 0:
        eax_new = eax
    else:
        eax_new = _u32((eax >> n) | (edx << (32 - n)))
    edx = _u32(edx >> n)
    eax = eax_new
    return eax, edx
