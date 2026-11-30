"""__allshl — CRT 64-bit shift-left helper. Native 0x4772f0.

Native address range: 0x4772f0 .. 0x47730f (exclusive end), 31 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  (Ghidra reconstruction)
                   longlong __fastcall __allshl(byte count, int value)
                   The native contract of this Visual Studio CRT helper is:
                   64-bit value in EDX:EAX, shift count in CL, result in
                   EDX:EAX.
Frame:             none (register-only leaf)
Globals touched:   -
Calls:             -
Caller:            0x475205

Semantics (literal):
  Shifts the 64-bit value (EAX low, EDX high) left by CL bits:
    CL >= 0x40        -> EAX = 0, EDX = 0
    0x20 <= CL < 0x40 -> EAX = 0, EDX = EAX << (CL & 0x1f)
    CL <  0x20        -> SHLD/SHL pair (classic double shift)

Translation notes:
- The x86 SHL/SHLD mask the count with 0x1f natively; the >= 0x20 and
  >= 0x40 cases are explicit in the code and modelled as written.
- Modelled as returning the (EAX, EDX) register pair as u32 values, to
  preserve the register-level literalism of the helper.


Moved from the flat ``port_sync/__allshl.py`` to
``pansym/native/__allshl.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``__allshl.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Tuple


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def __allshl(eax: int, edx: int, cl: int) -> Tuple[int, int]:
    """Mirror of 0x4772f0..0x47730f.

    eax: int (u32) — low dword of the 64-bit value (native EAX).
    edx: int (u32) — high dword of the 64-bit value (native EDX).
    cl:  int — shift count (native CL).
    Returns: (eax, edx) u32 pair — result registers EDX:EAX.
    """
    eax = _u32(eax)
    edx = _u32(edx)
    cl = cl & 0xFF  # native byte count

    # 0x4772f0-0x4772f2: CMP CL,0x40; JNC 0x47730a
    if cl >= 0x40:
        # 0x47730a-0x47730e: XOR EAX,EAX; XOR EDX,EDX; RET
        return 0, 0

    # 0x4772f6-0x4772f8: CMP CL,0x20; JNC 0x477300
    if cl >= 0x20:
        # 0x477300-0x477305: MOV EDX,EAX; XOR EAX,EAX; AND CL,0x1f;
        #                    SHL EDX,CL; RET
        edx = _u32(eax << (cl & 0x1F))
        eax = 0
        return eax, edx

    # 0x4772fc-0x4772fe: SHLD EDX,EAX,CL; SHL EAX,CL; RET
    n = cl & 0x1F
    # SHLD EDX,EAX,CL: EDX = (EDX << n) | (EAX >> (32 - n))  (n != 0 here)
    if n == 0:
        edx_new = edx
    else:
        edx_new = _u32((edx << n) | (eax >> (32 - n)))
    eax = _u32(eax << n)
    edx = edx_new
    return eax, edx
