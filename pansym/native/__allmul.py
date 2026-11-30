"""__allmul — CRT 64x64 -> 64 unsigned multiply helper. Native 0x4700a0.

Native address range: 0x4700a0 .. 0x4700d4 (exclusive end), 52 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  (Ghidra body signature)
                   longlong __allmul(uint a_lo, int a_hi, uint b_lo, int b_hi)
                   Visual Studio CRT 64x64 -> 64 unsigned multiply helper;
                   native contract: multiplicand EDX:EAX, multiplier on the
                   stack, result EDX:EAX.
Frame:             none (PUSH EBX in the full path; RET 0x10)
Globals touched:   none
Calls:             -
Callers:           0x4640a0, 0x475205

Semantics (literal):
  Fast path (a_hi | b_hi == 0): EDX:EAX = a_lo * b_lo via a single MUL.
  Full path: three partial products with the cross terms accumulated into
  the high dword:
    EBX  = low32(a_hi * b_lo)
    EBX += low32(a_lo * b_hi)
    EDX:EAX = a_lo * b_lo ; EDX += EBX
  (matches the pseudocode's
  CONCAT44(high32(p1*p3) + p2*p3 + p1*p4, low32(p1*p3)) with 32-bit
  wrapping adds — kept instruction-literal below.)

Translation notes:
- Modelled as returning the (EAX, EDX) register pair as u32 values, same
  convention as __allshl/__aullshr/__aulldiv.
- Stack-displacement note: after PUSH EBX the native params shift by one
  dword — the comments below use the param names, not the shifted
  displacements.


Moved from the flat ``port_sync/__allmul.py`` to
``pansym/native/__allmul.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``__allmul.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Tuple

U32: int = 0xFFFFFFFF


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def __allmul(a_lo: int, a_hi: int, b_lo: int, b_hi: int) -> Tuple[int, int]:
    """Mirror of 0x4700a0..0x4700d3.

    a_lo/a_hi: int (u32) — multiplicand low/high (native EAX/EDX).
    b_lo/b_hi: int (u32) — multiplier low/high (native stack args).
    Returns: (eax, edx) u32 pair — product low/high.
    """
    a_lo = _u32(a_lo)
    a_hi = _u32(a_hi)
    b_lo = _u32(b_lo)
    b_hi = _u32(b_hi)

    # 0x4700a0-0x4700ab: MOV EAX,[ESP+0x8] (a_hi) ; MOV ECX,[ESP+0x10]
    #                    (b_hi) ; OR ECX,EAX ; MOV ECX,[ESP+0xc]
    #                    (b_lo) ; JNZ 0x4700b9
    if (a_hi | b_hi) == 0:
        # ---- fast path ----
        # 0x4700ad-0x4700b0: MOV EAX,[ESP+0x4] (a_lo) ; MUL ECX (b_lo)
        # 0x4700b2: RET 0x10
        prod = a_lo * b_lo
        return _u32(prod), _u32(prod >> 32)

    # ---- full path (0x4700b9) ----
    # 0x4700b9-0x4700ba: PUSH EBX ; MUL ECX  (EAX = a_hi, ECX = b_lo)
    prod = a_hi * b_lo
    # 0x4700bc: MOV EBX,EAX
    ebx = _u32(prod)
    # 0x4700bd-0x4700c0: MOV EAX,[ESP+0x8] (a_lo) ; MUL [ESP+0x14] (b_hi)
    prod = a_lo * b_hi
    # 0x4700c3: ADD EBX,EAX
    ebx = _u32(ebx + _u32(prod))
    # 0x4700c4-0x4700c7: MOV EAX,[ESP+0x8] (a_lo) ; MUL ECX (b_lo)
    prod = a_lo * b_lo
    # 0x4700c9: ADD EDX,EBX
    edx = _u32(_u32(prod >> 32) + ebx)
    # 0x4700cb-0x4700d1: POP EBX ; RET 0x10
    return _u32(prod), edx
