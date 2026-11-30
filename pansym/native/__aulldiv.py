"""__aulldiv — CRT 64/64 unsigned divide helper. Native 0x470030.

Native address range: 0x470030 .. 0x470098 (exclusive end), 104 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  (Ghidra body signature)
                   undefined8 __aulldiv(uint dividend_lo, uint dividend_hi,
                                        uint divisor_lo, uint divisor_hi)
                   Visual Studio CRT 64/64 unsigned divide helper;
                   native contract: dividend EDX:EAX, divisor on the stack,
                   quotient returned EDX:EAX.
Frame:             none (PUSH EBX/ESI saves; RET 0x10 pops 4 arg dwords)
Globals touched:   none
Calls:             -
Callers:           0x4620f0, 0x4720c3, 0x461f60, 0x4640a0

Semantics (literal):
  If the divisor high dword (divisor_hi) is zero, the divide degenerates
  to two 32-bit DIVs (high half, then remainder:low half) and the
  quotient is assembled directly.
  Otherwise the divisor and dividend are shifted right together (SHR/RCR
  pairs — the RCR models the 33-bit shift of each EDX:EAX / ECX:EBX pair)
  until the divisor high word is zero, one DIV EBX produces a quotient
  estimate, and a multiply-back (MUL divisor_hi / MUL divisor_lo with
  ADD EDX,ECX carry) corrects the estimate: DEC ESI when the 64-bit
  product exceeds the dividend or the ADD carried.

Translation notes:
- Modelled as returning the (EAX, EDX) register pair as u32 values
  (quotient EDX:EAX), same convention as __allshl/__aullshr.
- The SHR/RCR pairs are kept instruction-literal (carry-bit plumbing made
  explicit) rather than substituted with a single 64-bit shift.
- Division by zero raises #DE natively; Python raises ZeroDivisionError —
  UNRESOLVED model limitation.


Moved from the flat ``port_sync/__aulldiv.py`` to
``pansym/native/__aulldiv.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``__aulldiv.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Tuple

U32: int = 0xFFFFFFFF


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def __aulldiv(dividend_lo: int, dividend_hi: int,
              divisor_lo: int, divisor_hi: int) -> Tuple[int, int]:
    """Mirror of 0x470030..0x470097.

    dividend_lo/dividend_hi: int (u32) — dividend low/high (native EAX/EDX).
    divisor_lo/divisor_hi:   int (u32) — divisor low/high (native stack args).
    Returns: (eax, edx) u32 pair — quotient low/high.
    """
    dividend_lo = _u32(dividend_lo)
    dividend_hi = _u32(dividend_hi)
    divisor_lo = _u32(divisor_lo)
    divisor_hi = _u32(divisor_hi)

    # 0x470030-0x470037: PUSH EBX ; PUSH ESI ; MOV EAX,[ESP+0x18] (divisor_hi)
    # 0x47003a-0x47003c: OR EAX,EAX ; JNZ 0x470052
    if divisor_hi == 0:
        # ---- degenerate path: 32-bit divisor ----
        # 0x47003e-0x470044: MOV ECX,[ESP+0x14] (divisor_lo) ;
        #                    MOV EAX,[ESP+0x10] (dividend_hi) ; XOR EDX,EDX ;
        #                    DIV ECX
        ecx = divisor_lo
        ebx = dividend_hi // ecx  # DIV ECX: high quotient
        edx = dividend_hi % ecx   # DIV leaves EDX=remainder
        # 0x470046-0x47004a: MOV EAX,[ESP+0xc] (dividend_lo) ; DIV ECX
        eax = (((edx << 32) | dividend_lo) // ecx) & U32
        # 0x47004c-0x47004d: MOV EDX,EBX ; JMP 0x470093
        edx = ebx
        return eax, edx

    # ---- full 64/64 path (0x470052) ----
    # 0x470052-0x47005d: MOV ECX,EAX (divisor_hi) ; MOV EBX,[ESP+0x14]
    #                    (divisor_lo) ; MOV EDX,[ESP+0x10] (dividend_hi) ;
    #                    MOV EAX,[ESP+0xc] (dividend_lo)
    ecx = divisor_hi
    ebx = divisor_lo
    edx = dividend_hi
    eax = dividend_lo
    # 0x470060-0x47006c: normalize loop — SHR ECX,1 ; RCR EBX,1 ;
    #                    SHR EDX,1 ; RCR EAX,1 ; OR ECX,ECX ; JNZ loop
    while True:
        cf = ecx & 1                              # SHR ECX,1 -> CF
        ecx >>= 1
        ebx = _u32((cf << 31) | (ebx >> 1))       # RCR EBX,1
        cf = edx & 1                              # SHR EDX,1 -> CF
        edx >>= 1
        eax = _u32((cf << 31) | (eax >> 1))       # RCR EAX,1
        if ecx == 0:
            break
    # 0x47006e-0x47006f: DIV EBX  (EDX:EAX / normalized divisor)
    num = (edx << 32) | eax
    esi = (num // ebx) & U32                      # quotient estimate
    # rem = num % ebx                             # DIV remainder (unused)
    # 0x470073-0x470076: MUL dword [ESP+0x18] (divisor_hi) ; MOV ECX,EAX
    prod_hi_part = _u32(esi * divisor_hi)         # EDX:EAX = EAX*divisor_hi
    ecx = prod_hi_part                            # low 32 kept
    # 0x470077-0x70079: MOV EAX,[ESP+0x14] (divisor_lo) ; MUL ESI
    prod2 = divisor_lo * esi                      # EDX:EAX = divisor_lo*ESI
    edx = (prod2 >> 32) & U32
    eax = prod2 & U32
    # 0x47007b-0x47007c: ADD EDX,ECX ; JC 0x47008e
    s = edx + ecx
    carry = 1 if s > U32 else 0
    edx = _u32(s)
    dec = carry
    # 0x47007e-0x470081: CMP EDX,[ESP+0x10] (dividend_hi) ; JA 0x47008e
    if not dec:
        if edx > dividend_hi:
            dec = True
        elif edx < dividend_hi:
            dec = False                       # JC 0x47008f: keep
        else:
            # 0x470084-0x470087: CMP EAX,[ESP+0xc] (dividend_lo) ; JBE keep
            if eax > dividend_lo:
                dec = True
            else:
                dec = False
    # 0x47008e (fallthrough/JA/JC targets): DEC ESI
    if dec:
        esi = _u32(esi - 1)
    # 0x47008f: XOR EDX,EDX ; MOV EAX,ESI ; POP ESI ; POP EBX ; RET 0x10
    edx = 0
    eax = esi
    return eax, edx
