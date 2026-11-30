"""__aullrem — CRT 64/64 unsigned remainder helper. Native 0x474d00.

Native address range: 0x474d00 .. 0x474d75 (exclusive end), 117 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  (Ghidra body signature)
                   undefined8 __aullrem(uint dividend_lo, uint dividend_hi,
                                        uint divisor_lo, uint divisor_hi)
                   Visual Studio CRT 64/64 unsigned remainder helper;
                   native contract: dividend EDX:EAX, divisor on the stack,
                   remainder returned EDX:EAX.
Frame:             none (PUSH EBX save; RET 0x10 pops 4 arg dwords)
Globals touched:   none
Calls:             -
Callers:           0x4720c3

Semantics (literal):
  If the divisor high dword (divisor_hi) is zero, the remainder degenerates
  to two 32-bit DIVs (high half, then remainder:low half); the final
  remainder is EDX with EAX zeroed.
  Otherwise divisor and dividend are shifted right together (SHR/RCR pairs)
  until the divisor high dword is zero, one DIV EBX produces a quotient
  estimate, and a multiply-back (MUL divisor_hi / MUL divisor_lo with
  ADD EDX,ECX carry) plus a 64-bit compare decides whether the estimate
  product must be subtracted once more (SUB EAX,[divisor_lo] /
  SBB EDX,[divisor_hi]).  The returned remainder is the 64-bit negation
  (NEG EDX / NEG EAX / SBB EDX,0) of (product - dividend) — i.e.
  dividend - quotient*divisor.

Translation notes:
- Modelled as returning the (EAX, EDX) register pair as u32 values
  (remainder EDX:EAX), same convention as __aulldiv/__allshl/__aullshr.
- The SHR/RCR pairs are kept instruction-literal (carry-bit plumbing made
  explicit) rather than substituted with a single 64-bit shift.
- The two 32-bit DIVs on the degenerate path raise #DE natively when the
  quotient exceeds 32 bits or the divisor is zero; Python raises
  ZeroDivisionError / silently wraps — UNRESOLVED model limitation.
- CROSS-STREAM INTERFACE NOTE: stream s3's FUN_004720c3.py hard-imports a
  module named FUN_00474d00 and calls its attribute with THREE positional
  args, expecting a single-int remainder.  That interface does not match
  the native 4-arg signature; python/FUN_00474d00.py is a pure alias of
  this module (see its docstring).  The arity mismatch in s3's call site
  is recorded as a cross-slice dependency for stream s3, the same class
  as the known FUN_00476940 / FUN_00476a70 chains.


Moved from the flat ``port_sync/__aullrem.py`` to
``pansym/native/__aullrem.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``__aullrem.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Tuple

U32: int = 0xFFFFFFFF


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def __aullrem(dividend_lo: int, dividend_hi: int,
              divisor_lo: int, divisor_hi: int) -> Tuple[int, int]:
    """Mirror of 0x474d00..0x474d74.

    dividend_lo/dividend_hi: int (u32) — dividend low/high (native EAX/EDX).
    divisor_lo/divisor_hi:   int (u32) — divisor low/high (native stack args,
                             displacements +0x10/+0x14 after the PUSH EBX).
    Returns: (eax, edx) u32 pair — remainder low/high.
    """
    dividend_lo = _u32(dividend_lo)
    dividend_hi = _u32(dividend_hi)
    divisor_lo = _u32(divisor_lo)
    divisor_hi = _u32(divisor_hi)

    # 0x474d00-0x474d05: PUSH EBX ; MOV EAX,[ESP+0x14] (divisor_hi)
    # 0x474d07-0x474d09: OR EAX,EAX ; JNZ 0x474d21
    if divisor_hi == 0:
        # ---- degenerate path: 32-bit divisor ----
        # 0x474d0b-0x474d11: MOV ECX,[ESP+0x10] (divisor_lo) ;
        #                    MOV EAX,[ESP+0xc] (dividend_hi) ; XOR EDX,EDX ;
        #                    DIV ECX
        ecx = divisor_lo
        eax = dividend_hi // ecx  # DIV ECX: high quotient
        edx = dividend_hi % ecx   # DIV leaves EDX=remainder
        # 0x474d13-0x474d17: MOV EAX,[ESP+0x8] (dividend_lo) ; DIV ECX
        num = (edx << 32) | dividend_lo
        eax = (num // ecx) & U32
        edx = num % ecx
        # 0x474d19-0x474d1c: MOV EAX,EDX ; XOR EDX,EDX ; JMP 0x474d71
        eax = edx
        edx = 0
        return eax, edx

    # ---- full 64/64 path (0x474d21) ----
    # 0x474d21-0x474d2c: MOV ECX,EAX (divisor_hi) ; MOV EBX,[ESP+0x10]
    #                    (divisor_lo) ; MOV EDX,[ESP+0xc] (dividend_hi) ;
    #                    MOV EAX,[ESP+0x8] (dividend_lo)
    ecx = divisor_hi
    ebx = divisor_lo
    edx = dividend_hi
    eax = dividend_lo
    # 0x474d2f-0x474d3b: normalize loop — SHR ECX,1 ; RCR EBX,1 ;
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
    # 0x474d3d-0x474d3e: DIV EBX  (EDX:EAX / normalized divisor)
    num = (edx << 32) | eax
    quot = (num // ebx) & U32                     # quotient estimate
    # rem = num % ebx                             # DIV remainder (unused)
    # 0x474d40-0x474d42: MOV ECX,EAX ; MUL dword [ESP+0x14] (divisor_hi)
    prod1 = quot * divisor_hi                     # EDX:EAX = quot*divisor_hi
    # 0x474d45: XCHG EAX,ECX  -> EAX = quot, ECX = lo32(quot*divisor_hi)
    ecx = prod1 & U32
    eax = quot
    # 0x474d46-0x474d48: MUL dword [ESP+0x10] (divisor_lo)  (EAX = quot)
    prod2 = eax * divisor_lo                      # EDX:EAX = quot*divisor_lo
    edx = (prod2 >> 32) & U32
    eax = prod2 & U32
    # 0x474d49-0x474d4a: ADD EDX,ECX ; JC 0x474d5a (correct)
    s = edx + ecx
    carry = 1 if s > U32 else 0
    edx = _u32(s)
    correct = carry
    # 0x474d4c-0x474d4f: CMP EDX,[ESP+0xc] (dividend_hi) ; JA 0x474d5a
    if not correct:
        if edx > dividend_hi:
            correct = True
        elif edx < dividend_hi:
            correct = False                     # JC 0x474d62: keep
        else:
            # 0x474d51-0x474d54: CMP EAX,[ESP+0x8] (dividend_lo) ; JBE keep
            correct = eax > dividend_lo
    if correct:
        # 0x474d5a-0x474d5d: SUB EAX,[ESP+0x10] (divisor_lo) ;
        #                    SBB EDX,[ESP+0x14] (divisor_hi)
        diff = eax - divisor_lo
        borrow = 1 if diff < 0 else 0
        eax = _u32(diff)
        edx = _u32(edx - divisor_hi - borrow)
    # 0x474d62-0x474d65: SUB EAX,[ESP+0x8] (dividend_lo) ;
    #                    SBB EDX,[ESP+0xc] (dividend_hi)
    diff = eax - dividend_lo
    borrow = 1 if diff < 0 else 0
    eax = _u32(diff)
    edx = _u32(edx - dividend_hi - borrow)
    # 0x474d67-0x474d6b: NEG EDX ; NEG EAX ; SBB EDX,0x0
    edx = _u32(-edx)                              # NEG EDX
    eax = _u32(-eax)                              # NEG EAX (CF iff != 0)
    cf_neg = 1 if eax != 0 else 0
    edx = _u32(edx - cf_neg)                      # SBB EDX,0
    # 0x474d6c-0x474d71: POP EBX ; RET 0x10
    return eax, edx
