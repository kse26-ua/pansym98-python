"""double_to_x87ext_bits — IEEE-754 double -> x87 80-bit extended bit
pattern (Pansym98.exe @ 0x476882).

Native address range: 0x476882 .. 0x476938 (exclusive end), 182 addresses,
13 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00476882(uint *param_1, uint *param_2)
                   [callee: PUSH EBP/MOV EBP,ESP frame, LEAVE/RET — no stack
                   args cleaned by callee, so __cdecl-style]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX; PUSH EBX; PUSH ESI;
                   PUSH EDI; ... POP EDI; POP ESI; POP EBX; LEAVE; RET
Globals touched:  none
Calls:            -
Caller:           double_to_decimal_string (0x47681e)

What it does (bit-level, no substitution):
  Reads the 8-byte IEEE-754 double at src as (lo=u32, hi=u32) and writes
  the 80-bit x87 extended-precision bit pattern to the 12-byte slot at
  dst:  [+0]=dword mantissa-lo, [+4]=dword mantissa-hi,
        [+8]=word sign(0x8000)+exponent(0x7fff)+top-mantissa-bits.
  Exponent is re-biased by +0x3c00 (16383-1023); subnormals (exp==0,
  mant!=0) get exponent 0x3c01 and a normalization loop shifts the
  64-bit (dst[1]:dst[0]) left until bit 0x80000000 is set, decrementing
  the exponent by 1 each step.  INF/NAN (exp==0x7ff) map to exponent
  0x7fff with the 0x80000000 implicit-bit slot left as stored.

Translation notes:
- All dword arithmetic is unsigned 32-bit (SHL/SHR logical); _u32 wraps.
- `local_8` (asm [EBP-4]) is the high dword being assembled; ESI holds
  the constant 0x80000000 used only as the loop test mask.
- exp_acc (asm EDI) accumulates the 15-bit exponent as a 32-bit
  register; each normalization step does ADD EDI,0xffff (== DEC); the
  final store uses only CX (low 16 bits OR-ed with the sign bit).
- The zero case stores 0 across dword0, dword1 and the word at +8.


Moved from the flat ``port_sync/FUN_00476882.py`` to
``pansym/native/double_to_x87ext_bits.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476882.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _u16(x: int) -> int:
    """Wrap to unsigned 16-bit, modelling x86 16-bit register/memory ops."""
    return x & 0xFFFF


class _DblSlot:
    """One 8-byte double viewed as two raw u32 halves (little-endian x86).

    Models the callee's view of `uint *param_2`: dword [EDX] and [EDX+4].
    """
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _u32(lo)
        self.hi = _u32(hi)


class _Ext80Out:
    """One 12-byte output slot: two u32 dwords and one u16 word at +8.

    Mirrors the native writes: dword [EAX], dword [EAX+4], word [EAX+8].
    """
    __slots__ = ("d0", "d1", "w2")

    def __init__(self):
        self.d0 = 0
        self.d1 = 0
        self.w2 = 0


def double_to_x87ext_bits(dst: _Ext80Out, src: _DblSlot) -> None:
    """Mirror of 0x476882..0x476938.

    dst: _Ext80Out — native `uint *param_1` (12-byte extended out-slot).
    src: _DblSlot  — native `uint *param_2` (8-byte double in-slot).
    """
    # 0x47688d-0x476896: MOV EDX,[EBP+0xc] (param_2); MOV AX,word [EDX+6]
    # 0x476898-0x4768a0: EDI=0x7ff; ECX=EAX; EAX&=0x8000 (sign);
    #                    ECX>>=4; ECX&=EDI (exp_field = exponent)
    uVar1 = _u16((src.hi >> 16) & 0xFFFF)              # word at src+6
    sign = uVar1 & 0x8000
    exp_field = (uVar1 & 0x7FF0) >> 4

    # 0x4768a2-0x4768ac: EAX=[EDX+4]; EDX=[EDX]; EBX=MOVZX(CX); ESI=0x80000000
    # 0x4768ae-0x4768b5: EAX&=0xfffff; TEST EBX,EBX; [EBP-4]=ESI
    mant_lo = src.lo                                    # dword at src+0
    mant_hi = src.hi & 0x000FFFFF                       # dword at src+4 & mask
    local_8 = 0x80000000                                # [EBP-4]

    if exp_field == 0:
        # 0x4768d0: EBX=0; CMP EAX,EBX; JNZ 0x4768e8; CMP EDX,EBX; JNZ 0x4768e8
        if mant_hi == 0 and mant_lo == 0:
            # 0x4768e0-0x4768e6: zero double -> all-zero extended
            dst.d1 = 0
            dst.d0 = 0
            dst.w2 = 0
            # 0x4768e8 -> JMP 0x476933 (epilogue)
            return
        # 0x4768e8: LEA EDI,[ECX+0x3c01]; [EBP-4]=EBX(=0)
        exp_acc = _u32(exp_field + 0x3C01)
        local_8 = 0
    elif exp_field == 0x7FF:
        # 0x4768c9: EDI=0x7fff (INF/NAN: exponent saturates, implicit-bit
        # slot stays as stored below)
        exp_acc = 0x7FFF
    else:
        # 0x4768cc: LEA EDI,[ECX+0x3c00]
        exp_acc = _u32(exp_field + 0x3C00)

    # 0x4768f1-0x476902: assemble the 64-bit extended mantissa:
    #   ECX = EDX>>0x15 | (EAX<<0xb) | [EBP-4]
    #   EDX <<= 0xb; [EAX+4]=ECX; [EAX]=EDX
    local_8 = _u32((mant_lo >> 0x15) | _u32(mant_hi << 0x0B) | local_8)
    d0 = _u32(mant_lo << 0x0B)
    dst.d1 = local_8
    dst.d0 = d0

    # 0x476909: TEST ESI,ECX  (loop while bit 0x80000000 is clear)
    while (local_8 & 0x80000000) == 0:
        # 0x47690b-0x476920:
        #   EDX=[EAX]; ECX+=ECX; EBX=EDX; EBX>>=0x1f; EBX|=ECX;
        #   ECX=EDX+EDX; [EAX]=ECX; [EAX+4]=EBX; EDI+=0xffff; ECX=EBX
        edx = dst.d0
        local_8 = _u32(local_8 + local_8)
        carry = edx >> 0x1F
        local_8 = _u32(carry | local_8)
        d0 = _u32(edx + edx)
        dst.d0 = d0
        dst.d1 = local_8
        exp_acc = _u32(exp_acc + 0xFFFF)

    # 0x47692a-0x476930: ECX=[EBP+0xc] (sign); ECX|=EDI; word [EAX+8]=CX
    dst.w2 = _u16(sign | _u16(exp_acc))

    # 0x476933: POP EDI; POP ESI; POP EBX; LEAVE; RET
    return


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476882 = double_to_x87ext_bits
