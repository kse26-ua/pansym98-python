"""crt_fload (__fload) — CRT double->extended loader used by the transcendental
dispatchers (Pansym98.exe @ 0x473161, VS 1998+).

Native range: 0x473161 .. 0x47319d (60 addresses, 4 basic blocks, Ghidra 12.2).
Native signature: undefined __fload() [unknown]; Ghidra body signature:
float10 __fload(uint param_1, int param_2).
Callers: 0x473135 (__ctrandisp1), 0x472fc4 (__ctrandisp2).  Callees: -.
Globals touched: none.

Literal behaviour: convert the 8-byte double whose low dword is param_1
(native [EBP+0x8]) and whose high dword is param_2 (native [EBP+0xc]) into an
80-bit extended value pushed onto the x87 stack.  If the double's exponent
field (top word, i.e. (param_2 >> 16) & 0x7ff0) == 0x7ff0 (inf/NaN), the
80-bit pattern is rebuilt explicitly in the stack frame: sign/exp word =
top_word | 0x7fff, mantissa = ((param_2 << 11) | (param_1 >> 21)) as the high
dword (SHLD EAX,EBX,0xb) and param_1 as the low dword; then FLD extended
reads the 10-byte slot.  Otherwise FLD double [EBP+0x8] loads the operand
directly (hardware converts binary64 -> float10).

Translation notes:
- ASM (capstone-verified) followed literally; the pseudocode's
  CONCAT28/CONCAT26 renderings describe the same byte assembly.
- The Python model returns a binary64 float (the project-wide float10 model).
  For the inf/NaN branch the native bit-rebuild preserves the NaN payload
  across the 80-bit widening; Python floats collapse NaN payloads —
  UNRESOLVED (value-class semantics, sign of inf/NaN preserved, are exact).


Moved from the flat ``port_sync/__fload.py`` to
``pansym/native/crt_fload.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__fload.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

U32 = 0xFFFFFFFF


def __fload(param_1: int, param_2: int) -> float:
    """Mirror of 0x473161..0x47319c.

    param_1: low dword of the double (native [EBP+0x8]).
    param_2: high dword of the double (native [EBP+0xc]).
    Returns the loaded value as a Python float (binary64 model of the pushed
    80-bit float10).
    """
    param_1 &= U32
    param_2 &= U32
    # 0x473161-0x473167: PUSH EBP ; MOV EBP,ESP ; ADD ESP,-0xc ; PUSH EBX
    # 0x473168-0x47316f: MOV AX,word ptr [EBP+0xe] ; MOV BX,AX
    hi_word = (param_2 >> 16) & 0xFFFF        # top word of the double
    # 0x47316f-0x473177: AND AX,0x7ff0 ; CMP AX,0x7ff0 ; JNZ 0x473197
    if (hi_word & 0x7FF0) == 0x7FF0:
        # inf/NaN branch: rebuild the 80-bit pattern in the frame.
        # 0x473179-0x47317e: OR BX,0x7fff
        se = hi_word | 0x7FFF                 # sign/exp word of the ext80
        # 0x473182-0x473188: MOV EAX,[EBP+0xc] ; MOV EBX,[EBP+0x8]
        # 0x473188-0x47318c: SHLD EAX,EBX,0xb
        mant = ((((param_2 << 11) | (param_1 >> 21)) & U32) << 32) | param_1
        # 0x47318c-0x473195: MOV [EBP-6],EAX ; MOV [EBP-0xa],EBX ;
        #                    FLD extended ptr [EBP-0xa]
        # 0x473195-0x473196: JMP 0x47319a
        # Value model: exponent all-ones ext80 -> inf (mantissa exactly the
        # integer bit, as the double->ext80 widening yields) or NaN.
        if mant == (1 << 63):
            return float('-inf') if (se & 0x8000) else float('inf')
        # UNRESOLVED: NaN payload (and quiet/signalling distinction) is not
        # representable in a Python float.
        return float('nan')
    # 0x473197-0x473199: FLD double ptr [EBP+0x8]
    # (hardware binary64 -> float10 conversion; exact round trip through the
    # binary64 model)
    # 0x47319a-0x47319c: POP EBX ; LEAVE ; RET
    return struct.unpack('<d', struct.pack('<II', param_1, param_2))[0]
