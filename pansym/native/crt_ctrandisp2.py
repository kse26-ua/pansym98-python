"""crt_ctrandisp2 (__ctrandisp2) — CRT two-operand transcendental dispatcher (Pansym98.exe @
0x472fc4, VS 1998+).

Native range: 0x472fc4 .. 0x472ffe (58 addresses, 5 basic blocks, Ghidra 12.2).
Native signature: undefined __ctrandisp2() [unknown]; Ghidra body signature:
void __ctrandisp2(undefined4 param_1, undefined4 param_2, undefined4 param_3,
undefined4 param_4).
Callers: - (reachable from the CRT dispatch chain).
Callees: __fload (0x473161), __trandisp2 (0x472937),
FUN_00472ffe (0x472ffe -> falls into FUN_00473005 on this frame).
Globals touched: none directly (frame locals only).

Frame locals (shared down the no-prologue tails FUN_00472ffe/FUN_00473005,
which run on THIS frame's EBP):
  [EBP-0xa4] saved x87 control word (FSTCW)

Literal behaviour: prologue (PUSH EBP; MOV EBP,ESP; ADD ESP,-0x2a0; PUSH EBX),
load the two stack-passed double operands onto the x87 stack via
__fload([EBP+0x8],[EBP+0xc]) then __fload([EBP+0x10],[EBP+0x14]) (cdecl, ESP
+= 8 after each call), FSTCW [EBP-0xa4], call __trandisp2() (XLAT jump-table
dispatch), then call FUN_00472ffe() — which clears the operand-source flag
(0x6078f8) to 0 and falls straight into FUN_00473005(), the shared
matherr/report tail.  Epilogue POP EBX; LEAVE; RET.

Translation notes:
- The double at [EBP+0x8] is loaded first, so after both __fload calls the
  x87 top holds the [EBP+0x10] operand (ST0) with the [EBP+0x8] operand
  underneath (ST1).
- FUN_00472ffe's pseudocode is a Ghidra glitch (it duplicated FUN_00473005's
  body); its ASM (MOV byte [0x6078f8],0 then fallthrough) is authoritative.
- st0/st1 below model the x87 top two values after the __fload calls
  (binary64 models of the 80-bit values).


Moved from the flat ``port_sync/__ctrandisp2.py`` to
``pansym/native/crt_ctrandisp2.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__ctrandisp2.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crt_fload import __fload                        # native 0x473161 (same batch)
from pansym.native.matherr_operand_flag_clear_stub import clear_report_flag_tail    # native 0x472ffe
import pansym.native.crt_trandisp2 as __trandisp2                                 # native 0x472937


def __ctrandisp2(param_1: int = 0, param_2: int = 0, param_3: int = 0,
                 param_4: int = 0, ecx: int = 0, edx: int = 0,
                 frame: dict | None = None, mem: bytes | None = None) -> None:
    """Mirror of 0x472fc4..0x472ffd.

    param_1, param_2: low/high dword halves of the first double operand
                      (native [EBP+0x8], [EBP+0xc]).
    param_3, param_4: low/high dword halves of the second double operand
                      (native [EBP+0x10], [EBP+0x14]).
    ecx/edx: register inputs at the __trandisp2 call (edx = operation
             descriptor pointer).
    frame:   dict for this frame's locals (default {}); 'cw' receives the
             saved control word.
    mem:     bytes-like for descriptor reads, or None.
    """
    if frame is None:
        frame = {}
    # 0x472fc4-0x472fcc: PUSH EBP ; MOV EBP,ESP ; ADD ESP,-0x2a0 ; PUSH EBX
    # 0x472fcd-0x472fd8: PUSH [EBP+0xc] ; PUSH [EBP+8] ; CALL 0x473161
    #                    (__fload) ; ADD ESP,8
    f1 = __fload(param_1, param_2)      # first operand -> x87 stack
    # 0x472fdb-0x472fe6: PUSH [EBP+0x14] ; PUSH [EBP+0x10] ; CALL 0x473161
    #                    (__fload) ; ADD ESP,8
    f2 = __fload(param_3, param_4)      # second operand -> x87 stack top
    # 0x472fe9-0x472fef: WAIT ; FSTCW word ptr [EBP-0xa4]
    frame['cw'] = frame.get('cw', 0x027F) & 0xFFFF   # saved control word
    # x87 stack now: ST0 = f2 (the [EBP+0x10] operand), ST1 = f1
    st0, st1 = f2, f1
    # 0x472ff0-0x472ff4: CALL 0x472937 (__trandisp2)
    __trandisp2.__trandisp2(ecx, edx, st0, st1, frame, mem)
    # 0x472ff5-0x472ff9: CALL 0x472ffe (FUN_00472ffe: flag 0x6078f8 = 0,
    #                    falls into FUN_00473005 on this frame)
    clear_report_flag_tail(frame, st0, 0)
    # 0x472ffb-0x472ffd: POP EBX ; LEAVE ; RET
    return None
