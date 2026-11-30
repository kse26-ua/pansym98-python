"""crt_ctrandisp1 (__ctrandisp1) — CRT one-operand transcendental dispatcher (Pansym98.exe @
0x473135, VS 1998+).

Native range: 0x473135 .. 0x473161 (44 addresses, 4 basic blocks, Ghidra 12.2).
Native signature: undefined __ctrandisp1() [unknown]; Ghidra body signature:
void __ctrandisp1(undefined4 param_1, undefined4 param_2).
Callers: - (reachable from the CRT dispatch chain).
Callees: __fload (0x473161), __trandisp1 (0x4728d0),
FUN_00472ffe (0x472ffe -> falls into FUN_00473005 on this frame).
Globals touched: none directly (frame locals only).

Frame locals (shared down the no-prologue tails FUN_00472ffe/FUN_00473005,
which run on THIS frame's EBP):
  [EBP-0xa4] saved x87 control word (FSTCW)

Literal behaviour: prologue (PUSH EBP; MOV EBP,ESP; ADD ESP,-0x2a0; PUSH EBX),
load the stack-passed double operand onto the x87 stack via
__fload([EBP+0x8],[EBP+0xc]) (cdecl: high-half pushed first, ESP += 8),
FSTCW [EBP-0xa4], call __trandisp1() (XLAT jump-table dispatch), then call
FUN_00472ffe() — which clears the operand-source flag (0x6078f8) to 0 and
falls straight into FUN_00473005(), the shared matherr/report tail.  Epilogue
POP EBX; LEAVE; RET.

Translation notes:
- The pseudocode's rendering matches the ASM here; FUN_00472ffe's own
  pseudocode is a Ghidra glitch (it duplicated FUN_00473005's body) — see
  FUN_00472ffe.py (ASM authoritative: single MOV then fallthrough).
- st0 below models the x87 top value after the __fload call (binary64 model
  of the 80-bit value).


Moved from the flat ``port_sync/__ctrandisp1.py`` to
``pansym/native/crt_ctrandisp1.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__ctrandisp1.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crt_fload import __fload                        # native 0x473161 (same batch)
from pansym.native.matherr_operand_flag_clear_stub import clear_report_flag_tail    # native 0x472ffe
import pansym.native.crt_trandisp1 as __trandisp1                                 # native 0x4728d0


def __ctrandisp1(param_1: int = 0, param_2: int = 0, ecx: int = 0,
                 edx: int = 0, frame: dict | None = None,
                 mem: bytes | None = None) -> None:
    """Mirror of 0x473135..0x473160.

    param_1, param_2: low/high dword halves of the double operand (native
                      [EBP+0x8], [EBP+0xc]).
    ecx/edx: register inputs at the __trandisp1 call (edx = operation
             descriptor pointer).
    frame:   dict for this frame's locals (default {}); 'cw' receives the
             saved control word.
    mem:     bytes-like for descriptor reads, or None.
    """
    if frame is None:
        frame = {}
    # 0x473135-0x47313e: PUSH EBP ; MOV EBP,ESP ; ADD ESP,-0x2a0 ; PUSH EBX
    # 0x47313f-0x47314a: PUSH [EBP+0xc] ; PUSH [EBP+8] ; CALL 0x473161
    #                    (__fload) ; ADD ESP,8
    st0 = __fload(param_1, param_2)     # operand -> x87 stack top
    # 0x47314d-0x473153: WAIT ; FSTCW word ptr [EBP-0xa4]
    frame['cw'] = frame.get('cw', 0x027F) & 0xFFFF   # saved control word
    # 0x473154-0x473158: CALL 0x4728d0 (__trandisp1)
    __trandisp1.__trandisp1(ecx, edx, st0, frame, mem)
    # 0x473159-0x47315d: CALL 0x472ffe (FUN_00472ffe: flag 0x6078f8 = 0,
    #                    falls into FUN_00473005 on this frame)
    clear_report_flag_tail(frame, st0, 0)
    # 0x47315e-0x473160: POP EBX ; LEAVE ; RET
    return None
