"""crt_cintrindisp2 (__cintrindisp2) — CRT two-operand intrinsic dispatcher (Pansym98.exe @
0x472f50, VS 1998+).

Native range: 0x472f50 .. 0x472f8e (62 addresses, 5 basic blocks, Ghidra 12.2).
Caller: 0x46f25a.  Callees: __trandisp2 (0x472937, XLAT jump-table dispatch),
FUN_00473005 (0x473005, shared matherr/report tail, no-prologue on this frame).

Globals touched (per-module models; runtime state UNRESOLVED, modelled 0):
  0x26c8448  matherr_dispatch_flag   (dword, read; also read by FUN_00476a70)
  0x6078f8   register_operands_flag  (byte, write = 1; operand-source flag
             read by the report tail: 1 = operands passed in registers)

Frame locals (shared down the no-prologue tail FUN_00473005, on THIS frame):
  [EBP-0xa4] saved x87 control word (FSTCW)
  [EBP-0x86] 8-byte double slot (operand spill #1)
  [EBP-0x7e] 8-byte double slot (operand spill #2)

Literal behaviour: prologue (PUSH EBP; MOV EBP,ESP; ADD ESP,-0x2a0; PUSH EBX;
WAIT), FSTCW [EBP-0xa4].  If matherr_dispatch_flag != 0, __trandisp2() is
called directly.  If it == 0 (JZ 0x472f7f) the two x87 stack values are first
spilled into the frame (FXCH; FST double [EBP-0x86]; FXCH; FST double
[EBP-0x7e] — i.e. [EBP-0x86] = old ST1, [EBP-0x7e] = old ST0) and execution
jumps back into the CALL __trandisp2.  Either way register_operands_flag is
then set to 1 and FUN_00473005() is called; return through POP EBX; LEAVE; RET.

Translation notes:
- The 5th basic block (0x472f7f..0x472f8d, FXCH/FST/FST/JMP 0x472f6b) is
  entered via the JZ at 0x472f69; its JMP target 0x472f6b is the CALL
  __trandisp2 instruction, so both paths execute the call.
- The pseudocode (Ghidra "Library Function - Single Match" rendering) drops
  the 0x26c8448 conditional and the frame spills; the ASM is authoritative.
- st0/st1 model x87 ST0/ST1 at entry (binary64 models of the 80-bit values);
  `frame` is the shared locals dict (keys 'cw', 'm86', 'm7e', plus keys used
  by FUN_00473005).  ecx/edx model the register inputs (edx = the operation
  descriptor pointer consumed by __trandisp2).


Moved from the flat ``port_sync/__cintrindisp2.py`` to
``pansym/native/crt_cintrindisp2.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__cintrindisp2.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.matherr_shared_report_tail import FUN_00473005 as matherr_report_tail  # native 0x473005
import pansym.native.crt_trandisp2 as __trandisp2  # native 0x472937

# Per-module models of the native globals (project convention: same-named
# flags are modelled independently in each module, cf. FUN_0046ed3d /
# FUN_0046f0fd).
matherr_dispatch_flag = 0    # @ 0x26c8448, dword enable flag (read)
register_operands_flag = 0   # @ 0x6078f8, byte operand-source flag


def __cintrindisp2(ecx: int = 0, edx: int = 0, st0: float = 0.0,
                   st1: float = 0.0, frame: dict | None = None,
                   mem: bytes | None = None) -> None:
    """Mirror of 0x472f50..0x472f8d.

    ecx/edx: register inputs (edx = descriptor for __trandisp2).
    st0/st1: x87 ST0/ST1 at entry (binary64 models).
    frame:   dict for this frame's locals (default {}); 'cw' receives the
             saved control word, 'm86'/'m7e' the operand spills.
    mem:     bytes-like for descriptor reads, or None.
    """
    global register_operands_flag
    if frame is None:
        frame = {}
    # 0x472f50-0x472f5a: PUSH EBP ; MOV EBP,ESP ; ADD ESP,-0x2a0 ;
    #                    PUSH EBX ; WAIT
    # 0x472f5b-0x472f61: FSTCW word ptr [EBP-0xa4] ; WAIT
    frame['cw'] = frame.get('cw', 0x027F) & 0xFFFF   # saved control word
    # 0x472f62-0x472f69: CMP dword ptr [0x26c8448],0 ; JZ 0x472f7f
    if matherr_dispatch_flag == 0:
        # 0x472f7f-0x472f8c: FXCH ; FST double [EBP-0x86] ; FXCH ;
        #                    FST double [EBP-0x7e] ; JMP 0x472f6b
        frame['m86'] = st1          # after FXCH: ST0 = old ST1
        frame['m7e'] = st0          # after FXCH back: ST0 = old ST0
    # 0x472f6b-0x472f6f: CALL 0x472937 (__trandisp2)
    __trandisp2.__trandisp2(ecx, edx, st0, st1, frame, mem)
    # 0x472f70-0x472f76: MOV byte ptr [0x6078f8],1
    register_operands_flag = 1
    # 0x472f77-0x472f7b: CALL 0x473005 (FUN_00473005 — no-prologue tail on
    #                    this frame)
    matherr_report_tail(frame, st0, 0)
    # 0x472f7c-0x472f7e: POP EBX ; LEAVE ; RET
    return None
