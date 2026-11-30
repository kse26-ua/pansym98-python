"""crt_cintrindisp1 (__cintrindisp1) — CRT one-operand intrinsic dispatcher (Pansym98.exe @
0x472f8e, VS 1998+).

Native range: 0x472f8e .. 0x472fc4 (54 addresses, 5 basic blocks, Ghidra 12.2).
Caller: 0x46f2aa.  Callees: __trandisp1 (0x4728d0, XLAT jump-table dispatch),
FUN_00473005 (0x473005, shared matherr/report tail, no-prologue on this frame).

Globals touched (per-module models; runtime state UNRESOLVED, modelled 0):
  0x26c8448  matherr_dispatch_flag   (dword, read; 0 -> spill operand first)
  0x6078f8   register_operands_flag  (byte, write = 1; operand-source flag
             read by the report tail: 1 = operands passed in registers)

Frame locals (shared down the no-prologue tail FUN_00473005):
  [EBP-0xa4] saved x87 control word (FSTCW)
  [EBP-0x86] 8-byte double slot (operand spill)

Literal behaviour: prologue (PUSH EBP; MOV EBP,ESP; ADD ESP,-0x2a0; PUSH EBX),
FSTCW [EBP-0xa4].  If matherr_dispatch_flag == 0 (JZ 0x472fbc) the operand ST0
is first spilled to the frame (FST double [EBP-0x86]); either way
__trandisp1() is then called, register_operands_flag is set to 1, and
FUN_00473005() is called; return through POP EBX; LEAVE; RET.

Translation notes:
- Exact layout (capstone-verified): JZ at 0x472fa6 targets 0x472fbc (FST
  double [EBP-0x86]); the post-RET bytes 0x472fbc..0x472fc3 rejoin at the
  CALL __trandisp1 — the spill-then-dispatch order above is exact.
- The pseudocode (Ghidra "Library Function - Single Match" rendering) drops
  the 0x26c8448 conditional and the spill; the ASM is authoritative.
- st0 models x87 ST0 at entry (binary64 model of the 80-bit value); `frame`
  is the shared locals dict; ecx/edx model the register inputs (edx = the
  operation descriptor pointer consumed by __trandisp1).


Moved from the flat ``port_sync/__cintrindisp1.py`` to
``pansym/native/crt_cintrindisp1.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__cintrindisp1.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.matherr_shared_report_tail import FUN_00473005 as matherr_report_tail  # native 0x473005
import pansym.native.crt_trandisp1 as __trandisp1  # native 0x4728d0

# Per-module models of the native globals (project convention: same-named
# flags are modelled independently in each module).
matherr_dispatch_flag = 0    # @ 0x26c8448, dword enable flag (read)
register_operands_flag = 0   # @ 0x6078f8, byte operand-source flag


def __cintrindisp1(ecx: int = 0, edx: int = 0, st0: float = 0.0,
                   frame: dict | None = None, mem: bytes | None = None) -> None:
    """Mirror of 0x472f8e..0x472fc3.

    ecx/edx: register inputs (edx = descriptor for __trandisp1).
    st0:     x87 ST0 at entry (binary64 model).
    frame:   dict for this frame's locals (default {}); 'cw' receives the
             saved control word, 'm86' the operand spill.
    mem:     bytes-like for descriptor reads, or None.
    """
    global register_operands_flag
    if frame is None:
        frame = {}
    # 0x472f8e-0x472f98: PUSH EBP ; MOV EBP,ESP ; ADD ESP,-0x2a0 ;
    #                    PUSH EBX
    # 0x472f98-0x472f9e: WAIT ; FSTCW word ptr [EBP-0xa4]
    frame['cw'] = frame.get('cw', 0x027F) & 0xFFFF   # saved control word
    # 0x472f9f-0x472fa6: CMP dword ptr [0x26c8448],0 ; JZ 0x472fbc
    if matherr_dispatch_flag == 0:
        # 0x472fbc-0x472fc3: FST double [EBP-0x86] ; JMP 0x472fa8
        frame['m86'] = st0          # operand spill
    # 0x472fa8-0x472fac: CALL 0x4728d0 (__trandisp1)
    __trandisp1.__trandisp1(ecx, edx, st0, frame, mem)
    # 0x472fad-0x472fb3: MOV byte ptr [0x6078f8],1
    register_operands_flag = 1
    # 0x472fb4-0x472fb8: CALL 0x473005 (FUN_00473005 — no-prologue tail on
    #                    this frame)
    matherr_report_tail(frame, st0, 0)
    # 0x472fb9-0x472fbb: POP EBX ; LEAVE ; RET
    return None
