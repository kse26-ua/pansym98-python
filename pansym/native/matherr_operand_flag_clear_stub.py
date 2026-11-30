"""matherr_operand_flag_clear_stub (FUN_00472ffe) — operand-source-flag clear stub that falls through into the
shared matherr/report tail FUN_00473005 (Pansym98.exe @ 0x472ffe).

Native range: 0x472ffe .. 0x473005 (7 addresses, 1 basic block, Ghidra 12.2).
Callers: 0x473135 (__ctrandisp1), 0x472fc4 (__ctrandisp2).
Callee: FUN_00473005 (0x473005) — control FALLS THROUGH into it (no RET; the
tail executes on the caller's frame).

Literal behaviour: the entire body is the single instruction
MOV byte ptr [0x006078f8],0 (7 bytes: c6 05 f8 78 60 00 00), clearing the
operand-source flag — 0 means "stack-passed operands", so the report tail
copies [EBP+8]/[EBP+0x10] into the report packet.  Execution then falls
through into FUN_00473005 at 0x473005.

UNRESOLVED / Ghidra glitch: the exported pseudocode for this function is
bogus — it duplicates FUN_00473005's pseudocode body (including labels like
LAB_004730d3 outside this function's range).  The ASM listing and the
7-address range agree on a single MOV instruction; the ASM is authoritative.


Moved from the flat ``port_sync/FUN_00472ffe.py`` to
``pansym/native/matherr_operand_flag_clear_stub.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00472ffe.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.matherr_shared_report_tail import FUN_00473005 as matherr_report_tail  # native 0x473005

# Per-module model of the native global (project convention: same-named flags
# are modelled independently in each module).
register_operands_flag = 0   # @ 0x6078f8, byte operand-source flag


def clear_report_flag_tail(frame: dict | None = None, st0: float = 0.0,
                           fpu_status: int = 0):
    """Mirror of 0x472ffe..0x473004 (falls through into FUN_00473005).

    frame:      dict for the shared caller frame's locals.
    st0:        x87 ST0 at entry (binary64 model of the 80-bit value).
    fpu_status: x87 status word at entry.
    Returns FUN_00473005's return value (native: none — RET via the tail).
    """
    global register_operands_flag
    # 0x472ffe-0x473004: MOV byte ptr [0x006078f8],0
    register_operands_flag = 0
    # 0x473005: fallthrough into FUN_00473005 (no-prologue tail on this frame)
    return matherr_report_tail(frame, st0, fpu_status)


# Native-name alias (registry keeps FUN_00472ffe canonical for address lookups).
FUN_00472ffe = clear_report_flag_tail
