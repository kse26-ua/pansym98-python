"""seh_filter — polished from FUN_004789a0 (Pansym98.exe @ 0x4789a0;
registry: SEH filter/registration helper, FS:[0] chain).

Native address range: 0x4789a0 .. 0x478a4d (exclusive end), 119 bytes,
6 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004789a0(undefined1 param_1, undefined4 param_2)
                   [cdecl frame: PUSH EBP/MOV EBP,ESP ... LEAVE/RET; caller
                   cleans 8 bytes of arguments]
Frame:             SEH frame: handler 0x46fa94, scopetable 0x47d688,
                   try-level dword at [EBP-4].
Globals touched:   FS:[0] thread-environment ExceptionList (installed and
                   removed around the body); constants 0x46fa94 (handler),
                   0x47d688 (scopetable), 0x478a34 (local finally target).
Calls:             FUN_00447ba0 (0x447ba0); FUN_004018c8 (0x4018c8);
                   0x478a34 (local function, UNRESOLVED naming);
                   FUN_00447ef0 (0x447ef0) [the export index lists this as
                   the callee; Ghidra's pseudocode renders it as
                   thunk_FUN_0045c250(0x478a34) — see notes].
Caller:            FUN_0046df90 (0x46df90).

Translation notes:
- The prologue/epilogue (PUSH -1 / PUSH 0x47d688 / PUSH 0x46fa94 / FS:[0]
  swap, and the matching restore) is modeled with a module-level
  ExceptionList global holding the previous handler chain node.
- UNRESOLVED: the CALL 0x478a34 target lies outside every exported function
  body (0x478a34 < FUN_00478a50 at 0x478a50). Ghidra pseudocode names it
  `thunk_FUN_0045c250(0x478a34)`, but the disassembly shows a direct CALL to
  the absolute address 0x478a34. It is modeled here as a placeholder
  _seh_local_finally_478a34(). No semantics are inferred for it.
- local_8 ([EBP-4]) is the SEH try-level: 0 -> 1 (try entered) ->
  0xffffffff (leaving). It is modeled but has no Python effect (there is no
  exception unwinding in the translation).
- The clean module for the 0x447ef0 target exists as FUN_0045c250 /
  forrtl_exit_handler_drain; the native call is nevertheless kept against
  the placeholder wiring convention of the raw translation.


Moved from the flat ``port_sync/FUN_004789a0.py`` to
``pansym/native/seh_filter.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004789a0.py``
is now a module-alias transition shim resolving to this
module object."""

ExceptionList = None            # models FS:[0x0] — SEH chain head


class _Ref:
    """Address-of a single byte slot; models LEA of a stack parameter."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = value


def _seh_local_finally_478a34() -> None:
    """UNRESOLVED placeholder for the direct CALL 0x478a34 (finally helper).
    The target is not covered by any exported function body."""
    raise NotImplementedError("UNRESOLVED: CALL 0x478a34 target not exported")


def seh_filter(param_1, param_2) -> None:
    """Mirror of 0x4789a0..0x478a4c.

    param_1: undefined1 (by value; its address is passed to FUN_00447ba0).
    param_2: undefined4.
    """
    global ExceptionList
    # 0x4789a0-0x4789b3: SEH prologue.
    #   PUSH -1; PUSH 0x47d688 (scopetable); PUSH 0x46fa94 (handler);
    #   EAX=FS:[0]; PUSH EAX; FS:[0]=ESP
    local_14 = ExceptionList                # saved chain head
    puStack_10 = 0x46FA94                   # handler (LAB_0046fa94)
    puStack_c = 0x47D688                    # scopetable (DAT_0047d688)
    local_8 = 0                             # try level

    # 0x4789cd-0x4789d1: [EBP-4]=0; [EBP-4]=1
    local_8 = 1
    # FS:[0] now points at this frame (modeled implicitly).
    ExceptionList = (local_14, puStack_10, puStack_c)   # frame installed

    # 0x4789d2-0x4789db: PUSH param_2; LEA ECX,[EBP+8]; PUSH ECX;
    #                    CALL 0x447ba0; ADD ESP,8
    # The two pushed dwords are the caller's spill slots (ECX = &param_1
    # stack slot); the polished forrtl_runtime_init declares no
    # parameters, so the call is kept argument-free per the callee
    # contract (integration note, not a divergence).
    from pansym.runtime.forrtl.forrtl_runtime_init import FUN_00447ba0   # native 0x447ba0 (not yet polished)
    FUN_00447ba0()

    # 0x4789de: CALL 0x4018c8
    from pansym.main import panel_aero_calc_main   # native 0x4018c8
    from pansym import trace as _trace
    if _trace.enabled("PANSYM_DEBUG_MAIN"):
        try:
            panel_aero_calc_main()
        except BaseException:
            import traceback as _dbg_tb
            with open("main_debug.log", "a") as _dbg_f:
                _dbg_tb.print_exc(file=_dbg_f)
            raise
        with open("main_debug.log", "a") as _dbg_f:
            _dbg_f.write("panel_aero_calc_main returned normally\n")
    else:
        panel_aero_calc_main()

    # finally path (0x478a21-0x478a40):
    # 0x478a21: [EBP-4]=0; 0x478a26: [EBP-4]=0xffffffff
    local_8 = 0
    local_8 = -1 & 0xFFFFFFFF               # 0xffffffff

    # 0x478a2b: CALL 0x478a34
    _seh_local_finally_478a34()

    # 0x478a30: CALL 0x447ef0
    from pansym.runtime.forrtl.init import thunk_FUN_0045c250 as FUN_00447ef0   # native 0x447ef0 (export index name thunk_FUN_0045c250)
    FUN_00447ef0()

    # 0x478a35-0x478a3a: ESP=[EBP-0x18]; ECX=[EBP-0x10]; FS:[0]=ECX
    ExceptionList = local_14                # SEH frame removed
    # 0x478a41-0x478a4c: POP EDI/ESI/EBX; LEAVE; RET
    return


# Backward-compat alias: callers importing the Ghidra stem keep working.
FUN_004789a0 = seh_filter
