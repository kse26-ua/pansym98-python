"""once_guard_run (FUN_00448f40) — readable translation of Pansym98.exe
code at 0x448f40.

Native address range: 0x448f40 .. 0x448f7e (exclusive end), 62 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00448f40(int *param_1, code *param_2)
                   [cdecl frame: PUSH EBP/MOV EBP,ESP/PUSH ESI ... POP ESI,
                   POP EBP, RET; caller cleans 8 bytes of arguments]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI
Globals touched:   none (guard_block points at caller storage)
Calls:             exit_finalize_and_math_dispatch (0x45c490); indirect
                   call (*param_2)()
Callers:           0x448e20 (unit_mgmt_once_init), 0x448ee0
                   (exit_handlers_once_init)

Translation notes:
- One-time-init guard: if the guard dword *guard_block is already set,
  the native code stores 0xc0000098 into its OWN pointer variable
  (param_1) and reports it via exit_finalize_and_math_dispatch(&param_1)
  — the caller's block is untouched by that store; modelled with a local
  cell.  Otherwise the guard is set, the thunk (*param_2)() runs once
  (done flag guard_block[1]), and the guard is cleared.
- guard_block is the caller's two-dword block (guard dword at +0, done
  dword at +4); modelled as a 2-element list.
- param_2 is a code pointer; modelled as a zero-argument callable.
- Callee convention: exit_finalize_and_math_dispatch takes one dword
  pointer argument (see its module); a mutable cell is passed here per
  the native &param_1 address-of.


Moved from the flat ``port_sync/FUN_00448f40.py`` to
``pansym/runtime/forrtl/once_guard_run.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00448f40.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.crt.math import exit_finalize_and_math_dispatch  # native 0x45c490

# Native status stored into the pointer slot and reported on re-entry.
_STATUS_ALREADY_INITIALIZING = 0xC0000098


def once_guard_run(guard_block, init_thunk) -> None:
    """Mirror of 0x448f40..0x448f7d.

    guard_block: two-dword once-flag block [guard, done].
    init_thunk:  zero-argument callable (native code pointer).
    """
    # 0x448f47: ESI = param_1 (block address kept in piVar1)
    block = guard_block
    # 0x448f4a-0x448f51: CMP dword ptr [ESI],0; JNZ 0x448f54
    if guard_block[0] == 0:
        # 0x448f51: *guard_block = 1
        guard_block[0] = 1
    else:
        # 0x448f54-0x448f5e: LEA EAX,[EBP+8]; MOV [EBP+8],0xc0000098;
        #                    PUSH EAX; CALL 0x45c490
        # Native overwrites its own pointer variable (the [EBP+8] slot)
        # with the status code and passes that slot's address; the
        # caller's block (ESI/block) is not written.
        err = [_STATUS_ALREADY_INITIALIZING]
        exit_finalize_and_math_dispatch(err)
    # 0x448f64-0x448f6c: if (block[1] == 0) call the thunk, set done flag
    if block[1] == 0:
        init_thunk()
        block[1] = 1
    # 0x448f75: *block = 0
    block[0] = 0
    return


FUN_00448f40 = once_guard_run  # legacy native alias
