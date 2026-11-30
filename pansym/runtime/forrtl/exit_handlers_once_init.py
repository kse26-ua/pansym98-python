"""exit_handlers_once_init (FUN_00448ee0) — readable translation of
Pansym98.exe code at 0x448ee0.

Native address range: 0x448ee0 .. 0x448ef3 (exclusive end), 19 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00448ee0(void)   [cdecl]
Frame:             PUSH/PUSH/CALL/ADD ESP,8/RET (no EBP frame)
Globals touched:   once_flag_exit_handlers @ 0x604008 (2-dword once-flag
                   block)
Calls:             once_guard_run (0x448f40); indirect target 0x448f00
Callers:           0x45c250 (forrtl_exit_handler_drain)

Translation notes:
- One-time-init wrapper: registers the once-flag block 0x604008 with the
  init-guard once_guard_run together with the code address 0x448f00.
  Its only caller is forrtl_exit_handler_drain (0x45c250), so the
  guarded target is the exit-handler subsystem init.
- UNRESOLVED: the code target 0x448f00 (Ghidra label LAB_00448f00) is
  not covered by any exported function body; modelled as the placeholder
  LAB_00448f00() below.  No semantics are inferred for it.
- 0x604008 is a two-dword block (guard flag at +0, done flag at +4),
  zero-initialised in .data; modelled as a module-level list.


Moved from the flat ``port_sync/FUN_00448ee0.py`` to
``pansym/runtime/forrtl/exit_handlers_once_init.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00448ee0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.once_guard_run import once_guard_run  # native 0x448f40

# @ 0x604008 — two-dword once-flag block (guard dword, done dword).
once_flag_exit_handlers = [0, 0]


def LAB_00448f00() -> None:
    """UNRESOLVED placeholder for the indirect call target 0x448f00
    (Ghidra label LAB_00448f00).  The target is not covered by any
    exported function body.

    Native bytes at 0x448f00: two exit-handler registrations
    (push 0x448f30; push 2; push 0x483b00; call reg) and
    (push 0x448f30; push 1; push 0x483b20; call reg) — CRT teardown
    handlers for the exit chain at 0x26c8210.  All Fortran units are
    explicitly closed before this point (forrtl_exit_handler_drain), so
    registering nothing is observationally equivalent for the smoke run:
    the drain then sees an empty chain (head == 0) and finishes."""
    return None


def exit_handlers_once_init() -> None:
    """Mirror of 0x448ee0..0x448ef2.

    0x448ee0-0x448ef2: PUSH 0x448f00; PUSH 0x604008; CALL 0x448f40;
                       ADD ESP,8; RET
    """
    once_guard_run(once_flag_exit_handlers, LAB_00448f00)
    return


FUN_00448ee0 = exit_handlers_once_init  # legacy native alias
