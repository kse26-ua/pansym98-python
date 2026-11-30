"""unit_mgmt_once_init (FUN_00448e20) — readable translation of
Pansym98.exe code at 0x448e20.

Native address range: 0x448e20 .. 0x448e33 (exclusive end), 19 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00448e20(void)   [cdecl]
Frame:             PUSH/PUSH/CALL/ADD ESP,8/RET (no EBP frame)
Globals touched:   once_flag_unit_mgmt @ 0x604000 (2-dword once-flag block)
Calls:             once_guard_run (0x448f40); indirect target 0x448e40
Callers:           0x447ba0 (forrtl_runtime_init), 0x458cb0

Translation notes:
- One-time-init wrapper: registers the once-flag block 0x604000 with the
  init-guard once_guard_run together with the code address 0x448e40.
  forrtl_runtime_init (FUN_00447ba0) documents the target as the
  unit-management init.
- UNRESOLVED: the code target 0x448e40 (Ghidra label LAB_00448e40) is
  not covered by any exported function body; modelled as the placeholder
  LAB_00448e40() below.  No semantics are inferred for it.
- 0x604000 is a two-dword block (guard flag at +0, done flag at +4),
  zero-initialised in .data; modelled as a module-level list.


Moved from the flat ``port_sync/FUN_00448e20.py`` to
``pansym/runtime/forrtl/unit_mgmt_once_init.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00448e20.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.once_guard_run import once_guard_run  # native 0x448f40

# @ 0x604000 — two-dword once-flag block (guard dword, done dword).
once_flag_unit_mgmt = [0, 0]


def LAB_00448e40() -> None:
    """UNRESOLVED placeholder for the indirect call target 0x448e40
    (Ghidra label LAB_00448e40).  The target is not covered by any
    exported function body.  RUNNABLE-stage note: kept as a no-op stub
    (native role: unit-management table init) so the startup chain can
    proceed; any state it would have created reads as zero in the
    translation's models."""
    return None


def unit_mgmt_once_init() -> None:
    """Mirror of 0x448e20..0x448e32.

    0x448e20-0x448e32: PUSH 0x448e40; PUSH 0x604000; CALL 0x448f40;
                       ADD ESP,8; RET
    """
    once_guard_run(once_flag_unit_mgmt, LAB_00448e40)
    return


FUN_00448e20 = unit_mgmt_once_init  # legacy native alias
