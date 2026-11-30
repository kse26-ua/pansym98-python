"""indirect_call_thunk (FUN_00464920) — bare indirect-call thunk (Pansym98.exe).

Native range: 0x00464920..0x00464929.
Native signature (Ghidra):
    void FUN_00464920(undefined4 param_1, code *param_2)
Callers: 0x0045b690 (resolve_scale_factor, param_3==10 raw-call path)
Callees: - (indirect call through param_2)
Globals touched: none
UNRESOLVED: none

Indirect-call thunk: calls (*param_2)() and returns.


Moved from the flat ``port_sync/FUN_00464920.py`` to
``pansym/runtime/forrtl/indirect_call_thunk.py`` (deep-refactor step 29e,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00464920.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Callable


def indirect_call_thunk(param_1, callee: Callable[[], None]) -> None:
    """Mirror of 0x464920..0x464929 (see docstring)."""
    # MOV EAX,[ESP+4] (param_1); CALL dword ptr [ESP+8] (param_2); RET
    callee()  # (*param_2)()
    return


FUN_00464920 = indirect_call_thunk
