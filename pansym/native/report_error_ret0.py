"""report_error_ret0 — polished from FUN_00478970 (Pansym98.exe @ 0x478970).

Native address range: 0x478970 .. 0x47897f (exclusive end), 15 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00478970(void)
Frame:            none
Calls:            report_indexed_error (0x457670, the GUI/dialogue helper;
                  other slice) with (0x73, 0x11)
Callers:          0x4554f0, 0x458b30, 0x44ee30, 0x456be0, 0x456d50,
                  0x4609c0, 0x45dc00, 0x4613b0, 0x45db00, 0x45c490

Translation notes:
- One-shot dialogue helper: report_indexed_error(0x73, 0x11); returns 0
  (contrast report_error_ret_minus1 at 0x478980, the -1-returning twin).


Moved from the flat ``port_sync/FUN_00478970.py`` to
``pansym/native/report_error_ret0.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478970.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def report_error_ret0() -> int:
    """Mirror of 0x478970..0x47897e (see docstring)."""
    # Native pushes only two args (0x73, 0x11); the third formal slot on
    # the native stack is indeterminate garbage — modelled as None.
    from pansym.runtime.forrtl.report_indexed_error import report_indexed_error as _report   # native 0x457670
    _report(0x73, 0x11, None)
    return 0


# Backward-compat alias: callers importing the Ghidra stem keep working.
FUN_00478970 = report_error_ret0
