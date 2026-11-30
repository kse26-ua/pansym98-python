"""report_error_ret_minus1 — polished from FUN_00478980 (Pansym98.exe @ 0x478980).

Native address range: 0x478980 .. 0x478990 (exclusive end), 16 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00478980(void)
Frame:            none
Calls:            report_indexed_error (0x457670, the GUI/dialogue helper;
                  other slice) with (0x73, 0x11)
Callers:          0x4554f0, 0x45c0e0, 0x456790, 0x45bef0, 0x4613b0,
                  0x45db00, 0x45c150

Translation notes:
- One-shot dialogue helper: report_indexed_error(0x73, 0x11); returns
  0xffffffff (contrast report_error_ret0 at 0x478970, the 0-returning twin).


Moved from the flat ``port_sync/FUN_00478980.py`` to
``pansym/native/report_error_ret_minus1.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478980.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def report_error_ret_minus1() -> int:
    """Mirror of 0x478980..0x47898f (see docstring)."""
    # Native pushes only two args (0x73, 0x11); the third formal slot on
    # the native stack is indeterminate garbage — modelled as None.
    from pansym.runtime.forrtl.report_indexed_error import report_indexed_error as _report   # native 0x457670
    _report(0x73, 0x11, None)
    return 0xFFFFFFFF


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_00478980 = report_error_ret_minus1  # legacy alias for raw importers
