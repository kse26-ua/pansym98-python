"""error_report_severe_shim (FUN_004576d0) — thin FORRTL error-reporting
forwarder: forrtl_error_formatter(0, 3, 1, ...) with the byte-parameter
stack slot forwarded by reference.

Native address range: 0x4576d0 .. 0x457706 (exclusive end), 54 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004576d0(undefined4 param_1,undefined4 param_2,
                    int param_3,undefined1 param_4)   [cdecl]
Globals touched:   none.
Calls:             forrtl_error_formatter (0x456d50).
Callers:           0x45ca10.

Translation notes:
- Thin forwarder: forrtl_error_formatter(0,3,1,param_1,param_2,param_3,
  param_3 == 0xf,0,1,&param_4,1).  param_1 == 0 selects the direct severity
  argument (3 = severe class) in the formatter's severity decode.  The
  native forwards &param_4 (the byte parameter's stack slot) as arg 10 —
  modelled with a one-element cell list P4CELL.


Moved from the flat ``port_sync/FUN_004576d0.py`` to
``pansym/runtime/forrtl/error_report_severe_shim.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004576d0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.forrtl_error_formatter import forrtl_error_formatter  # native 0x456d50 (polished)


def error_report_severe_shim(param_1, param_2, param_3, param_4) -> None:
    """Mirror of 0x4576d0..0x457705."""
    P4CELL = [param_4]                     # native &param_4 forwarded
    forrtl_error_formatter(0, 3, 1, param_1, param_2, param_3, param_3 == 0xF, 0,
                           1, P4CELL, 1)
    return


# Backward-compatible native alias.
FUN_004576d0 = error_report_severe_shim
