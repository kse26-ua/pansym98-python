"""error_report_basic (FUN_00456760) — thin FORRTL error-reporting shim:
fixed-severity call into the central error formatter (Pansym98.exe).

Native address range: 0x456760 .. 0x456789 (exclusive end), 41 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00456760(undefined4 param_1,undefined4 param_2,
                    undefined1 param_3)   [cdecl, de-facto varargs]
Frame:             PUSH EBP; MOV EBP,ESP
Globals touched:   none
Calls:             FUN_00456d50 (0x456d50, forrtl_error_formatter)
Callers:           (39 sites, see index.json)

Translation notes:
- Thin error-reporting shim: forrtl_error_formatter(1, code, 0, 0, 0, 0, 0,
  0, 1, &param_3, source_ref).  The address of the third formal argument is
  passed as param_10; in the model this is a one-element list holding
  param_3.
- Callers conventionally push a fourth dword (a source-line number); the
  native formals never read it and neither does this translation (it is
  modelled with *_ignored).


Moved from the flat ``port_sync/FUN_00456760.py`` to
``pansym/runtime/forrtl/error_report_basic.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00456760.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.forrtl_error_formatter import forrtl_error_formatter  # native 0x456d50


def error_report_basic(code, source_ref, param_3, *_ignored) -> None:
    """Mirror of 0x456760..0x456788 (see docstring)."""
    _p3 = [param_3]  # native &param_3 (address of the third formal)
    forrtl_error_formatter(1, code, 0, 0, 0, 0, 0, 0, 1, _p3, source_ref)
    return None


# Backward-compat alias: callers import the raw name.
FUN_00456760 = error_report_basic
