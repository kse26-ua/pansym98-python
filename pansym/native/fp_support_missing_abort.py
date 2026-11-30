"""fp_support_missing_abort — CRT "floating point support not loaded"
fatal exit (Pansym98.exe @ 0x476998).

Native address range: 0x476998 .. 0x4769a1 (exclusive end), 9 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00476998(void)
Frame:            none
Calls:            __amsg_exit (0x46e06f; clean in this slice)
Callers:          0x4720c3, 0x475205

Translation notes:
- Fatal formatter abort: __amsg_exit(2) (the "floating point support
  not loaded" NMSG).  This is also the IMAGE VALUE of the IAT cells
  0x48abc0/abc4/abcc/abc8 (the printf/scanf float helpers), which the
  loader repoints at runtime — UNRESOLVED for the integration.


Moved from the flat ``port_sync/FUN_00476998.py`` to
``pansym/native/fp_support_missing_abort.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476998.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def fp_support_missing_abort() -> None:
    """Mirror of 0x476998..0x4769a0 (see docstring)."""
    from pansym.native.crt_amsg_exit import __amsg_exit        # native 0x46e06f (clean in this slice)

    __amsg_exit(2)
    return


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476998 = fp_support_missing_abort
