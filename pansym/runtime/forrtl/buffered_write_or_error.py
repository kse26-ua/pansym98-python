"""buffered_write_or_error (FUN_00451f70) — write wrapper: FUN_004554f0
write, on -1 stores GetLastError() into cb[0xa8] and returns 0xc0000026.

Native address range: 0x451f70 .. 0x451fa6 (exclusive end), 54 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00451f70(int param_1, undefined4 param_2,
                   undefined4 param_3)   [cdecl]
Globals touched:   none (cb[0xa8] = last error on failure).
Calls:             FUN_004554f0, KERNEL32.GetLastError (IAT [0x47a004]).
Callers:           0x451020, 0x451fb0, 0x452300.

Translation notes:
- Write wrapper: iVar1 = FUN_004554f0(cb, param_2, param_3); on -1 it stores
  GetLastError() into cb[0xa8] and returns 0xc0000026, else 0.  param_2 is
  the native source buffer pointer (forwarded verbatim to FUN_004554f0; that
  module is mem-based, integration discrepancy UNRESOLVED -- the pointer is
  passed through unchanged).
- KERNEL32.GetLastError follows the FUN_00455430 convention: a module-local
  _KERNEL32_* function returning a configured placeholder result.


Moved from the flat ``port_sync/FUN_00451f70.py`` to
``pansym/runtime/forrtl/buffered_write_or_error.py`` (deep-refactor step 12,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00451f70.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_acquire import _UCB  # native 0x458cb0 cb model
from pansym.runtime.forrtl.write import FUN_004554f0  # native 0x4554f0 (polished separately)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _s32(cb, off: int, val: int) -> None:
    cb.set32(off, val)


# ---------------------------------------------------------------------------
# KERNEL32 imports (external to the binary).  IAT slot:
#   dword [0x47a004] -> GetLastError
_KERNEL32_RESULT = {"GetLastError": 0}


def _KERNEL32_GetLastError() -> int:
    """IAT 0x47a004: KERNEL32.GetLastError() -> DWORD (last error code)."""
    return _KERNEL32_RESULT["GetLastError"]


def buffered_write_or_error(param_1, param_2, param_3) -> int:
    """Mirror of 0x451f70..0x451fa5.

    param_1: unit control block (_UCB).  param_2: source buffer pointer.
    param_3: byte count.  Returns: 0 or 0xc0000026.
    """
    iVar1 = FUN_004554f0(param_1, param_2, param_3)
    if _i32(iVar1) == -1:
        DVar2 = _KERNEL32_GetLastError()
        _s32(param_1, 0xA8, DVar2)
        return 0xC0000026
    return 0
