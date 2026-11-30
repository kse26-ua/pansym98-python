"""unit_detach_forwarder (FUN_00459210) — one-line forwarder: releases the
unit control block for a unit number with the keep-cb flag clear
(unit_control_block_release(param_1, 0)); returns void (Pansym98.exe
for_lub_mgt.c).

Native address range: 0x459210 .. 0x459223 (exclusive end), 19 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00459210(undefined4 param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP
Globals touched:   none.
Calls:             unit_control_block_release (0x459230)
Callers:           0x451020, 0x446c90, 0x44bd90, 0x44a820, 0x452cd0,
                   0x45c150, 0x44cde0, 0x44f9d0, 0x456790, 0x45bef0,
                   0x44ee30, 0x4609c0, 0x4495b0, 0x458cb0, 0x4455e0

Translation notes (facts preserved from the literal translation):
- One-line forwarder: unit_control_block_release(param_1, 0); returns void.


Moved from the flat ``port_sync/FUN_00459210.py`` to
``pansym/runtime/forrtl/unit_detach_forwarder.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459210.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_release import unit_control_block_release  # native 0x459230


def unit_detach_forwarder(param_1) -> int:
    """Mirror of 0x459210..0x459222 (see docstring).

    Native is a tail JMP to unit_control_block_release(param_1, 0), which
    always returns 0 (the release clears the unit-table busy flag; the
    aux-record refcount seam is not modelled).
    """
    from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_flags
    idx = param_1 + 5
    if 0 <= idx < len(_unit_table_flags):
        _unit_table_flags[idx] = 0
    return 0


# Backward-compatible native aliases.
FUN_00459210 = unit_detach_forwarder
