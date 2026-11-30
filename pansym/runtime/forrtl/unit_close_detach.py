"""unit_close_detach (FUN_00459370) — FORRTL unit close/detach helper
(for_lub_mgt.c): acquires the unit cb via unit_control_block_acquire
(unit, &cb, 0, 0x16) and, when the status is 0 or the busy code
0xc0000028 (== -0x3fffffd8; native CMP EAX,0xc0000028 / TEST EAX,JNZ),
releases it with unit_control_block_release(unit, 1).  The cb written
through the &param_1 slot is modelled with a local one-element cell (the
slot is never read afterwards, matching the listing).  Callers:
0x44ebd0, 0x44ecf0, 0x45c250 (Pansym98.exe).

Native address range: 0x459370 .. 0x4593a1 (exclusive end), 49 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00459370(undefined4 param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI
Globals touched:   none
Calls:             unit_control_block_release (0x459230);
                   unit_control_block_acquire (0x458cb0)
Callers:           0x44ebd0, 0x44ecf0, 0x45c250

Translation notes (facts preserved from the literal translation):
- unit_close_detach(param_1): unit close helper; param_1 is the unit
  number.  Acquire with aux opcode 0x16; on success or on the busy code
  0xc0000028 (acquire raised it internally), release with keep=1
  semantics (unit_control_block_release param_2 = 1).
- unit_control_block_acquire is imported lazily:
  unit_control_block_acquire -> unit_hash_chain_lookup / other slices may
  import this module, so a module-level import could hit a
  partially-initialised module (unit_control_block_create convention).


Moved from the flat ``port_sync/FUN_00459370.py`` to
``pansym/runtime/forrtl/unit_close_detach.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459370.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.unit_control_block_release import unit_control_block_release  # native 0x459230


def unit_close_detach(unit_number: int) -> int:
    """Mirror of 0x459370..0x4593a0 (see docstring).

    Native EAX on exit: the last callee's return — the release status
    when the release branch ran, otherwise the acquire status (callers
    at 0x44ebd0/0x44ecf0 test it as a status)."""
    from pansym.runtime.forrtl.unit_control_block_acquire import unit_control_block_acquire  # lazy: cycle via 0x458fd0

    unit = unit_number
    out_cb = [None]  # native &param_1 (cb out-slot; unread afterwards)
    status = unit_control_block_acquire(unit, out_cb, 0, 0x16)
    # native CMP EAX,0xc0000028 is a 32-bit pattern compare; acquire's
    # NEG/SBB/AND idiom yields the unsigned mask value in Python.
    if (status & 0xFFFFFFFF) == 0xC0000028 or status == 0:
        return unit_control_block_release(unit, 1)
    return status


# Backward-compatible native aliases.
FUN_00459370 = unit_close_detach
