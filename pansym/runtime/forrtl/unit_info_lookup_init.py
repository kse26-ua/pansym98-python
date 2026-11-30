"""unit_info_lookup_init (FUN_0045c220) — one-time-init stdcall wrapper for
unit_info_lookup_by_id, in Pansym98.exe.

Native address range: 0x45c220 .. 0x45c24a (exclusive end), 42 addresses,
5 basic blocks (Ghidra 12.2, body range 0x45c220-0x45c24a).
Native signature:  void FUN_0045c220(undefined4 *param_1)
                   [callee cleans 1 arg: RET 0x4]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET 0x4
Callers:          - (none in the export's caller list)
Calls:            report_indexed_error (0x457670, clean);
                  unit_info_lookup_by_id (0x45c150)

Globals touched (read-only):
  DAT_0060795c (int32) — one-time init flag; report_indexed_error(0x73,0x11)
                  is the initializer invoked only while it is 0.

Translation notes:
- Identical structure to unit_info_query_init (0x45c1f0) but calls
  unit_info_lookup_by_id(*param_1).
- param_1 is a pointer to one dword; *param_1 is passed to
  unit_info_lookup_by_id.  Modelled as a 1-element list.
- DAT_0060795c is a process-global init flag, modelled locally here per
  the per-module global convention (see FUN_0045c1f0 note).  The
  initializer report_indexed_error is expected to set the shared flag
  (clean module; reconciled at integration).
- The stdcall `RET 0x4` (callee cleans the single 4-byte arg) has no
  Python equivalent and is noted only.


Moved from the flat ``port_sync/FUN_0045c220.py`` to
``pansym/runtime/forrtl/unit_info_lookup_init.py`` (deep-refactor step 11,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045c220.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.report_indexed_error import report_indexed_error      # native 0x457670 (clean)
from pansym.runtime.forrtl.units import unit_info_lookup_by_id    # native 0x45c150 (this slice)


class _I32:
    """One signed 32-bit global slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = value & 0xFFFFFFFF

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Global at its native address (initial .data value 0).
DAT_0060795c = _I32(0)     # @ 0x60795c  one-time init flag


def unit_info_lookup_init(param_1: list) -> None:
    """Mirror of 0x45c220..0x45c249.

    param_1: 1-element list (native ``undefined4 *``); param_1[0] is *param_1.
    Returns: None (void).
    """
    # 0x45c225-0x45c22a: MOV EAX,[0x60795c]; TEST EAX,EAX; JNZ 0x45c238
    if DAT_0060795c.value == 0:
        # 0x45c22c-0x45c233: PUSH 0x11; PUSH 0x73; CALL 0x457670; ADD ESP,8
        report_indexed_error(0x73, 0x11)
    # 0x45c238-0x45c243: EAX = param_1; ECX = *param_1; PUSH ECX; CALL 0x45c150
    unit_info_lookup_by_id(param_1[0])
    # 0x45c248: POP EBP; RET 0x4
    return


# Backward-compatible native alias.
FUN_0045c220 = unit_info_lookup_init
