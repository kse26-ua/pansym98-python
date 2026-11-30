"""x87ext_pack_float — pack x87 80-bit extended into a FLOAT (Pansym98.exe @ 0x476737).

Native address range: 0x476737 .. 0x47674d (exclusive end), 22 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00476737()  [unknown]; Ghidra body
                   signature: void FUN_00476737(undefined4 param_1,
                   undefined4 param_2)  [__cdecl]
Frame:            plain RET (no saved regs)
Globals touched:  DAT_0048afd8 (address taken, passed as param_3 —
                  6-dword format record read by FUN_004765b5)
Calls:            x87ext_pack_ieee (0x4765b5)
Callers:          str_to_float (0x47677a)

What it does (literal):
  Fixed-format wrapper: x87ext_pack_ieee(param_1, param_2, &DAT_0048afd8);
  the status dword in EAX is dropped (void body).  The format record at
  0x48afd8 is the FLOAT record (out_size 0x20), per __fassign
  (0x471bff): the sibling FUN_0047677a wrapper that shares this record
  stores a single dword.


Moved from the flat ``port_sync/FUN_00476737.py`` to
``pansym/native/x87ext_pack_float.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476737.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.x87ext_pack_ieee import x87ext_pack_ieee  # native 0x4765b5


def x87ext_pack_float(src_ext: int, dst: int,
                      mem: Optional[MutableMapping[int, int]] = None
                      ) -> None:
    """Mirror of 0x476737..0x47674c.

    src_ext: int (u32) — native `undefined4 param_1` (10-byte x87 extended src).
    dst:     int (u32) — native `undefined4 param_2` (output float, 4 bytes).
    Returns: None (native EAX status of x87ext_pack_ieee is discarded).
    """
    if mem is None:
        raise ValueError("UNRESOLVED: x87ext_pack_float needs `mem` (the "
                         "flat image must hold the format record at 0x48afd8 "
                         "and the destination at dst)")
    # 0x476737-0x476747: PUSH 0x48afd8; PUSH [ESP+0xc] (param_2);
    #                    PUSH [ESP+0xc] (param_1); CALL 0x4765b5
    x87ext_pack_ieee(src_ext, dst, 0x48afd8, mem)
    # 0x47674a-0x47674c: ADD ESP,0xc ; RET (return value dropped)
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476737 = x87ext_pack_float
