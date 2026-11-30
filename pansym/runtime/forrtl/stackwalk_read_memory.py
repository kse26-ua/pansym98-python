"""stackwalk_read_memory (FUN_00457b80) — imagehlp StackWalk ReadMemoryProc
callback: byte copy loop param_4 bytes from source cursor to dest cursor,
reports the count through the out cell, returns 1.

Native address range: 0x457b80 .. 0x457bf1 (exclusive end), 113 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00457b80(undefined4 param_1,
                    undefined1 *param_2,undefined1 *param_3,uint param_4,
                    uint *param_5)   [cdecl, RET 0x14 — callee cleans]
Globals touched:   none.
Calls:             none.
Callers:           stack_trace_emit_imagehlp (0x457710, StackWalk callback arg).

Translation notes:
- Byte copy loop: for uVar1 in [0, param_4): *param_3++ = *param_2++
  (unsigned counter, JNC exit).  Then *param_5 = param_4; return 1.
  The native SEH prologue (FS:[0] chain with -1/0x47b330/0x46fa94) has
  no semantic effect on the copy and is not modelled.  Pointers are
  ("PTR", bytearray, off) cursors; param_5 is a one-element out cell
  (native uint*).


Moved from the flat ``port_sync/FUN_00457b80.py`` to
``pansym/runtime/forrtl/stackwalk_read_memory.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00457b80.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _ptr_add(p, n: int):
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def stackwalk_read_memory(param_1, param_2, param_3, param_4, param_5) -> int:
    """Mirror of 0x457b80..0x457bf0.

    param_2: source cursor; param_3: dest cursor; param_4: byte count;
    param_5: one-element out list receiving the count.  Returns 1.
    """
    uVar1 = 0
    while uVar1 < (param_4 & 0xFFFFFFFF):  # native unsigned counter (JNC)
        param_3[1][param_3[2]] = param_2[1][param_2[2]]
        param_3 = _ptr_add(param_3, 1)
        param_2 = _ptr_add(param_2, 1)
        uVar1 = uVar1 + 1
    param_5[0] = param_4
    return 1


# Backward-compatible native alias.
FUN_00457b80 = stackwalk_read_memory
