"""crt_strnlen — bounded NUL-scan (Pansym98.exe @ 0x4762f2).

Native address range: 0x4762f2 .. 0x47631d (exclusive end), 43 addresses,
6 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004762f2()  [unknown]; Ghidra body
                   signature: int FUN_004762f2(char *param_1,int param_2)
                   [__cdecl]
Frame:            PUSH ESI save; plain RET
Globals touched:  none
Calls:            -
Callers:          0x476075 (crt_compare_string), 0x47087f (crt_lcmapstringA)

What it does (literal):
  Bounded NUL-scan (strnlen shape): walk from param_1 at most param_2
  bytes; return the offset of the first NUL, or param_2 if none is found
  within the bound.  The native code checks the first byte before
  entering the decrement-and-walk loop (LEA ECX,[EDX-1] pre-counts one
  iteration), which is the same loop Ghidra's pseudocode renders.

Translation notes:
- Register loop kept in pseudocode order: pre-check param_2 != 0, then
  the (iVar2 = iVar2 - 1, *pcVar1 != 0) condition with pcVar1 stepping
  up on non-NUL bytes.
- param_1 is a native address (u32); `mem` is the flat image.


Moved from the flat ``port_sync/FUN_004762f2.py`` to
``pansym/native/crt_strnlen.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004762f2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def crt_strnlen(s: int, max_len: int,
                mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x4762f2..0x47631c (see docstring).

    s:       int (u32) — native `char *param_1`.
    max_len: int — native `int param_2` (max bytes to scan).
    Returns: int — offset of first NUL, or max_len.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: crt_strnlen needs `mem` for the "
                         "source string")
    s = _u32(s)
    iVar2 = max_len
    # 0x4762f2-0x476309: TEST EDX,EDX (param_2); JZ done; first-byte
    #                   NUL check; LEA ECX,[EDX-1]
    # for (pcVar1 = param_1; (iVar2 != 0 && (iVar2 = iVar2-1,
    #      *pcVar1 != 0)); pcVar1 = pcVar1 + 1) {}
    pcVar1 = s
    while iVar2 != 0:
        iVar2 = iVar2 - 1
        if mem[pcVar1] == 0:
            break
        pcVar1 = _u32(pcVar1 + 1)
    # 0x47630f-0x476316: CMP byte [EAX],0; JNZ 0x47631a;
    #                    SUB EAX,[param_1] (return pcVar1 - param_1)
    if mem[pcVar1] == 0:
        return _u32(pcVar1 - s)
    # 0x47631a-0x47631c: MOV EAX,EDX (return param_2)
    return max_len


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_004762f2 = crt_strnlen
