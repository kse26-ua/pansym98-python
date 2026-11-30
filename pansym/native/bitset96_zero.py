"""bitset96_zero — zero the 3 dwords of a 96-bit bitset (Pansym98.exe
@ 0x476501).

Native address range: 0x476501 .. 0x47650d (exclusive end), 12 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_00476501()  [unknown]; Ghidra body
                   signature: void FUN_00476501(undefined4 *param_1)
                   [__cdecl]
Frame:            PUSH EDI save; plain RET
Globals touched:  none
Calls:            -
Callers:          0x4765b5 (x87ext_pack_ieee)

What it does (literal):
  Zeroes the 3 dwords at base (XOR EAX,EAX; STOSD; STOSD; STOSD).

Translation notes:
- The three STOSD stores are unrolled; EAX is 0 for all of them.
- base is a native address (u32); `mem` is the flat image.


Moved from the flat ``port_sync/FUN_00476501.py`` to
``pansym/native/bitset96_zero.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476501.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def bitset96_zero(base: int,
                  mem: Optional[MutableMapping[int, int]] = None) -> None:
    """Mirror of 0x476501..0x47650c.

    base: int (u32) — native `undefined4 *param_1`.
    Returns: None.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: bitset96_zero needs `mem` for the "
                         "target buffer")
    base = _u32(base)
    # 0x476501-0x47650b: EDI=param_1; XOR EAX,EAX; STOSD; STOSD; STOSD
    _w32(mem, base, 0)                 # base[0] = 0
    _w32(mem, _u32(base + 4), 0)       # base[1] = 0
    _w32(mem, _u32(base + 8), 0)       # base[2] = 0
    # 0x47650c: POP EDI; RET
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476501 = bitset96_zero
