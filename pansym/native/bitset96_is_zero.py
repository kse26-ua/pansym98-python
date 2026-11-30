"""bitset96_is_zero — all-3-dwords-zero test of a 96-bit bitset
(Pansym98.exe @ 0x47650d).

Native address range: 0x47650d .. 0x476528 (exclusive end), 27 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0047650d()  [unknown]; Ghidra body
                   signature: undefined4 FUN_0047650d(int *param_1)
                   [__cdecl]
Frame:            plain RET (no saved regs)
Globals touched:  none
Calls:            -
Callers:          0x4765b5 (x87ext_pack_ieee)

What it does (literal):
  Returns 1 if the 3 dwords at base are all zero, else returns 0 as soon
  as a nonzero dword is found (loop of at most 3 iterations).

Translation notes:
- Registers: EAX = current pointer (native address), ECX = loop counter.
- `mem` is the flat image; dword loads are little-endian.


Moved from the flat ``port_sync/FUN_0047650d.py`` to
``pansym/native/bitset96_is_zero.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047650d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24))


def bitset96_is_zero(base: int,
                     mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x47650d..0x476527.

    base: int (u32) — native `int *param_1`.
    Returns: 1 (u32) if base[0..2] are all 0, else 0.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: bitset96_is_zero needs `mem` for the "
                         "target buffer")
    base = _u32(base)
    # 0x47650d: EAX = param_1; XOR ECX,ECX  (ECX = 0)
    ecx = 0
    while True:
        # 0x476513: CMP dword ptr [EAX],0x0 ; JNZ 0x476525 (return 0)
        if _r32(mem, base) != 0:
            return 0
        # 0x476518-0x47651c: INC ECX ; ADD EAX,0x4 ; CMP ECX,0x3 ; JL loop
        ecx = _u32(ecx + 1)
        base = _u32(base + 4)
        if not (ecx < 3):
            break
    # 0x47651e-0x47651f: PUSH 0x1 ; POP EAX ; RET
    return 1


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_0047650d = bitset96_is_zero
