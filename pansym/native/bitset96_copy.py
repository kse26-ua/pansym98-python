"""bitset96_copy — 12-byte dword copy between 3-dword bitset slots
(Pansym98.exe @ 0x4764e6).

Native address range: 0x4764e6 .. 0x476501 (exclusive end), 27 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004764e6()  [unknown]; Ghidra body
                   signature: void FUN_004764e6(int param_1,
                   undefined4 *param_2)  [__cdecl]
Frame:            PUSH ESI save; plain RET
Globals touched:  none
Calls:            -
Callers:          0x4765b5 (x87ext_pack_ieee)

What it does (literal):
  Copies 3 dwords from src upward to (dst - src) + src,
  i.e. a plain 12-byte copy from *src to *dst with both pointers
  stepping by 4.  The native code keeps the difference (dst - src)
  in ECX and writes through [ECX + EAX]; the pseudocode renders the same
  thing as *(dst + (int)src) after rebasing.

Translation notes:
- The pseudocode's `dst = dst - (int)src` rebase and the
  `(dst + (int)src)` store are kept literally; net effect is a
  copy to the original dst.
- dst/src are native addresses (u32); `mem` is the flat image.


Moved from the flat ``port_sync/FUN_004764e6.py`` to
``pansym/native/bitset96_copy.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004764e6.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def bitset96_copy(dst: int, src: int,
                  mem: Optional[MutableMapping[int, int]] = None) -> None:
    """Mirror of 0x4764e6..0x476500.

    dst: int (u32) — native `int param_1` (destination address).
    src: int (u32) — native `undefined4 *param_2` (source address).
    Returns: None.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: bitset96_copy needs `mem` for the "
                         "source/destination buffers")
    src = _u32(src)
    # 0x4764e6-0x4764ed: EAX=param_2; ECX=param_1; PUSH ESI; PUSH 3;
    #                    SUB ECX,EAX (param_1 = param_1 - param_2); POP EDX
    dst = _u32(dst - src)
    # 0x4764f0-0x4764f9: do { ESI=[EAX]; [ECX+EAX]=ESI; EAX += 4;
    #                    DEC EDX } while (EDX != 0)
    i = 3
    while True:
        _w32(mem, _u32(dst + src), _r32(mem, src))
        src = _u32(src + 4)
        i = i - 1
        if i == 0:
            break
    # 0x4764fb-0x476500: POP ESI; RET
    return None


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_004764e6 = bitset96_copy
