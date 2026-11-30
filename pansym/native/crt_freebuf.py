"""crt_freebuf (__freebuf) — CRT FILE buffer release (Pansym98.exe @ 0x474e28).

Native range: 0x474e28 .. 0x474e53 (exclusive end) — 43 addresses,
5 basic blocks (Ghidra 12.2).
Native signature: void __cdecl __freebuf(FILE *_File).
Frame: none.  Globals touched: the FILE struct fields via `mem`.
Calls: 0x46e184 (free; this slice).  Caller: 0x46fd39.

Literal behaviour: when the _flag dword at +0xc has both 0x83 bits and
the 0x08 bit set, free(_base) and clear the buffer fields: the low word
of _flag &= 0xfbf7, _ptr = 0, _base = 0, _cnt = 0.

Translation notes:
- _File is the native address of the FILE struct in `mem` (optional
  trailing arg).
- FILE layout used here: +0x0 _ptr, +0x4 _cnt, +0x8 _base, +0xc _flag
  (MSVC stdio struct of this CRT vintage).


Moved from the flat ``port_sync/__freebuf.py`` to
``pansym/native/crt_freebuf.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__freebuf.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _r32(mem: bytearray, a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: bytearray, a: int, v: int) -> None:
    a &= 0xFFFFFFFF
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def __freebuf(_File: int, mem: bytearray | None = None) -> None:
    """Mirror of 0x474e28..0x474e52 (see docstring)."""
    if mem is None:
        raise ValueError("UNRESOLVED: __freebuf needs `mem` for the FILE "
                         "struct at 0x%x" % (_File,))
    from pansym.native.crt_free import FUN_0046e184 as free   # native 0x46e184 (free)
    _File = _File & 0xFFFFFFFF
    flag = _r32(mem, _File + 0xC)
    if (flag & 0x83) != 0 and (flag & 8) != 0:
        free(_r32(mem, _File + 8))
        # native: *(ushort *)&_flag &= 0xfbf7 (the LOW WORD only)
        _w32(mem, _File + 0xC,
             (flag & 0xFFFF0000) | ((flag & 0xFFFF) & 0xFBF7))
        _w32(mem, _File, 0)                   # _ptr = 0
        _w32(mem, _File + 8, 0)               # _base = 0
        _w32(mem, _File + 4, 0)               # _cnt = 0
    return
