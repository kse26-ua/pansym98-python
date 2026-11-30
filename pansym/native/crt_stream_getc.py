"""crt_stream_getc — single-character locked FILE read
(Pansym98.exe @ 0x475c61; MSVCRT _getc_lk shape).

Native address range: 0x475c61 .. 0x475c7b (exclusive end), 26 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_00475c61(undefined4 *param_1)   [cdecl]
Frame:            none
Calls:            FUN_0047730f (0x47730f, the fill/refill; other slice)
Callers:          0x475c92, 0x475205 (crt_scanf_engine)

What it does (literal):
  Single-character FILE reader: decrements stream[1] (the buffer count);
  negative -> FUN_0047730f(stream) (the refill path); else reads the
  byte at *stream, advances the cursor, returns it zero-extended.
  stream is the FILE native address in `mem` (optional trailing arg).


Moved from the flat ``port_sync/FUN_00475c61.py`` to
``pansym/native/crt_stream_getc.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00475c61.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    a &= 0xFFFFFFFF
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def crt_stream_getc(stream: int,
                    mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x475c61..0x475c7a (see docstring).

    stream: int (u32) — native `undefined4 *param_1` (FILE address).
    Returns: int (u32) — the byte (zero-extended), or the refill result.
    """
    import pansym.native.crt_filbuf as _m_fill               # native 0x47730f (other slice)
    fill_or_read = getattr(_m_fill, "FUN_0047730f",
                           getattr(_m_fill, "FUN_0047730F".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_stream_getc needs `mem` for the "
                         "FILE struct at 0x%x" % (stream,))
    stream = stream & 0xFFFFFFFF
    # 0x475c61-0x475c66: DEC dword [stream+4] — the buffered-count field
    _w32(mem, stream + 4, (_r32(mem, stream + 4) - 1) & 0xFFFFFFFF)
    if _i32(_r32(mem, stream + 4)) < 0:
        # 0x475c6d-0x475c71: count went negative: refill via 0x47730f
        return fill_or_read(stream, mem) & 0xFFFFFFFF
    # 0x475c73-0x475c7a: AL = **stream; (*stream)++; return AL
    ch = mem[_r32(mem, stream) & 0xFFFFFFFF]
    _w32(mem, stream, (_r32(mem, stream) + 1) & 0xFFFFFFFF)
    return ch & 0xFFFFFFFF


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00475c61 = crt_stream_getc
