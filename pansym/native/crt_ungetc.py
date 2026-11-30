"""crt_ungetc — CRT stream one-byte pushback (_ungetc core)
(Pansym98.exe @ 0x4773e8).

Native address range: 0x4773e8 .. 0x477456 (exclusive end), 110
addresses, 17 basic blocks (Ghidra 12.2).
Native signature:  uint crt_ungetc(uint ch, int *stream)   [cdecl]
Frame:            PUSH EBX/ESI
Calls:            crt_getbuf (0x474823, buffer alloc; this slice)
Caller:           0x475c7b

What it does (literal):
  FILE ungetc core: -1 or a stream without the 0x01 bit (or with 0x80
  but no 0x02) returns -1.  A null base triggers crt_getbuf; a full
  buffer with a zero count returns -1 (else the cursor is bumped).
  Read-mode (no 0x40) decrements the cursor and stores the byte;
  write-mode (0x40) decrements and compares, restoring + -1 on
  mismatch.  Success bumps the count and sets flags &= 0xffffffef | 1,
  returning the byte.

Translation notes:
- stream is the FILE native address in `mem` (optional trailing arg).
- POLISH NOTE: function renamed crt_ungetc; crt_getbuf wired to its
  polished name; no behavioural change.


Moved from the flat ``port_sync/FUN_004773e8.py`` to
``pansym/native/crt_ungetc.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004773e8.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.crt_getbuf import crt_getbuf        # native 0x474823 (clean)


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


def crt_ungetc(ch: int,
               stream: int,
               mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x4773e8..0x477455 (see docstring).

    ch:     int (u32) — byte to push back (0xFFFFFFFF == EOF: fails).
    stream: FILE struct native address.
    Returns: the pushed byte, or 0xFFFFFFFF on failure.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: crt_ungetc needs `mem` for the "
                         "FILE struct")
    stream = stream & 0xFFFFFFFF
    flags = _r32(mem, stream + 0xC)          # uVar1
    if ch == 0xFFFFFFFF or ((flags & 1) == 0 and
                            ((flags & 0x80) == 0 or
                             (flags & 2) != 0)):
        return 0xFFFFFFFF
    if _r32(mem, stream + 8) == 0:
        crt_getbuf(stream, mem)
    if _r32(mem, stream) == _r32(mem, stream + 8):
        # full buffer: bump the cursor only when nothing is buffered
        if _r32(mem, stream + 4) != 0:
            return 0xFFFFFFFF
        _w32(mem, stream, (_r32(mem, stream) + 1) & 0xFFFFFFFF)
    if (mem[(stream + 0xC) & 0xFFFFFFFF] & 0x40) == 0:
        # read mode: store the byte
        _w32(mem, stream, (_r32(mem, stream) - 1) & 0xFFFFFFFF)
        mem[_r32(mem, stream) & 0xFFFFFFFF] = ch & 0xFF
    else:
        # write mode: the byte must match
        _w32(mem, stream, (_r32(mem, stream) - 1) & 0xFFFFFFFF)
        if mem[_r32(mem, stream) & 0xFFFFFFFF] != (ch & 0xFF):
            _w32(mem, stream, (_r32(mem, stream) + 1) & 0xFFFFFFFF)
            return 0xFFFFFFFF
    _w32(mem, stream + 4, (_r32(mem, stream + 4) + 1) & 0xFFFFFFFF)
    _w32(mem, stream + 0xC,
         (_r32(mem, stream + 0xC) & 0xFFFFFFEF) | 1)
    return ch & 0xFF


# Backward-compatible alias: the raw translation used the FUN_ name.
FUN_004773e8 = crt_ungetc
