"""crt_ftbuf — CRT sprintf-unlock stream flush/restore helper
(Pansym98.exe @ 0x47424d; MSVCRT _ftbuf shape; caller crt_stream_locked_sprintf
(0x46f6ff)).

Native address range: 0x47424d .. 0x47428a (exclusive end), 61 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0047424d(int param_1, undefined4 *param_2)
                   [cdecl]
Frame:            PUSH ESI
Calls:            crt_flush_stream_buffer (0x47439a; clean, this batch)
Caller:           0x46f6ff (crt_stream_locked_sprintf)

Translation notes:
- sprintf unlock helper: with param_1 == 0, flushes param_2 when the
  byte at +0xd has 0x10 set.  With param_1 != 0, the same flush is
  followed by clearing the 0x10/0x01 flag bits (AND 0xee) and zeroing
  the count/cursor/buffer fields (+0x18, +0, +8).
- param_2 is the FILE native address in `mem` (optional trailing arg).
- POLISH NOTE: function renamed crt_ftbuf (MSVCRT _ftbuf, the twin of
  crt_stbuf); callee wired to clean crt_flush_stream_buffer (0x47439a,
  this batch); no behavioural change.


Moved from the flat ``port_sync/FUN_0047424d.py`` to
``pansym/native/crt_ftbuf.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047424d.py``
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


def crt_ftbuf(param_1: int, param_2: int,
              mem: Optional[MutableMapping[int, int]] = None) -> None:
    """Mirror of 0x47424d..0x474289 (see docstring).

    param_1: int — the lock token returned by crt_stbuf (0 = lock-only
             variant: flush only, keep buffering state).
    param_2: FILE native address inside `mem`.
    """
    from pansym.native.crt_flush_stream_buffer import crt_flush_stream_buffer as FUN_0047439a  # 0x47439a

    if mem is None:
        raise ValueError("UNRESOLVED: crt_ftbuf needs `mem` for the "
                         "FILE struct at 0x%x" % (param_2,))
    param_2 = param_2 & 0xFFFFFFFF
    if param_1 == 0:
        if (mem[(param_2 + 0xD) & 0xFFFFFFFF] & 0x10) != 0:
            FUN_0047439a(param_2, mem)
    elif (mem[(param_2 + 0xD) & 0xFFFFFFFF] & 0x10) != 0:
        FUN_0047439a(param_2, mem)
        _w32(mem, (param_2 + 0xD) & 0xFFFFFFFF,
             mem[(param_2 + 0xD) & 0xFFFFFFFF] & 0xEE)
        _w32(mem, (param_2 + 0x18) & 0xFFFFFFFF, 0)
        _w32(mem, param_2, 0)
        _w32(mem, (param_2 + 8) & 0xFFFFFFFF, 0)
        return
    return


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_0047424d = crt_ftbuf
