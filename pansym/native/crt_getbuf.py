"""crt_getbuf — CRT FILE buffer allocator
(Pansym98.exe @ 0x474823; MSVCRT _getbuf shape).

Native address range: 0x474823 .. 0x474867 (exclusive end), 68 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00474823(undefined4 *param_1)   [cdecl]
Frame:            none beyond arg frame
Globals touched:  _DAT_006077a0 (0x6077a0, lock counter)
Calls:            _malloc (0x46e1b3; this slice)
Callers:          0x46f886, 0x47730f, 0x4773e8

Translation notes:
- FILE buffer allocator: _DAT_006077a0++; pvVar1 = _malloc(0x1000);
  param_1[2] = pvVar1.  On failure: flags |= 4, base = param_1 + 5
  (the internal 2-byte buffer), size 2.  On success: flags |= 8, size
  0x1000.  count = 0, cursor = base in both cases.
- param_1 is the FILE native address in `mem` (optional trailing arg).
- POLISH NOTE: function renamed crt_getbuf; no behavioural change.


Moved from the flat ``port_sync/FUN_00474823.py`` to
``pansym/native/crt_getbuf.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474823.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.heap import _malloc                    # native 0x46e1b3

_stream_lock_count = 0       # @ 0x6077a0, _DAT_006077a0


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


def crt_getbuf(param_1: int,
               mem: Optional[MutableMapping[int, int]] = None) -> None:
    """Mirror of 0x474823..0x474866 (see docstring).

    param_1: FILE native address inside `mem`.
    """
    global _stream_lock_count
    if mem is None:
        raise ValueError("UNRESOLVED: crt_getbuf needs `mem` for the "
                         "FILE struct at 0x%x" % (param_1,))
    param_1 = param_1 & 0xFFFFFFFF
    _stream_lock_count = (_stream_lock_count + 1) & 0xFFFFFFFF
    buf = _malloc(0x1000)
    _w32(mem, param_1 + 8, buf)               # param_1[2]
    if buf == 0:
        _w32(mem, param_1 + 0xC, _r32(mem, param_1 + 0xC) | 4)
        _w32(mem, param_1 + 8, (param_1 + 0x14) & 0xFFFFFFFF)
        _w32(mem, param_1 + 0x18, 2)          # param_1[6]
    else:
        _w32(mem, param_1 + 0xC, _r32(mem, param_1 + 0xC) | 8)
        _w32(mem, param_1 + 0x18, 0x1000)
    _w32(mem, param_1 + 4, 0)                 # param_1[1]
    _w32(mem, param_1, _r32(mem, param_1 + 8))  # *param_1 = param_1[2]
    return


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00474823 = crt_getbuf
