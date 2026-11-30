"""crt_flush_stream_buffer — CRT _flush stream write-back core
(Pansym98.exe @ 0x47439a; MSVCRT _flush shape).

Native address range: 0x47439a .. 0x4743f6 (exclusive end), 92 addresses,
9 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0047439a(int *param_1)   [cdecl]
Frame:            PUSH EBX/ESI/EDI
Calls:            FUN_00474676 (0x474676, low-level write; this slice —
                  still raw, lazy import kept)
Callers:          0x47435f (crt_fflush), 0x47424d (crt_ftbuf),
                  0x46fd39 (crt_fclose_core)

Translation notes:
- FILE flush: when the byte at +0xc has (flags & 3) == 2 and the word
  has 0x108 bits, writes the pending buffer (count = ptr - base); a
  full write clears the 0x02 bit when 0x80 is set, otherwise sets
  0x20 (error) and returns -1.  Resets count and cursor regardless.
- param_1 is the FILE native address in `mem` (optional trailing arg).
- POLISH NOTE: function renamed crt_flush_stream_buffer (MSVCRT _flush);
  FUN_00474676 stays a deferred raw import; no behavioural change.


Moved from the flat ``port_sync/FUN_0047439a.py`` to
``pansym/native/crt_flush_stream_buffer.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047439a.py``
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


def crt_flush_stream_buffer(param_1: int,
                            mem: Optional[MutableMapping[int, int]] = None
                            ) -> int:
    """Mirror of 0x47439a..0x4743f5 (see docstring).

    param_1: FILE native address inside `mem`.
    Returns: 0 (success / nothing to write) or -1 (short write -> error
             flag set).
    """
    import pansym.native.crt_lowlevel_write as _m1                 # native 0x474676 (this slice,
    FUN_00474676 = getattr(_m1, "FUN_00474676",           # still raw)
                           getattr(_m1, "FUN_00474676".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_flush_stream_buffer needs `mem` "
                         "for the FILE struct at 0x%x" % (param_1,))
    param_1 = param_1 & 0xFFFFFFFF
    uVar2 = 0
    flags = _r32(mem, param_1 + 0xC)
    # 0x4743a5-0x4743d6: the write-back gate
    if (flags & 0xFF) & 3 == 2 and (flags & 0x108) != 0:
        iVar3 = (_r32(mem, param_1) - _r32(mem, param_1 + 8)) & 0xFFFFFFFF
        if 0 < _i32(iVar3):
            iVar1 = FUN_00474676(_r32(mem, param_1 + 0x10),
                                 _r32(mem, param_1 + 8), iVar3, mem)
            if iVar1 == iVar3:
                if (flags & 0x80) != 0:
                    _w32(mem, param_1 + 0xC, flags & 0xFFFFFFFD)
            else:
                _w32(mem, param_1 + 0xC, flags | 0x20)
                uVar2 = 0xFFFFFFFF
    _w32(mem, param_1 + 4, 0)                 # param_1[1] = 0
    _w32(mem, param_1, _r32(mem, param_1 + 8))  # *param_1 = param_1[2]
    return uVar2


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_0047439a = crt_flush_stream_buffer
