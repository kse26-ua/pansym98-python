"""crt_filbuf — CRT stream buffer refill (_filbuf core)
(Pansym98.exe @ 0x47730f).

Native address range: 0x47730f .. 0x4773e8 (exclusive end), 217
addresses, 24 basic blocks (Ghidra 12.2).
Native signature:  uint crt_filbuf(undefined4 *param_1)   [cdecl]
Frame:            PUSH ESI
Globals touched:  the fd table at 0x26c8480, DAT_0048ab10 (0x48ab10,
                  the fd == -1 entry)
Calls:            FUN_00478453 (0x478453, low-level read; this slice),
                  crt_getbuf (0x474823, buffer alloc; this slice)
Caller:           0x475c61

Translation notes:
- FILE refill (_filbuf core): when _flag (byte +0xc) has 0x83 bits
  and no 0x40 (EOF), the read/update mode (0x02) marks 0x20 (error);
  otherwise the 0x01 bit is set, the buffer comes from crt_getbuf
  when no 0x10c bits are set (else the existing base is reused), and
  FUN_00478453(fd, base, size) refills it.  A positive count checks
  the fd-table byte for 0x82 (pipe/device) to set 0x2000, grows a
  0x200-byte stdio buffer to 0x1000 when flagged 0x08 and not 0x400,
  then returns the first byte with the count decremented.  0/-1 set
  0x10 (plus 0x10 more when iVar3 != 0) and return -1.
- param_1 is the FILE native address in `mem` (optional trailing arg).
- POLISH NOTE: function renamed crt_filbuf; crt_getbuf wired to its
  polished name; FUN_00478453 stays a deferred raw import (not yet
  polished).


Moved from the flat ``port_sync/FUN_0047730f.py`` to
``pansym/native/crt_filbuf.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047730f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.crt_getbuf import crt_getbuf           # native 0x474823

_FD_TABLE = 0x26C8480
_FD_MINUS1_ENTRY = 0x48AB10                  # @ 0x48ab10, DAT_0048ab10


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


def crt_filbuf(param_1: int,
               mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x47730f..0x4773e7 (see docstring).

    param_1: FILE struct native address.  Returns the refilled first
    byte, or 0xFFFFFFFF at EOF/error.
    """
    import pansym.native.crt_lowlevel_read as _m1                 # native 0x478453 (this slice)
    FUN_00478453 = getattr(_m1, "FUN_00478453",
                           getattr(_m1, "FUN_00478453".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_filbuf needs `mem` for the "
                         "FILE struct")
    param_1 = param_1 & 0xFFFFFFFF
    file_flags = _r32(mem, param_1 + 0xC)       # uVar2
    if (file_flags & 0x83) != 0 and (file_flags & 0x40) == 0:
        if (file_flags & 2) == 0:
            _w32(mem, param_1 + 0xC, file_flags | 1)
            if (file_flags & 0x10C) == 0:
                crt_getbuf(param_1, mem)
            else:
                _w32(mem, param_1, _r32(mem, param_1 + 8))
            count = FUN_00478453(_r32(mem, param_1 + 0x10),
                                 _r32(mem, param_1 + 8),
                                 _r32(mem, param_1 + 0x18), mem)
            _w32(mem, param_1 + 4, count & 0xFFFFFFFF)
            if count != 0 and count != 0xFFFFFFFF:
                if (_r32(mem, param_1 + 0xC) & 0x82) == 0:
                    fd = _r32(mem, param_1 + 0x10)
                    if fd == 0xFFFFFFFF:
                        fd_entry = _FD_MINUS1_ENTRY
                    else:
                        fd_entry = (_r32(mem, _FD_TABLE + (fd >> 5) * 4)
                                    + (fd & 0x1F) * 8) & 0xFFFFFFFF
                    if (mem[(fd_entry + 4) & 0xFFFFFFFF] & 0x82) == 0x82:
                        _w32(mem, param_1 + 0xC,
                             _r32(mem, param_1 + 0xC) | 0x2000)
                if _r32(mem, param_1 + 0x18) == 0x200 and \
                        (_r32(mem, param_1 + 0xC) & 8) != 0 and \
                        (_r32(mem, param_1 + 0xC) & 0x400) == 0:
                    _w32(mem, param_1 + 0x18, 0x1000)
                _w32(mem, param_1 + 4, (count - 1) & 0xFFFFFFFF)
                first_byte = mem[_r32(mem, param_1) & 0xFFFFFFFF]
                _w32(mem, param_1, (_r32(mem, param_1) + 1) & 0xFFFFFFFF)
                return first_byte & 0xFFFFFFFF
            # 0x4773d2: the EOF/error flag fold
            fold = ((-(1 if count != 0 else 0)) & 0x10) + 0x10
            _w32(mem, param_1 + 0xC,
                 _r32(mem, param_1 + 0xC) | (fold & 0xFFFFFFFF))
            _w32(mem, param_1 + 4, 0)
        else:
            _w32(mem, param_1 + 0xC, file_flags | 0x20)
    return 0xFFFFFFFF


FUN_0047730f = crt_filbuf
