"""crt_alloc_fd — CRT free-fd search/claim (_alloc_fhandle shape)
(Pansym98.exe @ 0x477038).

Native address range: 0x477038 .. 0x4770cd (exclusive end), 149
addresses, 16 basic blocks (Ghidra 12.2).
Native signature:  int crt_alloc_fd(void)   [cdecl]
Frame:            PUSH EBX/ESI/EDI
Globals touched:  the fd table at 0x26c8480 (64 dword cells,
                  0x26c8480..0x26c8580), DAT_026c8580 (0x26c8580, the
                  fd count; image 0)
Calls:            _malloc (0x46e1b3; this slice)
Caller:           0x476d7f (crt_sopen)

Translation notes:
- Free-fd search: scans each 0x100-byte fd-group (32 8-byte entries);
  an unused entry (table byte +4 without 0x01) is claimed (handle -1)
  and its flat fd returned.  When a group pointer cell is null a new
  group is _malloc'd (0x100 bytes, 32 entries with handle -1, byte +4
  cleared, byte +5 = 10), DAT_026c8580 grows by 0x20 and the first fd
  of the new group is returned.  -1 when nothing is available.
- Table cells native in `mem` (optional trailing arg).
- POLISH NOTE: function renamed crt_alloc_fd; no behavioural change.


Moved from the flat ``port_sync/FUN_00477038.py`` to
``pansym/native/crt_alloc_fd.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00477038.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.heap import _malloc                  # native 0x46e1b3

_FD_TABLE = 0x26C8480      # 64 dword cells, end 0x26c8580
_nhandle = 0               # @ 0x26c8580, DAT_026C8580 (image-initial)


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


def crt_alloc_fd(mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x477038..0x4770cc (see docstring).

    Returns the claimed fd, or 0xFFFFFFFF when none is available.
    """
    global _nhandle
    if mem is None:
        raise ValueError("UNRESOLVED: crt_alloc_fd needs `mem` for the "
                         "fd table")
    result = -1                                 # iVar4
    group_index = 0                             # iVar6
    fd_base = 0                                 # iVar5
    table_cell = _FD_TABLE                      # piVar3
    while True:
        group = _r32(mem, table_cell)           # puVar2
        if group == 0:
            group = _malloc(0x100)
            if group != 0:
                _nhandle = (_nhandle + 0x20) & 0xFFFFFFFF
                _w32(mem, _FD_TABLE + group_index * 4, group)
                group_anchor = group            # puVar1 (re-read each iter)
                p = group
                while p < (group_anchor + 0x100) & 0xFFFFFFFF:
                    mem[(p + 4) & 0xFFFFFFFF] = 0
                    _w32(mem, p, 0xFFFFFFFF)
                    mem[(p + 5) & 0xFFFFFFFF] = 10
                    group_anchor = _r32(mem, _FD_TABLE + group_index * 4)
                    p = (p + 8) & 0xFFFFFFFF
                result = (group_index << 5) & 0xFFFFFFFF
            return result & 0xFFFFFFFF
        group_end = (group + 0x100) & 0xFFFFFFFF
        p = group
        while p < group_end:
            if (mem[(p + 4) & 0xFFFFFFFF] & 1) == 0:
                _w32(mem, p, 0xFFFFFFFF)
                result = ((((p - _r32(mem, table_cell)) & 0xFFFFFFFF) >> 3)
                          + fd_base) & 0xFFFFFFFF
                if result != 0xFFFFFFFF:
                    return result & 0xFFFFFFFF
                break
            p = (p + 8) & 0xFFFFFFFF
        table_cell = (table_cell + 4) & 0xFFFFFFFF
        group_index = (group_index + 1) & 0xFFFFFFFF
        fd_base = (fd_base + 0x20) & 0xFFFFFFFF
        if 0x26C857F < table_cell:
            return result & 0xFFFFFFFF


FUN_00477038 = crt_alloc_fd
