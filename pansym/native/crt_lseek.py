"""crt_lseek — CRT lseek file-position setter
(Pansym98.exe @ 0x4745dc; MSVCRT lseek shape).

Native address range: 0x4745dc .. 0x474676 (exclusive end), 154 addresses,
17 basic blocks (Ghidra 12.2).
Native signature:  DWORD FUN_004745dc(uint param_1, LONG param_2, DWORD
                   param_3)   [cdecl]
Frame:            PUSH EBP; PUSH EBX/ESI/EDI
Globals touched:  the fd table at 0x26c8480 (dword pointer cells, limit
                  DAT_026c8580), _DAT_00607734 (0x607734, errno cell),
                  DAT_00607738 (0x607738, the DOS-error cell)
Calls:            FUN_004771be (0x4771be, fd->handle map; other slice),
                  SetFilePointer via IAT (EXTERNAL:0x10),
                  GetLastError via IAT (EXTERNAL:0x2),
                  FUN_004769a1 (0x4769a1, error mapper; other slice)
Callers:          0x474676, 0x478453, 0x46f886, 0x476d7f, 0x47830d

Translation notes:
- CRT lseek: validates the fd (table byte +4 & 1), maps it via
  FUN_004771be (-1 -> errno 9), SetFilePointer(handle, dist, 0, method);
  success clears the table byte's 0x02 bit and returns the position,
  failure maps the error via FUN_004769a1 and returns -1.  Invalid fds
  set errno 9 with DOS error 0.
- POLISH NOTE: function renamed crt_lseek; FUN_004771be/FUN_004769a1
  stay deferred raw imports; no behavioural change.


Moved from the flat ``port_sync/FUN_004745dc.py`` to
``pansym/native/crt_lseek.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004745dc.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

_fd_table_limit = 0          # @ 0x26c8580, _DAT_026C8580 (image-initial)
_FD_TABLE = 0x26C8480        # dword pointer cells (&DAT_026c8480)[fd >> 5]
_errno_cell = 0              # @ 0x607734, _DAT_00607734
_dos_error_cell = 0          # @ 0x607738, DAT_00607738


def SetFilePointer(hFile: int, dist: int, disthigh: int, method: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!SetFilePointer ([IAT] EXTERNAL:0x10)."""
    return 0


def GetLastError() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetLastError ([IAT] EXTERNAL:0x2)."""
    return 0


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def crt_lseek(param_1: int, param_2: int, param_3: int,
              mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x4745dc..0x474675 (see docstring).

    param_1: fd; param_2: signed distance; param_3: seek method.
    Returns: the new file position, or 0xFFFFFFFF on error.
    """
    global _errno_cell, _dos_error_cell
    import pansym.native.__dosmaperr as _m1                 # native 0x4769a1 (other slice)
    import pansym.native.crt_fd_to_handle as _m2                 # native 0x4771be (other slice)
    crt_map_last_error = getattr(_m1, "FUN_004769a1",
                                 getattr(_m1, "FUN_004769a1".upper(), None))
    crt_fd_to_handle = getattr(_m2, "FUN_004771be",
                               getattr(_m2, "FUN_004771be".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_lseek needs `mem` for the "
                         "fd table")
    if param_1 < _fd_table_limit:
        slot_off = (param_1 & 0x1F) * 8
        entry = (_r32(mem, _FD_TABLE + (param_1 >> 5) * 4) + 4 + slot_off) \
            & 0xFFFFFFFF
        if (mem[entry] & 1) != 0:
            hFile = crt_fd_to_handle(param_1, mem)
            if hFile == 0xFFFFFFFF:
                _errno_cell = 9
                return 0xFFFFFFFF
            new_pos = SetFilePointer(hFile, _i32(param_2), 0, param_3)
            if new_pos == 0xFFFFFFFF:
                last_err = GetLastError()
            else:
                last_err = 0
            if last_err == 0:
                mem[entry] = mem[entry] & 0xFD
                return new_pos & 0xFFFFFFFF
            crt_map_last_error(last_err, mem)
            return 0xFFFFFFFF
    _dos_error_cell = 0
    _errno_cell = 9
    return 0xFFFFFFFF


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_004745dc = crt_lseek
