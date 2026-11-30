"""crt_close — CRT low-level file-descriptor close
(Pansym98.exe @ 0x474d75; MSVCRT _close shape).

Native address range: 0x474d75 .. 0x474e28 (exclusive end), 179 addresses,
23 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00474d75(uint param_1)   [cdecl]
Frame:            PUSH EBP; PUSH EBX/ESI/EDI
Globals touched:  the fd table at 0x26c8480 (limit DAT_026c8580),
                  _DAT_00607734 (0x607734, errno), DAT_00607738 (0x607738)
Calls:            CloseHandle via IAT (EXTERNAL:0x14), GetLastError via
                  IAT (EXTERNAL:0x2), FUN_004771be (0x4771be, fd->handle;
                  other slice), FUN_004769a1 (0x4769a1, error mapper;
                  other slice), FUN_00477144 (0x477144, fd cleanup;
                  other slice)
Callers:          0x476d7f, 0x46fd39

What it does (literal):
  CRT close: fd bounds + open-bit checks (errno 9 otherwise), the
  std-handle aliasing guard (fds 1 and 2 sharing one handle skip the
  CloseHandle), the handle close + error capture, the fd cleanup via
  FUN_00477144, the table byte cleared, and the error mapping.  Returns
  0 or 0xffffffff.

Translation notes:
- FUN_004769a1 / FUN_00477144 / FUN_004771be are not yet polished; the
  lazy raw getattr wiring of the literal translation is kept.


Moved from the flat ``port_sync/FUN_00474d75.py`` to
``pansym/native/crt_close.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474d75.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

_FD_TABLE = 0x26C8480      # the fd table (in `mem`)
_fd_table_limit = 0        # @ 0x26c8580, DAT_026c8580 (image-initial value)
_errno = 0                 # @ 0x607734, _DAT_00607734
_oserror = 0               # @ 0x607738, DAT_00607738


def CloseHandle(hObject: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!CloseHandle ([IAT] EXTERNAL:0x14)."""
    return 1


def GetLastError() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetLastError ([IAT] EXTERNAL:0x2)."""
    return 0


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def crt_close(fd: int, mem: Optional[MutableMapping[int, int]] = None
              ) -> int:
    """Mirror of 0x474d75..0x474e27 (see docstring).

    fd: int (u32) — native uint param_1 (file descriptor).
    Returns: int — 0 on success, 0xffffffff on error (errno set).
    """
    global _errno, _oserror
    import pansym.native.__dosmaperr as _m_errmap              # native 0x4769a1 (other slice)
    import pansym.native.crt_release_fd_handle as _m_fdclean             # native 0x477144 (other slice)
    import pansym.native.crt_fd_to_handle as _m_fdhandle            # native 0x4771be (other slice)
    map_os_error = getattr(_m_errmap, "FUN_004769a1",
                           getattr(_m_errmap, "FUN_004769A1", None))
    free_fd_slot = getattr(_m_fdclean, "FUN_00477144",
                           getattr(_m_fdclean, "FUN_00477144".upper(), None))
    fd_to_handle = getattr(_m_fdhandle, "FUN_004771be",
                           getattr(_m_fdhandle, "FUN_004771be".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_close needs `mem` for the fd table")
    # 0x474d7f-0x474d8b: bounds check against the fd-table limit
    if _fd_table_limit <= fd:
        _oserror = 0
        _errno = 9
        return 0xFFFFFFFF
    # 0x474d99-0x474dbb: entry = fd_table[fd >> 5] + 4 + (fd & 0x1f) * 8
    slot_off = (fd & 0x1F) * 8
    entry = (_r32(mem, _FD_TABLE + (fd >> 5) * 4) + 4 + slot_off) \
        & 0xFFFFFFFF
    # 0x474dc2-0x474dcf: TEST byte [entry],1 — the FOPEN bit
    if (mem[entry] & 1) == 0:
        _errno = 9
        _oserror = 0
        return 0xFFFFFFFF
    handle = fd_to_handle(fd, mem)
    if handle != -1:
        # 0x474de4-0x474e04: fds 1 and 2 alias the same console handle:
        # CloseHandle only when their handles differ
        if fd == 1 or fd == 2:
            handle_2 = fd_to_handle(2, mem)
            handle_1 = fd_to_handle(1, mem)
            if handle_1 == handle_2:
                close_error = 0                     # LAB_00474dee
            else:
                hObject = fd_to_handle(fd, mem)
                closed = CloseHandle(hObject)
                if closed == 0:
                    close_error = GetLastError()
                else:
                    close_error = 0
        else:
            hObject = fd_to_handle(fd, mem)
            closed = CloseHandle(hObject)
            if closed == 0:
                close_error = GetLastError()
            else:
                close_error = 0
    else:
        close_error = 0
    # 0x474e04-0x474e16: fd cleanup, then the table byte is cleared
    free_fd_slot(fd, mem)
    mem[entry] = 0
    if close_error == 0:
        return 0
    map_os_error(close_error, mem)
    return 0xFFFFFFFF


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00474d75 = crt_close
