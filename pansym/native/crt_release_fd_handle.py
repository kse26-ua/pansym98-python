"""crt_release_fd_handle — detach an OS handle from an fd table slot
(Pansym98.exe @ 0x477144; counterpart of crt_set_fd_handle).

Native address range: 0x477144 .. 0x4771be (exclusive end), 122
addresses, 14 basic blocks (Ghidra 12.2).
Native signature:  undefined4 crt_release_fd_handle(uint param_1)
                   [cdecl]
Frame:            PUSH ESI/EDI
Globals touched:  the fd table at 0x26c8480 (limit DAT_026c8580),
                  DAT_0048a0bc (0x48a0bc, image 1), _DAT_00607734
                  (0x607734, errno), DAT_00607738 (0x607738, _doserrno)
Calls:            SetStdHandle via [0x47a114] (EXTERNAL:0x46)
Caller:           0x474d75 (crt_close)

Translation notes:
- fd teardown: for an open, wired fd (table byte +4 & 1, handle != -1)
  the std handles are reset via SetStdHandle(0, fd 0/1/2) when
  DAT_0048a0bc == 1 and the handle cell becomes -1; otherwise errno 9
  / DOS error 0 and -1.
- POLISH NOTE: function renamed crt_release_fd_handle; no behavioural
  change.


Moved from the flat ``port_sync/FUN_00477144.py`` to
``pansym/native/crt_release_fd_handle.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00477144.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

_FD_TABLE = 0x26C8480
_nhandle = 0               # @ 0x26c8580, DAT_026C8580
_crt_psh_flag = 1          # @ 0x48a0bc, DAT_0048A0BC (PE image value)
_errno = 0                 # @ 0x607734
_doserrno = 0              # @ 0x607738


def SetStdHandle(nStdHandle, hHandle):
    """UNRESOLVED EXTERNAL: KERNEL32!SetStdHandle ([0x47a114] IAT)."""
    return 1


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


def crt_release_fd_handle(param_1: int,
                          mem: Optional[MutableMapping[int, int]] = None
                          ) -> int:
    """Mirror of 0x477144..0x4771bd (see docstring).

    Returns 0 on success, 0xFFFFFFFF (errno 9) on failure.
    """
    global _errno, _doserrno
    if mem is None:
        raise ValueError("UNRESOLVED: crt_release_fd_handle needs `mem` "
                         "for the fd table")
    if param_1 < _nhandle:
        entry_off = (param_1 & 0x1F) * 8
        cell = (_r32(mem, _FD_TABLE + (param_1 >> 5) * 4) + entry_off) \
            & 0xFFFFFFFF
        if (mem[(cell + 4) & 0xFFFFFFFF] & 1) != 0 and \
                _i32(_r32(mem, cell)) != -1:
            if _crt_psh_flag == 1:
                if param_1 == 0:
                    nStdHandle = 0xFFFFFFF6          # STD_INPUT_HANDLE
                elif param_1 == 1:
                    nStdHandle = 0xFFFFFFF5          # STD_OUTPUT_HANDLE
                elif param_1 == 2:
                    nStdHandle = 0xFFFFFFF4          # STD_ERROR_HANDLE
                else:
                    nStdHandle = None
                if nStdHandle is not None:
                    SetStdHandle(nStdHandle, 0)
            _w32(mem, cell, 0xFFFFFFFF)
            return 0
    _doserrno = 0
    _errno = 9                                  # EBADF
    return 0xFFFFFFFF


FUN_00477144 = crt_release_fd_handle
