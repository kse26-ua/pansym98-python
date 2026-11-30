"""crt_chsize — polished from FUN_0047830d (Pansym98.exe @ 0x47830d).

Native address range: 0x47830d .. 0x478453 (exclusive end), 326
addresses, 34 basic blocks (Ghidra 12.2).
Native signature:  int FUN_0047830d(uint param_1, int param_2)
                   [cdecl]
Frame:            PUSH EBP; the alloca probe FUN_00471630(0x1000);
                  local_1004 [4060] @ EBP-0x1000; the param_2 slot is
                  reused for the lock result
Globals touched:  the fd table at 0x26c8480 (limit DAT_026c8580),
                  _DAT_00607734 (0x607734), DAT_00607738 (0x607738)
Calls:            FUN_004745dc (0x4745dc; this slice), FUN_004771be
                  (0x4771be, fd->handle; other slice), SetEndOfFile via
                  [0x47a040] (EXTERNAL:0x11), GetLastError via [0x47a004]
                  (EXTERNAL:0x2), FUN_00476940 (0x476940, memset; other
                  slice), FUN_00474676 (0x474676; this slice), FUN_004788e5
                  (0x4788e5, the file lock; other slice), FUN_00471630
                  (0x471630, _chkstk; other slice)
Caller:           0x476d7f

Translation notes:
- CRT chsize (file extension/truncation): validates the fd, saves the
  current position (crt_lseek(param_1, 0, 1)) and the end position
  ((..., 0, 2)); a negative delta seeks to the target and calls
  SetEndOfFile (errno 0xd on failure); a positive delta zero-fills via
  the 0x1000-byte local_1004 buffer under the crt_fd_lockop lock,
  writing min(0x1000, remaining) chunks through crt_lowlevel_write (the
  DOS-error-5 case maps errno 0xd), then unlocks and seeks back to the
  saved position.  Returns 0 / -1.
- local_1004 is a synthetic stack buffer at 0x1F001C00 (4096 bytes).
  `mem` optional trailing argument.
- POLISH NOTE: function renamed crt_chsize (MSVCRT _chsize shape).
  All callees now wired to their clean names: crt_lseek (0x4745dc),
  crt_lowlevel_write (0x474676), crt_fd_to_handle (0x4771be),
  crt_fd_lockop (0x4788e5, polished helper, this stream), crt_chkstk_probe
  (0x471630) and the clean bytearray-convention _memset (0x476940) bridged
  onto the flat image by _memset_mem.  No behavioural change.


Moved from the flat ``port_sync/FUN_0047830d.py`` to
``pansym/native/crt_chsize.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047830d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.crt_chkstk_probe import crt_chkstk_probe    # native 0x471630 (clean)
from pansym.native.crt_lseek import crt_lseek           # native 0x4745dc (clean)
from pansym.native.crt_lowlevel_write import crt_lowlevel_write  # native 0x474676 (clean)
from pansym.native.crt_fd_to_handle import crt_fd_to_handle    # native 0x4771be (clean)
from pansym.native.crt_fd_lockop import crt_fd_lockop       # native 0x4788e5 (clean helper)
from pansym.native.crt_memset import _memset                  # native 0x476940 (clean helper)

_FD_TABLE = 0x26C8480
_FD_COUNT = 0               # 0x26c8580, image-initial value
_crt_errno = 0              # 0x607734
_crt_doserrno = 0           # 0x607738

_L1004 = 0x1F001C00         # local_1004 (4096 bytes)


def SetEndOfFile(hFile: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!SetEndOfFile ([0x47a040] IAT)."""
    return 1


def GetLastError() -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!GetLastError ([0x47a004] IAT)."""
    return 0


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _memset_mem(addr: int, val: int, size: int,
                mem: MutableMapping[int, int]) -> None:
    """Bridge to the clean bytearray-convention _memset on the flat image."""
    _buf = bytearray(mem[(addr + _i) & 0xFFFFFFFF] for _i in range(size))
    _memset(_buf, val, size)
    for _i in range(size):
        mem[(addr + _i) & 0xFFFFFFFF] = _buf[_i]


def crt_chsize(param_1: int, param_2: int,
               mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x47830d..0x478452 (see docstring).

    param_1: int (u32) — native `uint param_1` (CRT file descriptor).
    param_2: int (i32) — native `int param_2` (target file size).
    Returns: int — 0 success, 0xFFFFFFFF (as u32; native -1) on failure.
    """
    global _crt_errno, _crt_doserrno
    if mem is None:
        raise ValueError("UNRESOLVED: crt_chsize needs `mem` for the "
                         "fd table")
    # 0x47830d-0x478318: the alloca probe
    crt_chkstk_probe(0x1000)
    iVar3 = 0
    if param_1 < _FD_COUNT and \
            (mem[(_r32(mem, _FD_TABLE + (param_1 >> 5) * 4)
                   + 4 + (param_1 & 0x1F) * 8) & 0xFFFFFFFF] & 1) != 0:
        iVar1 = crt_lseek(param_1, 0, 1, mem)
        if iVar1 != 0xFFFFFFFF:
            _saved_pos = iVar1 & 0xFFFFFFFF
            iVar1 = crt_lseek(param_1, 0, 2, mem)
            if iVar1 != 0xFFFFFFFF:
                param_2 = (param_2 - iVar1) & 0xFFFFFFFF
                if _i32(param_2) < 1:
                    if _i32(param_2) < 0:
                        crt_lseek(param_1, param_2, 0, mem)
                        hFile = crt_fd_to_handle(param_1)
                        BVar2 = SetEndOfFile(hFile)
                        iVar3 = (1 if BVar2 != 0 else 0) - 1
                        if iVar3 == -1:
                            _crt_errno = 0xD
                            _crt_doserrno = GetLastError()
                else:
                    _memset_mem(_L1004, 0, 0x1000, mem)
                    lock_saved = crt_fd_lockop(0x8000, param_1)
                    delta = _i32(param_2)
                    while True:
                        n = 0x1000 if delta >= 0x1000 else delta
                        iVar1 = crt_lowlevel_write(param_1, _L1004, n, mem)
                        if iVar1 == 0xFFFFFFFF:
                            if _crt_doserrno == 5:
                                _crt_errno = 0xD
                            iVar3 = -1
                            break
                        delta = delta - _i32(iVar1)
                        if delta <= 0:
                            break
                    crt_fd_lockop(lock_saved, param_1)
                crt_lseek(param_1, _saved_pos, 0, mem)
                return iVar3 & 0xFFFFFFFF
        return 0xFFFFFFFF
    _crt_errno = 9
    return 0xFFFFFFFF


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_0047830d = crt_chsize
