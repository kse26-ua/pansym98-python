"""crt_lowlevel_read — polished from FUN_00478453 (Pansym98.exe @ 0x478453).

Native address range: 0x478453 .. 0x478649 (exclusive end), 502
addresses, 53 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00478453(uint param_1, char *param_2, char
                   *param_3)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0xc; locals: local_10 @ [EBP-0xc]
                  (the ReadFile count), local_c @ -8 (the total),
                  local_5 @ -1 (the 1-byte CR probe)
Globals touched:  the fd table at 0x26c8480 (limit DAT_026c8580),
                  _DAT_00607734 (0x607734), DAT_00607738 (0x607738)
Calls:            ReadFile via [0x47a084] (EXTERNAL:0x22),
                  GetLastError via [0x47a004] (EXTERNAL:0x2),
                  FUN_004769a1 (0x4769a1, error mapper; other slice),
                  FUN_004745dc (0x4745dc; this slice)
Callers:          0x476d7f, 0x47730f

Translation notes:
- CRT low-level read: validates the fd, the write-mode/NULL-buffer
  early 0, and the pending-CR delivery (table byte +5 != 0x0a when
  0x48 set: the buffered CR is delivered first and the byte reset to
  10).  ReadFile into the buffer, then the text-mode (byte +4 & 0x80)
  CR/LF/0x1a translation in place: 0x1a sets 0x02 (EOF) unless 0x40;
  CR-LF pairs collapse to LF; a CR at the buffer end probes one more
  byte (pushing back via crt_lseek(param_1, -1, 1) when it is not
  an LF and nothing was consumed; storing it in the table byte +5 for
  the 0x48 pipe/device case).  DOS errors 5 -> errno 9/5, 0x6d -> 0,
  else __dosmaperr + -1.
- param_2 is the buffer native address; `mem` optional trailing arg.
- POLISH NOTE: function renamed crt_lowlevel_read (MSVCRT _read shape);
  callees wired to their clean names: crt_lseek (0x4745dc) and
  __dosmaperr (0x4769a1).  No behavioural change.


Moved from the flat ``port_sync/FUN_00478453.py`` to
``pansym/native/crt_lowlevel_read.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478453.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.crt_lseek import crt_lseek    # native 0x4745dc (clean)
from pansym.native.__dosmaperr import __dosmaperr  # native 0x4769a1 (clean)

_FD_TABLE = 0x26C8480
_FD_COUNT = 0               # 0x26c8580, image-initial value
_crt_errno = 0              # 0x607734
_crt_doserrno = 0           # 0x607738

_L5 = 0x1F001D00            # local_5, the 1-byte CR probe


def ReadFile(hFile: int, buf_addr: int, n: int, read_cell, overlapped: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!ReadFile ([0x47a084] IAT)."""
    read_cell[0] = n & 0xFFFFFFFF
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


def crt_lowlevel_read(param_1: int, param_2: int, param_3: int,
                      mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x478453..0x478648 (see docstring).

    param_1: int (u32) — native `uint param_1` (CRT file descriptor).
    param_2: int (u32) — native `char *param_2` (buffer native address).
    param_3: int (u32) — native `char *param_3` (byte count; 0 means the
             native NULL/0-count early-out path is not taken — the raw
             translation uses it as the count directly).
    Returns: int (u32) — bytes read, 0, or 0xFFFFFFFF on error.
    """
    global _crt_errno, _crt_doserrno
    if mem is None:
        raise ValueError("UNRESOLVED: crt_lowlevel_read needs `mem` for the "
                         "fd table / buffer")
    param_1 = param_1 & 0xFFFFFFFF
    param_2 = param_2 & 0xFFFFFFFF
    if param_1 < _FD_COUNT:
        tbl = _r32(mem, _FD_TABLE + (param_1 >> 5) * 4)
        iVar7 = (param_1 & 0x1F) * 8
        entry = (tbl + iVar7) & 0xFFFFFFFF
        bVar4 = mem[(entry + 4) & 0xFFFFFFFF]
        if (bVar4 & 1) != 0:
            local_c = 0
            if param_3 == 0 or (bVar4 & 2) != 0:
                return 0
            pcVar8 = param_2
            if (bVar4 & 0x48) != 0:
                cVar3 = mem[(entry + 5) & 0xFFFFFFFF]
                if cVar3 != 0x0A:
                    param_3 = (param_3 - 1) & 0xFFFFFFFF
                    mem[param_2] = cVar3
                    pcVar8 = (param_2 + 1) & 0xFFFFFFFF
                    local_c = 1
                    mem[(entry + 5) & 0xFFFFFFFF] = 10
            read_cell = [0]
            BVar5 = ReadFile(_r32(mem, entry), pcVar8, param_3,
                             read_cell, 0)
            local_10 = read_cell[0]
            if BVar5 == 0:
                DVar6 = GetLastError()
                if DVar6 == 5:
                    _crt_errno = 9
                    _crt_doserrno = 5
                    return 0xFFFFFFFF
                if DVar6 == 0x6D:
                    return 0
                __dosmaperr(DVar6)
                return 0xFFFFFFFF
            local_c = (local_c + local_10) & 0xFFFFFFFF
            bVar4 = mem[(entry + 4) & 0xFFFFFFFF]
            if (bVar4 & 0x80) != 0:
                if local_10 == 0 or mem[param_2] != 0x0A:
                    bVar4 &= 0xFB
                else:
                    bVar4 |= 4
                mem[(entry + 4) & 0xFFFFFFFF] = bVar4
                param_3 = param_2
                local_c = (param_2 + local_c) & 0xFFFFFFFF
                pcVar8 = param_2
                while param_2 < local_c:
                    cVar3 = mem[param_3]
                    if cVar3 == 0x1A:
                        bVar4 = mem[(entry + 4) & 0xFFFFFFFF]
                        if (bVar4 & 0x40) == 0:
                            mem[(entry + 4) & 0xFFFFFFFF] = bVar4 | 2
                        break
                    if cVar3 == 0x0D:
                        if param_3 < ((local_c - 1) & 0xFFFFFFFF):
                            if mem[(param_3 + 1) & 0xFFFFFFFF] == 0x0A:
                                param_3 = (param_3 + 2) & 0xFFFFFFFF
                                mem[pcVar8] = 0x0A
                                pcVar8 = (pcVar8 + 1) & 0xFFFFFFFF
                                continue
                            mem[pcVar8] = 0x0D
                            pcVar8 = (pcVar8 + 1) & 0xFFFFFFFF
                            param_3 = (param_3 + 1) & 0xFFFFFFFF
                        else:
                            param_3 = (param_3 + 1) & 0xFFFFFFFF
                            rc = [0]
                            BVar5 = ReadFile(_r32(mem, entry), _L5, 1,
                                             rc, 0)
                            local_10 = rc[0]
                            if (BVar5 == 0 and GetLastError() != 0) \
                                    or local_10 == 0:
                                mem[pcVar8] = 0x0D
                                pcVar8 = (pcVar8 + 1) & 0xFFFFFFFF
                            elif (mem[(entry + 4) & 0xFFFFFFFF]
                                  & 0x48) == 0:
                                if pcVar8 == param_2 and mem[_L5] == 0x0A:
                                    mem[pcVar8] = 0x0A
                                    pcVar8 = (pcVar8 + 1) & 0xFFFFFFFF
                                else:
                                    crt_lseek(param_1, 0xFFFFFFFF, 1, mem)
                                    if mem[_L5] != 0x0A:
                                        mem[pcVar8] = 0x0D
                                        pcVar8 = (pcVar8 + 1) & 0xFFFFFFFF
                            else:
                                if mem[_L5] == 0x0A:
                                    mem[pcVar8] = 0x0A
                                    pcVar8 = (pcVar8 + 1) & 0xFFFFFFFF
                                else:
                                    mem[pcVar8] = 0x0D
                                    pcVar8 = (pcVar8 + 1) & 0xFFFFFFFF
                                    mem[(entry + 5) & 0xFFFFFFFF] = \
                                        mem[_L5]
                    else:
                        mem[pcVar8] = cVar3
                        pcVar8 = (pcVar8 + 1) & 0xFFFFFFFF
                        param_3 = (param_3 + 1) & 0xFFFFFFFF
                local_c = (pcVar8 - param_2) & 0xFFFFFFFF
            return _i32(local_c) & 0xFFFFFFFF
    _crt_doserrno = 0
    _crt_errno = 9
    return 0xFFFFFFFF


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_00478453 = crt_lowlevel_read
