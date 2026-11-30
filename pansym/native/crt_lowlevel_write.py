"""crt_lowlevel_write — CRT low-level fd write
(Pansym98.exe @ 0x474676; MSVCRT write shape).

Native address range: 0x474676 .. 0x474823 (exclusive end), 429 addresses,
39 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00474676(DWORD param_1, char *param_2, DWORD
                   param_3)   [cdecl]
Frame:            PUSH EBP; PUSH EBX/ESI/EDI; locals: local_418 [1028]
                  @ EBP-0x418, local_14/-0x14, local_10/-0x10,
                  local_c/-0xc, local_8/-8
Globals touched:  the fd table at 0x26c8480 (limit DAT_026c8580),
                  _DAT_00607734 (0x607734), DAT_00607738 (0x607738)
Calls:            WriteFile via IAT (EXTERNAL:0x12), GetLastError via
                  IAT (EXTERNAL:0x2), FUN_004769a1 (0x4769a1, error
                  mapper; other slice), FUN_004745dc (0x4745dc, crt_lseek)
Callers:          0x47439a, 0x46f886, 0x47830d

Translation notes:
- CRT low-level write: validates the fd, appends mode repositions
  (FUN_004745dc(param_1,0,2) when the table byte has 0x20).  Text mode
  (table byte +1 without 0x80) writes the buffer verbatim; otherwise
  the CRLF-expansion loop fills local_418 in 0x400-byte chunks (adding
  CR before LF and counting them in local_14).  Partial/error results
  exit via LAB_0047476f (return local_c - local_14 on bytes written,
  errno 9/5 mapping, else FUN_004769a1 + -1).  A full write of a
  buffer starting with 0x1a in a 0x40-flagged stream returns 0.
- param_2 is the buffer native address; local_418 is a synthetic stack
  buffer at 0x1F001400 (1028 bytes).  `mem` optional trailing arg.
- POLISH NOTE: function renamed crt_lowlevel_write; FUN_004769a1 stays
  a deferred raw import; crt_lseek wired to its clean name (same
  module, raw alias kept); no behavioural change.


Moved from the flat ``port_sync/FUN_00474676.py`` to
``pansym/native/crt_lowlevel_write.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474676.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import List, MutableMapping, Optional

from pansym.native.crt_lseek import crt_lseek               # native 0x4745dc

_fd_table_limit = 0          # @ 0x26c8580, _DAT_026C8580 (image-initial)
_FD_TABLE = 0x26C8480        # dword pointer cells (&DAT_026c8480)[fd >> 5]
_errno_cell = 0              # @ 0x607734, _DAT_00607734
_dos_error_cell = 0          # @ 0x607738, DAT_00607738

_L418 = 0x1F001400           # local_418 (1028 bytes)


def WriteFile(hFile: int, buf_addr: int, n: int,
              written_cell: List[int], overlapped: int) -> int:
    """UNRESOLVED EXTERNAL: KERNEL32!WriteFile ([IAT] EXTERNAL:0x12)."""
    written_cell[0] = n & 0xFFFFFFFF
    return 1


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


def crt_lowlevel_write(param_1: int, param_2: int, param_3: int,
                       mem: Optional[MutableMapping[int, int]] = None
                       ) -> int:
    """Mirror of 0x474676..0x474822 (see docstring).

    param_1: fd; param_2: buffer native address; param_3: byte count.
    Returns: bytes written, 0, or 0xFFFFFFFF on error.
    """
    global _errno_cell, _dos_error_cell
    import pansym.native.__dosmaperr as _m1                 # native 0x4769a1 (other slice)
    crt_map_last_error = getattr(_m1, "FUN_004769a1",
                                 getattr(_m1, "FUN_004769a1".upper(), None))

    if mem is None:
        raise ValueError("UNRESOLVED: crt_lowlevel_write needs `mem` for "
                         "the fd table / buffer")
    param_1 = param_1 & 0xFFFFFFFF
    param_2 = param_2 & 0xFFFFFFFF
    param_3 = param_3 & 0xFFFFFFFF
    if param_1 < _fd_table_limit:
        tbl = _r32(mem, _FD_TABLE + (param_1 >> 5) * 4)
        slot_off = (param_1 & 0x1F) * 8
        flag_byte = mem[(tbl + 4 + slot_off) & 0xFFFFFFFF]
        if (flag_byte & 1) != 0:
            written_total = 0                   # local_c
            cr_count = 0                        # local_14
            if param_3 == 0:
                return 0
            if (flag_byte & 0x20) != 0:
                crt_lseek(param_1, 0, 2, mem)
            handle = _r32(mem, (tbl + slot_off) & 0xFFFFFFFF)
            if (mem[(tbl + slot_off + 1) & 0xFFFFFFFF] & 0x80) == 0:
                # binary: single WriteFile
                written = [0]
                ok = WriteFile(handle, param_2, param_3, written, 0)
                if ok == 0:
                    last_err = GetLastError()
                else:
                    last_err = 0
                    written_total = written[0]
                # LAB_0047476f:
                if written_total != 0:
                    return (written_total - cr_count) & 0xFFFFFFFF
                if last_err != 0:
                    if last_err == 5:
                        _errno_cell = 9
                        _dos_error_cell = 5
                        return 0xFFFFFFFF
                    crt_map_last_error(last_err, mem)
                    return 0xFFFFFFFF
            else:
                # text: CRLF-expansion in 0x400-byte chunks
                cursor = param_2                # local_8
                last_err = 0
                if param_3 != 0:
                    while True:
                        chunk_end = _L418
                        while True:
                            if param_3 <= ((cursor - param_2)
                                           & 0xFFFFFFFF):
                                break
                            next_cursor = (cursor + 1) & 0xFFFFFFFF
                            c = mem[cursor & 0xFFFFFFFF]
                            cursor = next_cursor
                            if c == 0x0A:
                                cr_count = (cr_count + 1) & 0xFFFFFFFF
                                mem[chunk_end & 0xFFFFFFFF] = 0x0D
                                chunk_end = (chunk_end + 1) & 0xFFFFFFFF
                            mem[chunk_end & 0xFFFFFFFF] = c
                            chunk_end = (chunk_end + 1) & 0xFFFFFFFF
                            if (chunk_end - _L418) >= 0x400:
                                break
                        written = [0]
                        ok = WriteFile(handle, _L418,
                                       (chunk_end - _L418) & 0xFFFFFFFF,
                                       written, 0)
                        if ok == 0:
                            last_err = GetLastError()
                            # goto LAB_0047476f
                            if written_total != 0:
                                return (written_total - cr_count) & 0xFFFFFFFF
                            if last_err != 0:
                                if last_err == 5:
                                    _errno_cell = 9
                                    _dos_error_cell = 5
                                    return 0xFFFFFFFF
                                crt_map_last_error(last_err, mem)
                                return 0xFFFFFFFF
                            break
                        written_total = (written_total + written[0]) \
                            & 0xFFFFFFFF
                        if _i32(written[0]) < _i32((chunk_end - _L418)
                                                   & 0xFFFFFFFF) or \
                                param_3 <= ((cursor - param_2)
                                            & 0xFFFFFFFF):
                            # goto LAB_0047476f
                            if written_total != 0:
                                return (written_total - cr_count) & 0xFFFFFFFF
                            if last_err != 0:
                                if last_err == 5:
                                    _errno_cell = 9
                                    _dos_error_cell = 5
                                    return 0xFFFFFFFF
                                crt_map_last_error(last_err, mem)
                                return 0xFFFFFFFF
                            break
            # fall-through after a clean binary/text completion with no
            # error and nothing written: the 0x1a / EOF handling
            if (mem[(tbl + 4 + slot_off) & 0xFFFFFFFF] & 0x40) == 0 or \
                    mem[param_2] != 0x1A:
                _errno_cell = 0x1C
                _dos_error_cell = 0
                return 0xFFFFFFFF
            return 0
    _dos_error_cell = 0
    _errno_cell = 9
    return 0xFFFFFFFF


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00474676 = crt_lowlevel_write
