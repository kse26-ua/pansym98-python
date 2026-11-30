"""crt_mbsnbcpy — MBCS-aware byte-count string copy
(Pansym98.exe @ 0x474c6d; MSVCRT _mbsnbcpy shape).

Native address range: 0x474c6d .. 0x474cf7 (exclusive end), 138 addresses,
18 basic blocks (Ghidra 12.2).
Native signature:  byte *FUN_00474c6d(byte *param_1, byte *param_2,
                   size_t param_3)   [cdecl]
Frame:            PUSH EBP; PUSH EDI/ESI
Globals touched:  DAT_026c822c (0x26c822c, the MBCS-enabled flag;
                  image 0 — read live from the crt_setmbcp module, which
                  owns that global), the class table at 0x26c8340 (read
                  as [0x26c8341 + c] & 4)
Calls:            _strncpy (0x46e330; clean helper) when MBCS is off
Caller:           0x46fb6c

What it does (literal):
  MBCS-aware strncpy: with the MBCS flag at 0x26c822c == 0 it is a plain
  _strncpy forward.  Otherwise it copies at most param_3 bytes, never
  splitting a lead/trail pair (class bit 0x4 set => the byte begins a
  2-byte character and consumes 2 of the count), NUL-padding the tail of
  the buffer.  Returns param_1 (the destination).

Translation notes:
- Addresses native in `mem` (optional trailing arg).
- The plain-copy path bridges to the clean bytearray-convention
  _strncpy helper: the source is read only up to and including its first
  NUL (exactly what the native code reads), the copy runs on scratch
  buffers, and the result is written back — observable memory content is
  identical on every path.


Moved from the flat ``port_sync/FUN_00474c6d.py`` to
``pansym/native/crt_mbsnbcpy.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474c6d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

import pansym.native.crt_setmbcp as _m_setmbcp
from pansym.native.strncpy import _strncpy                     # native 0x46e330

_CLASS_TABLE = 0x26C8340   # read as [0x26c8341 + c] & 4 (in `mem`)


def _plain_strncpy(dst: int, src: int, count: int,
                   mem: MutableMapping[int, int]) -> int:
    """The MBCS-off forward path: plain CRT strncpy on the flat image."""
    _src = bytearray()
    for _i in range(count):
        _b = mem[(src + _i) & 0xFFFFFFFF]
        _src.append(_b)
        if _b == 0:
            break
    _dst = bytearray(count)
    _strncpy(_dst, _src, count)
    for _i in range(count):
        mem[(dst + _i) & 0xFFFFFFFF] = _dst[_i]
    return dst & 0xFFFFFFFF


def crt_mbsnbcpy(dest: int, src: int, count: int,
                 mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x474c6d..0x474cf6 (see docstring).

    dest: int (u32) — native byte *param_1 (destination buffer).
    src:  int (u32) — native byte *param_2 (source string).
    count: int (u32) — native size_t param_3 (max bytes copied).
    Returns: int (u32) — dest.
    """
    if mem is None:
        raise ValueError("UNRESOLVED: crt_mbsnbcpy needs `mem` for the "
                         "strings and the class table")
    dest = dest & 0xFFFFFFFF
    src = src & 0xFFFFFFFF
    count = count & 0xFFFFFFFF
    # 0x474c80-0x474c8a: CMP dword [0x26c822c],0; JNZ 0x474c92 — the
    # MBCS-enabled flag is owned (and updated) by the crt_setmbcp module.
    if _m_setmbcp.mbcs_enabled == 0:
        # 0x474c8c-0x474c90: PUSH args; CALL 0x46e330 — plain forward
        return _plain_strncpy(dest, src, count, mem) & 0xFFFFFFFF
    remaining = 0
    fill_cursor = dest
    if count != 0:
        dst_cursor = dest
        while True:
            # 0x474c92..: read the source byte and its class-table byte
            byte_in = mem[src & 0xFFFFFFFF]
            remaining = (count - 1) & 0xFFFFFFFF
            class_bits = mem[(_CLASS_TABLE + 1 + byte_in) & 0xFFFFFFFF]
            mem[dst_cursor & 0xFFFFFFFF] = byte_in
            if (class_bits & 4) == 0:
                # single-byte character: store and advance by 1
                fill_cursor = (dst_cursor + 1) & 0xFFFFFFFF
                src = (src + 1) & 0xFFFFFFFF
                if byte_in == 0:
                    break
            else:
                # lead byte of a 2-byte character: consumes 2 of count
                fill_cursor = (dst_cursor + 1) & 0xFFFFFFFF
                if remaining == 0:
                    mem[dst_cursor & 0xFFFFFFFF] = 0
                    break
                byte_in = mem[(src + 1) & 0xFFFFFFFF]
                remaining = (count - 2) & 0xFFFFFFFF
                mem[fill_cursor & 0xFFFFFFFF] = byte_in
                fill_cursor = (dst_cursor + 2) & 0xFFFFFFFF
                src = (src + 2) & 0xFFFFFFFF
                if byte_in == 0:
                    mem[dst_cursor & 0xFFFFFFFF] = 0
                    break
            count = remaining
            dst_cursor = fill_cursor
            if remaining == 0:
                remaining = 0
                break
    # LAB_00474cd6: NUL-fill the remainder of the buffer
    if remaining != 0:
        for _ in range(remaining >> 2):
            mem[fill_cursor & 0xFFFFFFFF] = 0
            mem[(fill_cursor + 1) & 0xFFFFFFFF] = 0
            mem[(fill_cursor + 2) & 0xFFFFFFFF] = 0
            mem[(fill_cursor + 3) & 0xFFFFFFFF] = 0
            fill_cursor = (fill_cursor + 4) & 0xFFFFFFFF
        for _ in range(remaining & 3):
            mem[fill_cursor & 0xFFFFFFFF] = 0
            fill_cursor = (fill_cursor + 1) & 0xFFFFFFFF
    return dest


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00474c6d = crt_mbsnbcpy
