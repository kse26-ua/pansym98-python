"""crt_tolower — readable translation of Pansym98.exe code at 0x46fee2
(MSVCRT _tolower-style single-character lowercase mapper).

Native address range: 0x46fee2 .. 0x46ffad (exclusive end), 203 addresses,
20 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0046fee2(uint param_1)   [cdecl]
Frame:            PUSH EBP; PUSH ECX (local_8 @ [EBP-4]); PUSH EBX/ESI/EDI
Globals touched:  DAT_006078bc (0x6078bc, locale handle; image value 0 =
                  C locale), DAT_0048a630 (0x48a630, image value 1),
                  PTR_DAT_0048a424 (pointer cell at 0x48a424; image value
                  0x48a42e -> the 512-byte lead/trail table)
Calls:            FUN_0046e78e (0x46e78e, ctype probe; pending raw),
                  FUN_0047087f (0x47087f, LCMapStringA-style wrapper;
                  clean crt_lcmapstringA)
Callers:          0x471b3f, 0x46ec90 (__strcmpi), 0x45be20

Semantics (literal):
- Single-character lowercase mapper (tolower for the active locale);
  mirror of FUN_0046e0b8 with LCMAP_LOWERCASE (0x100 vs 0x200) and the
  C-locale fold 'A'..'Z' -> +0x20.  NOTE the call-site convention seen
  in __strcmpi: PUSH EAX; PUSH EBX; CALL — the callee reads ONE arg
  ([EBP+8] = EBX); the extra EAX dword stays on the stack as the
  leftover for a second call.  This module therefore takes a single
  argument.
- C locale: signed compares, < 0x41 -> identity, <= 0x5a -> +0x20.
  Other locales: characters < 0x100 must have mbctype bit 0x01 (table
  [c*2] & 1, or FUN_0046e78e(param_1, 1) when DAT_0048a630 > 1) to
  proceed; the char is widened and mapped by crt_lcmapstringA(locale,
  0x100, &buf, len, out, 3, 0, 1); 0 -> identity, 1 -> byte, else word.
- PSEUDOCODE BYTE ORDER (raw-byte verified at 0x46ff43..0x46ff70): the
  CONCAT rendering of the 2-byte branch gives {lo,hi}; the machine code
  writes byte0 = AL = (c >> 8) & 0xff, byte1 = BL = c & 0xff ({hi,lo}),
  same as FUN_0046e0b8 / FUN_0046e78e.  The branch polarity: bit CLEAR
  -> single byte {lo} / len 1 (JZ 0x46ff67); bit SET -> {hi,lo} / len 2
  (fall-through) — the conventional polarity (FUN_0046e0b8 is the
  inverted one).  The disassembly is authoritative for the byte order.
- The shared PUSH ESI (the trailing 1 argument) at 0x46ff70 is reached
  by BOTH branches (the set path jumps to it), keeping the cdecl stack
  balanced at 8 arguments / ADD ESP,0x20.

Wiring notes (this polish):
- FUN_0047087f wired to clean crt_lcmapstringA (raw alias at that
  module's bottom confirms the 8-arg call shape).
- FUN_0046e78e (ctype probe) is still pending raw — deferred import.


Moved from the flat ``port_sync/FUN_0046fee2.py`` to
``pansym/native/crt_tolower.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046fee2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_LOCALE_HANDLE = 0            # 0x6078bc, image-initial value (C locale)
_MBCTYPE_KIND = 1             # 0x48a630, PE image value
_MBCTYPE_PTR_CELL = 0x48A424  # pointer cell; image value 0x48a42e
_MBCTYPE_TABLE_ADDR = 0x48A42E

# Shared copy of the 512-byte lead/trail table at 0x48a42e (initial PE
# image bytes; see FUN_0046e0b8._MBCTYPE_IMG).
_MBCTYPE_IMG = bytes.fromhex(
    "2000200020002000200020002000200020002800280028002800280020002000"
    "2000200020002000200020002000200020002000200020002000200020002000"
    "4800100010001000100010001000100010001000100010001000100010001000"
    "8400840084008400840084008400840084008400100010001000100010001000"
    "1000810081008100810081008100010001000100010001000100010001000100"
    "0100010001000100010001000100010001000100010010001000100010001000"
    "1000820082008200820082008200020002000200020002000200020002000200"
    "0200020002000200020002000200020002000200020010001000100010002000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
)

_TABLES = {_MBCTYPE_TABLE_ADDR: _MBCTYPE_IMG}


def _i32(x):
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _table_byte(idx):
    tab = _TABLES.get(_MBCTYPE_TABLE_ADDR, b"")
    return tab[idx] if 0 <= idx < len(tab) else 0


def crt_tolower(param_1: int) -> int:
    """Mirror of 0x46fee2..0x46ffac (see docstring)."""
    from pansym.native.locale_ctype_probe import FUN_0046e78e      # native 0x46e78e (pending raw)

    ch = param_1 & 0xFFFFFFFF
    # 0x46fef4-0x46ff0d: C-locale ASCII fold (signed compares)
    if _LOCALE_HANDLE == 0:
        if _i32(param_1) < 0x41:
            return ch
        if _i32(param_1) > 0x5A:
            return ch
        return (param_1 + 0x20) & 0xFFFFFFFF
    from pansym.native.crt_lcmapstringA import crt_lcmapstringA  # native 0x47087f (clean)
    # 0x46ff0f-0x46ff3f: the mbctype bit-1 gate
    out_len = 1
    if _i32(param_1) < 0x100:
        if _i32(_MBCTYPE_KIND) <= 1:
            # direct table byte read (& 1)
            table_bit = (_table_byte((param_1 & 0xFFFFFFFF) * 2)
                         & 0xFF) & 1
        else:
            table_bit = FUN_0046e78e(param_1, 1)
        if table_bit == 0:
            return ch
    # 0x46ff43-0x46ff70: lead-byte test (raw-byte verified byte order)
    hi_byte = (_i32(ch) >> 8) & 0xFF
    wide_buf = bytearray(4)                   # the [EBP+8] slot reused
    if (_table_byte(hi_byte * 2 + 1) & 0x80) == 0:
        # JZ 0x46ff67: single byte {lo}, length 1
        wide_buf[1] = 0                       # AND byte [EBP+9],0
        wide_buf[0] = ch & 0xFF               # MOV byte [EBP+8],BL
        out_len = 1
    else:
        # fall-through: two bytes {hi, lo}, length 2
        wide_buf[2] = 0                       # AND byte [EBP+0xa],0
        wide_buf[0] = hi_byte & 0xFF          # MOV byte [EBP+8],AL
        wide_buf[1] = ch & 0xFF               # MOV byte [EBP+9],BL
        out_len = 2
    # 0x46ff70-0x46ff8b: crt_lcmapstringA(locale, 0x100, &buf, out_len,
    #                                 &local_8, 3, 0, 1); ADD ESP,0x20
    mapped_cell = [0]                         # native [EBP-4] out cell
    mapped_len = crt_lcmapstringA(_LOCALE_HANDLE, 0x100, wide_buf, out_len,
                                  mapped_cell, 3, 0, 1)
    # 0x46ff8d-0x46ffa4: TEST EAX,EAX; JZ -> identity; CMP 1; word/byte
    if mapped_len == 0:
        return ch
    if mapped_len == 1:
        return mapped_cell[0] & 0xFF          # MOVZX EAX, byte [EBP-4]
    return mapped_cell[0] & 0xFFFF            # word at [EBP-4]


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046fee2 import FUN_0046fee2' — clean consumers
# FUN_00471b3f / __strcmpi).
FUN_0046fee2 = crt_tolower
