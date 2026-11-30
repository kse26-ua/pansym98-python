"""crt_environ_find — readable translation of Pansym98.exe code at
0x471a07 (environ table name lookup).

Native address range: 0x471a07 .. 0x471a5f (exclusive end), 88 addresses,
10 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00471a07(uchar *param_1, size_t param_2)
                   [cdecl]
Frame:            PUSH ESI/EDI
Globals touched:  environ_table @ 0x60775c (the environ table; image 0)
Calls:            __mbsnbicoll (0x47165f; clean helper)
Caller:           0x471880 (crt_putenv)

Semantics (literal, preserved from the raw translation):
  Environ name lookup: scans environ_table for an entry whose name
  matches param_1 over param_2 bytes (__mbsnbicoll == 0) followed by
  '=' or NUL; returns the index, or the negative insertion index
  (-(cursor - base >> 2)) at the terminator.
  Strings/table cells native in `mem` (optional trailing argument).

Translation notes:
- environ_table is a per-module cell (UNRESOLVED global-address model;
  must be kept in sync with the caller's table cell).


Moved from the flat ``port_sync/FUN_00471a07.py`` to
``pansym/native/crt_environ_find.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471a07.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

environ_table: int = 0       # 0x60775c


def _r32(mem, a: int) -> int:
    a &= U32
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & U32


def crt_environ_find(param_1: int, param_2: int, mem=None) -> int:
    """Mirror of 0x471a07..0x471a5e (see docstring).

    param_1: int — native uchar * name to find.
    param_2: int — name length in bytes (native size_t).
    Returns the table index, or the negated insertion index (u32).
    """
    from pansym.native.crt_mbsnbicoll import __mbsnbicoll    # native 0x47165f (clean helper)

    if mem is None:
        raise ValueError("UNRESOLVED: crt_environ_find needs `mem` for the "
                         "environ table")
    entry = _r32(mem, environ_table)
    cursor = environ_table & U32
    while True:
        if entry == 0:
            return (-(((cursor - environ_table) & U32) >> 2)) & U32
        cmp_result = __mbsnbicoll(param_1, entry, param_2, mem)
        if cmp_result == 0:
            c = mem[(_r32(mem, cursor) + param_2) & U32]
            if c == 0x3D or c == 0:
                break
        cursor = (cursor + 4) & U32
        entry = _r32(mem, cursor)
    return ((cursor - environ_table) & U32) >> 2


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00471a07 import FUN_00471a07').
FUN_00471a07 = crt_environ_find
