"""format_cursor_backscan (FUN_00453df0) — FORRTL format-buffer backward
whitespace scanner: steps a by-value char* cursor backwards over ' ' and
'\\t' bytes, returning the decremented cursor (native EAX).

Native address range: 0x453df0 .. 0x453e06 (exclusive end), 22 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00453df0(int param_1)   [cdecl]
Globals touched:   none.
Calls:             none.
Callers:           0x4533a0 (format_token_dispatch), 0x453f10
                   (format_skip_whitespace_refill).

Translation notes:
- Backward whitespace scanner: decrements the local cursor while the byte
  before it is ' ' (inner do/while) and repeats while that byte is '\\t'
  (outer do/while).  param_1 is a by-value char* cursor, so the decrements
  are local; the final cursor is RETURNED in EAX (the native RET carries
  the decremented pointer — used by format_token_dispatch as
  `pcVar7 = format_cursor_backscan(cb[0x2c])` and by
  format_skip_whitespace_refill).  Modelled with ("PTR", buf, off) cursors
  and _byte_at reads.  The caller guarantees a non-whitespace terminator,
  so the loops terminate.


Moved from the flat ``port_sync/FUN_00453df0.py`` to
``pansym/runtime/forrtl/format_cursor_backscan.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00453df0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _buf_off(p):
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1], p[2]
    if isinstance(p, (bytearray, bytes)):
        return p, 0
    raise TypeError(f"UNRESOLVED pointer model: {p!r}")


def _ptr_add(p, n: int):
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    if isinstance(p, int):
        return _i32(p + n)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _byte_at(p) -> int:
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1][p[2]]
    if isinstance(p, (bytearray, bytes)):
        return p[0]
    raise TypeError(f"UNRESOLVED byte read on: {p!r}")


def format_cursor_backscan(cursor):
    """Mirror of 0x453df0..0x453e05.  cursor: char* (passed by value)."""
    while True:
        while True:
            prev = _ptr_add(cursor, -1)
            cursor = _ptr_add(cursor, -1)
            if _byte_at(prev) != 0x20:  # native ' '
                break
        if _byte_at(prev) != 0x09:  # native '\t'
            break
    return cursor  # native EAX: the decremented cursor


# Backward-compat alias: earlier polished modules import the raw name.
FUN_00453df0 = format_cursor_backscan
