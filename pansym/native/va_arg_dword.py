"""va_arg_dword — readable translation of Pansym98.exe code at 0x4728a2
(va_arg cursor helper, dword).

Native address range: 0x4728a2 .. 0x4728af (exclusive end), 13 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_004728a2()  [unknown]; body signature:
                   undefined4 FUN_004728a2(int *param_1)
Frame:             none (leaf)
Globals touched:   none
Calls:            -
Caller:           0x4720c3 (crt_printf_output_engine)

What it does (literal):
  *param_1 += 4 ; return *(undefined4 *)(*param_1 - 4).

Translation notes:
- param_1 is modelled as a mutable one-element list (cell) holding the
  cursor offset; `mem` is a bytes-like object (the va list home buffer).


Moved from the flat ``port_sync/FUN_004728a2.py`` to
``pansym/native/va_arg_dword.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004728a2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF


def va_arg_dword(cursor_cell: list, mem) -> int:
    """Mirror of 0x4728a2..0x4728ae — va_arg dword."""
    # 0x4728a2-0x4728a6: MOV EAX,[ESP+4] ; ADD [EAX],4 ; MOV EAX,[EAX]
    cursor_cell[0] = (cursor_cell[0] + 4) & U32
    # 0x4728a8-0x4728ab: MOV EAX,[EAX-4] ; RET
    off = (cursor_cell[0] - 4) & U32
    try:
        return (mem[off] | (mem[(off + 1) & U32] << 8)
                | (mem[(off + 2) & U32] << 16)
                | (mem[(off + 3) & U32] << 24)) & U32
    except TypeError:
        return int.from_bytes(bytes(mem[off:off + 4]).ljust(4, b'\x00'),
                              'little')


# Backward-compatibility alias for raw-name importers.
FUN_004728a2 = va_arg_dword
