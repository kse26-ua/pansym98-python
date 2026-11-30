"""va_arg_qword — readable translation of Pansym98.exe code at 0x4728af
(va_arg cursor helper, qword).

Native address range: 0x4728af .. 0x4728bf (exclusive end), 16 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_004728af()  [unknown]; body signature:
                   undefined8 FUN_004728af(int *param_1)
Frame:             none (leaf)
Globals touched:   none
Calls:            -
Caller:           0x4720c3 (crt_printf_output_engine)

What it does (literal):
  *param_1 += 8 ; return the qword at (*param_1 - 8) in EDX:EAX.

Translation notes:
- param_1 is modelled as a mutable one-element list (cell) holding the
  cursor offset; `mem` is a bytes-like object (the va list home buffer).
- Modelled as returning the (EAX, EDX) register pair, same convention as
  the other CRT helpers (__allshl/__aulldiv).


Moved from the flat ``port_sync/FUN_004728af.py`` to
``pansym/native/va_arg_qword.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004728af.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Tuple

U32 = 0xFFFFFFFF


def va_arg_qword(cursor_cell: list, mem) -> Tuple[int, int]:
    """Mirror of 0x4728af..0x4728be — va_arg qword, returns (eax, edx)."""
    # 0x4728af-0x4728b3: MOV EAX,[ESP+4] ; ADD [EAX],8 ; MOV ECX,[EAX]
    cursor_cell[0] = (cursor_cell[0] + 8) & U32
    # 0x4728b5-0x4728ba: MOV EAX,[ECX-8] ; MOV EDX,[ECX-4] ; RET
    off = (cursor_cell[0] - 8) & U32
    eax = int.from_bytes(bytes(mem[off:off + 4]).ljust(4, b'\x00'),
                         'little')
    edx = int.from_bytes(bytes(mem[off + 4:off + 8]).ljust(4, b'\x00'),
                         'little')
    return eax, edx


# Backward-compatibility alias for raw-name importers.
FUN_004728af = va_arg_qword
