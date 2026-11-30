"""va_arg_word — readable translation of Pansym98.exe code at 0x4728bf
(va_arg cursor helper, word).

Native address range: 0x4728bf .. 0x4728cd (exclusive end), 14 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_004728bf()  [unknown]; body signature:
                   undefined4 FUN_004728bf(int *param_1)
Frame:             none (leaf)
Globals touched:   none
Calls:            -
Caller:           0x4720c3 (crt_printf_output_engine)

What it does (literal):
  *param_1 += 4 ; AX = *(word *)(*param_1 - 4).  The native EAX keeps the
  cursor's upper half (EAX = full cursor, only AX reloaded) — the
  pseudocode renders this as CONCAT22((short)(*param_1 >> 0x10), word).

Translation notes:
- param_1 is modelled as a mutable one-element list (cell) holding the
  cursor offset; `mem` is a bytes-like object (the va list home buffer).
- Returns (word, hi16): the loaded word and the cursor's upper half,
  matching the native EAX layout.


Moved from the flat ``port_sync/FUN_004728bf.py`` to
``pansym/native/va_arg_word.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004728bf.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Tuple

U32 = 0xFFFFFFFF


def va_arg_word(cursor_cell: list, mem) -> Tuple[int, int]:
    """Mirror of 0x4728bf..0x4728cc — va_arg word.

    Returns (word, hi16) per the native EAX = (cursor & 0xFFFF0000)|word.
    """
    # 0x4728bf-0x4728c3: MOV EAX,[ESP+4] ; ADD [EAX],4 ; MOV EAX,[EAX]
    cursor_cell[0] = (cursor_cell[0] + 4) & U32
    # 0x4728c5-0x4728c7: MOV AX,word [EAX-4] ; RET
    off = (cursor_cell[0] - 4) & U32
    word = int.from_bytes(bytes(mem[off:off + 2]).ljust(2, b'\x00'),
                          'little')
    hi16 = (cursor_cell[0] >> 16) & 0xFFFF
    return word, hi16


# Backward-compatibility alias for raw-name importers.
FUN_004728bf = va_arg_word
