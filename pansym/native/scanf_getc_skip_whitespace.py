"""scanf_getc_skip_whitespace — whitespace-skipping reader (Pansym98.exe @ 0x475c92).

Native address range: 0x475c92 .. 0x475cb6 (exclusive end), 36 addresses,
5 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00475c92(int *param_1, undefined4
                   param_2)   [cdecl]
Frame:            PUSH ESI/EDI
Calls:            FUN_00475c61 (0x475c61, crt_stream_getc; clean),
                  FUN_004772c3 (0x4772c3, isspace probe; other slice)
Caller:           0x475205 (crt_scanf_engine)

What it does (literal):
  Whitespace-skipping reader: do { (*width_cell)++; ch = crt_stream_getc(
  stream); } while (isspace(ch)); returns the first non-space character.

Translation notes:
- param_1 is the width/count cell (a one-element list in this translation,
  matching the crt_scanf_engine convention); param_2 is the FILE native
  address.  `mem` optional trailing argument.
- crt_stream_getc (0x475c61) is polished clean and wired directly.
- FUN_004772c3 (0x4772c3, the mbctype isspace probe) is not yet polished:
  lazy raw import with the stem-attribute fallback, identical to the
  raw-module behaviour (single-argument native signature).


Moved from the flat ``port_sync/FUN_00475c92.py`` to
``pansym/native/scanf_getc_skip_whitespace.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00475c92.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Any, List, MutableMapping, Optional

from pansym.native.crt_stream_getc import crt_stream_getc       # native 0x475c61 (clean)


def scanf_getc_skip_whitespace(width_cell: List[int], stream: int,
                               mem: Optional[MutableMapping[int, int]] = None
                               ) -> int:
    """Mirror of 0x475c92..0x475cb5 (see docstring).

    width_cell: one-element list — native `int *param_1` (width/count cell).
    stream:     int (u32) — native `undefined4 param_2` (FILE address).
    Returns:    int (u32) — the first non-space character.
    """
    import pansym.native.crt_isspace as _m_isspace            # native 0x4772c3 (other slice)
    is_space = getattr(_m_isspace, "FUN_004772c3",
                       getattr(_m_isspace, "FUN_004772C3", None))

    while True:
        # 0x475c92-0x475cb5: INC dword [param_1] ; CALL crt_stream_getc ;
        #                    CALL isspace ; TEST EAX,EAX ; JNZ loop
        width_cell[0] = (width_cell[0] + 1) & 0xFFFFFFFF
        ch = crt_stream_getc(stream, mem)
        if is_space(ch) == 0:
            break
    return ch


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00475c92 = scanf_getc_skip_whitespace
