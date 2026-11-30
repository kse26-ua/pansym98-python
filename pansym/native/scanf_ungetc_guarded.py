"""scanf_ungetc_guarded — guarded stream ungetc (Pansym98.exe @ 0x475c7b).

Native address range: 0x475c7b .. 0x475c92 (exclusive end), 23 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00475c7b(int param_1, undefined4 param_2)
                   [cdecl]
Frame:            none
Calls:            FUN_004773e8 (0x4773e8, the unget engine; other slice)
Caller:           0x475205 (crt_scanf_engine)

What it does (literal):
  Guarded unget: ignores the EOF sentinel (-1 / 0xFFFFFFFF); otherwise
  hands (ch, stream) to the unget engine FUN_004773e8.

Translation notes:
- param_1 is the character cell value (0xFFFFFFFF == EOF == "nothing to
  unget"); param_2 is the FILE native address.  `mem` optional trailing
  argument, forwarded verbatim.
- FUN_004773e8 (0x4773e8) is not yet polished: lazy raw import with the
  stem-attribute fallback, identical to the raw-module behaviour.


Moved from the flat ``port_sync/FUN_00475c7b.py`` to
``pansym/native/scanf_ungetc_guarded.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00475c7b.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional


def scanf_ungetc_guarded(ch: int, stream: int,
                         mem: Optional[MutableMapping[int, int]] = None) -> None:
    """Mirror of 0x475c7b..0x475c91 (see docstring).

    ch:     int (u32) — native `int param_1` (character cell; 0xFFFFFFFF = EOF).
    stream: int (u32) — native `undefined4 param_2` (FILE address).
    """
    import pansym.native.crt_ungetc as _m_unget               # native 0x4773e8 (other slice)
    stream_unget = getattr(_m_unget, "FUN_004773e8",
                           getattr(_m_unget, "FUN_004773E8", None))

    # 0x475c7b-0x475c91: CMP param_1,-1 ; JZ ret ; CALL FUN_004773e8
    if ch != 0xFFFFFFFF:
        stream_unget(ch, stream, mem)
    return


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00475c7b = scanf_ungetc_guarded
