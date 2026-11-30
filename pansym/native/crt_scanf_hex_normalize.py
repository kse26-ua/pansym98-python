"""crt_scanf_hex_normalize — hex-digit value normalizer for the scanf engine
(Pansym98.exe @ 0x475c2a).

Native address range: 0x475c2a .. 0x475c61 (exclusive end), 55 addresses,
7 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_00475c2a(uint param_1)   [cdecl]
Frame:            PUSH ESI
Globals touched:  DAT_0048a630 (0x48a630), PTR_DAT_0048a424 (pointer
                  cell 0x48a424, image value 0x48a42e — probed through
                  the FUN_0046e0b8 shared table copy)
Calls:            FUN_0046e78e (0x46e78e, ctype probe; other slice)
Caller:           0x475205 (crt_scanf_engine)

What it does (literal):
  Hex-digit normalizer: when the char is not a decimal digit (mbctype
  bit 4 clear) it maps letters via (c & 0xffffffdf) - 7 ('a'..'f' ->
  10..15); digits pass through unchanged.


Moved from the flat ``port_sync/FUN_00475c2a.py`` to
``pansym/native/crt_scanf_hex_normalize.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00475c2a.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_ctype_version = 1         # @ 0x48a630, DAT_0048a630 (PE image value)


def crt_scanf_hex_normalize(c: int) -> int:
    """Mirror of 0x475c2a..0x475c60 (see docstring).

    c: int (u32) — native uint param_1 (the character read by %x).
    Returns: int (u32) — the digit value.
    """
    from pansym.native.locale_ctype_probe import FUN_0046e78e      # native 0x46e78e (other slice)
    from pansym.native.locale_toupper import _TABLES

    if _ctype_version < 2:
        tab = _TABLES.get(0x48A42E, b"")
        i = (c & 0xFF) * 2
        is_digit = (tab[i] if i < len(tab) else 0) & 4
    else:
        is_digit = FUN_0046e78e(c, 4)
    if is_digit == 0:
        c = ((c & 0xFFFFFFDF) - 7) & 0xFFFFFFFF
    return c & 0xFFFFFFFF


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00475c2a = crt_scanf_hex_normalize
