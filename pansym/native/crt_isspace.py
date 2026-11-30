"""crt_isspace — locale-aware whitespace class probe
(Pansym98.exe @ 0x4772c3).

Native address range: 0x4772c3 .. 0x4772eb (exclusive end), 40
addresses, 4 basic blocks (Ghidra 12.2).
Native signature:  uint crt_isspace(int param_1)   [cdecl]
Frame:            none
Globals touched:  DAT_0048a630 (0x48a630, the max char size),
                  PTR_DAT_0048a424 (pointer cell, image value 0x48a42e)
Calls:            FUN_0046e78e (0x46e78e, ctype; this slice)
Callers:          0x475c92, 0x475205

Translation notes:
- Whitespace class probe: the mbctype bit 0x08 of the table word's low
  byte (or FUN_0046e78e(param_1, 8) when DAT_0048a630 > 1).
- POLISH NOTE: function renamed crt_isspace; no behavioural change.


Moved from the flat ``port_sync/FUN_004772c3.py`` to
``pansym/native/crt_isspace.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004772c3.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_mb_max_char = 1           # @ 0x48a630, DAT_0048A630 (PE image value)


def crt_isspace(param_1: int) -> int:
    """Mirror of 0x4772c3..0x4772ea (see docstring).

    Returns the mbctype class bits (& 8) for the byte, or the
    FUN_0046e78e(param_1, 8) result in multibyte locales.
    """
    from pansym.native.locale_ctype_probe import FUN_0046e78e      # native 0x46e78e (this slice)
    from pansym.native.locale_toupper import _TABLES

    if _mb_max_char < 2:
        tab = _TABLES.get(0x48A42E, b"")        # mbctype table
        i = (param_1 & 0xFF) * 2
        return (tab[i] if i < len(tab) else 0) & 8
    return FUN_0046e78e(param_1, 8) & 0xFFFFFFFF


FUN_004772c3 = crt_isspace
