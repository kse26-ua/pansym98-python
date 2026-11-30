"""crt_mbtowc — MBCS-to-wide single-character converter (mbtowc shape)
(Pansym98.exe @ 0x4771fb).

Native address range: 0x4771fb .. 0x4772c3 (exclusive end), 200
addresses, 22 basic blocks (Ghidra 12.2).
Native signature:  uint crt_mbtowc(LPWSTR param_1, byte *param_2,
                   uint param_3)   [cdecl]
Frame:            PUSH EBP; PUSH EBX/ESI/EDI
Globals touched:  DAT_006078bc (0x6078bc, locale; image 0),
                  DAT_006078cc (0x6078cc, code page; image 0),
                  DAT_0048a630 (0x48a630, the max char size; image 1),
                  PTR_DAT_0048a424 (pointer cell), _DAT_00607734
                  (0x607734, errno)
Calls:            MultiByteToWideChar via [0x47a0bc] (EXTERNAL:0x30)
Caller:           0x475205

Translation notes:
- MBCS-to-wide single-char converter: NULL src or empty -> 0 (with a
  NUL written when dst is given).  C locale copies the byte zero-
  extended (returns 1).  Non-lead bytes convert via
  MultiByteToWideChar(DAT_006078cc, 9, src, 1, dst, dst != 0).  Lead
  bytes need DAT_0048a630 > 1 and param_3 >= DAT_0048a630 (else errno
  0x2a, -1), converting DAT_0048a630 bytes; when the trail byte is
  present and param_3 suffices, DAT_0048a630 is returned without
  converting.  Any failure sets errno 0x2a and returns -1.
- Addresses native in `mem` (optional trailing arg).
- POLISH NOTE: function renamed crt_mbtowc; no behavioural change.


Moved from the flat ``port_sync/FUN_004771fb.py`` to
``pansym/native/crt_mbtowc.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004771fb.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

_locale = 0                # @ 0x6078bc, DAT_006078BC (image 0)
_codepage = 0              # @ 0x6078cc, DAT_006078CC
_mb_max_char = 1           # @ 0x48a630, DAT_0048A630 (PE image value)
_errno = 0                 # @ 0x607734, _DAT_00607734


def MultiByteToWideChar(cp, flags, src, srclen, dst, dstlen, mem=None):
    """UNRESOLVED EXTERNAL: KERNEL32!MultiByteToWideChar ([0x47a0bc])."""
    return 0


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def crt_mbtowc(param_1: int, param_2: int, param_3: int,
               mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x4771fb..0x4772c2 (see docstring).

    param_1: wide-char destination native address (0 = count only).
    param_2: source byte native address.
    Returns: chars consumed (0/1/_mb_max_char), or 0xFFFFFFFF on error.
    """
    global _errno
    if mem is None:
        raise ValueError("UNRESOLVED: crt_mbtowc needs `mem` for the "
                         "strings")
    param_1 = param_1 & 0xFFFFFFFF
    param_2 = param_2 & 0xFFFFFFFF
    if param_2 != 0 and param_3 != 0:
        lead_byte = mem[param_2]                # bVar1
        if lead_byte != 0:
            if _locale == 0:                    # C locale: zero-extend
                if param_1 != 0:
                    mem[param_1] = lead_byte
                    mem[(param_1 + 1) & 0xFFFFFFFF] = 0
                return 1
            from pansym.native.locale_toupper import _TABLES
            tab = _TABLES.get(0x48A42E, b"")    # mbctype table
            i = lead_byte * 2 + 1
            if i < len(tab) and (tab[i] & 0x80) == 0:   # not a lead byte
                got = MultiByteToWideChar(_codepage, 9, param_2,
                                          1, param_1,
                                          1 if param_1 != 0 else 0,
                                          mem)
                if got != 0:
                    return 1
            else:                               # lead byte
                if 1 < _i32(_mb_max_char):
                    if _i32(param_3) < _i32(_mb_max_char):
                        _errno = 0x2A           # EILSEQ
                        return 0xFFFFFFFF
                    got = MultiByteToWideChar(
                        _codepage, 9, param_2, _mb_max_char,
                        param_1, 1 if param_1 != 0 else 0, mem)
                    if got != 0:
                        return _mb_max_char
                if _mb_max_char <= param_3 and \
                        mem[(param_2 + 1) & 0xFFFFFFFF] != 0:
                    return _mb_max_char
            _errno = 0x2A
            return 0xFFFFFFFF
        if param_1 != 0:                        # empty src: write NUL
            mem[param_1] = 0
            mem[(param_1 + 1) & 0xFFFFFFFF] = 0
    return 0


FUN_004771fb = crt_mbtowc
