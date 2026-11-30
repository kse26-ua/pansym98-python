"""__wctomb — CRT wide-char -> multibyte single-char converter
(Pansym98.exe @ 0x476a08).

Native address range: 0x476a08 .. 0x476a70 (exclusive end), 104
addresses, 10 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00476a08(LPSTR param_1, WCHAR param_2)
                   [cdecl]
Frame:            PUSH EBP; the param_1 slot is reused as the
                  WideCharToMultiByte out-flag cell
Globals touched:  lc_ctype_handle @ 0x6078bc (0 in image == C locale),
                  lc_codepage     @ 0x6078cc (0 in image),
                  mb_cur_max      @ 0x48a630 (1 in image; the buffer-size
                  argument),
                  crt_errno       @ 0x607734 (errno; EILSEQ = 0x2a)
Calls:            KERNEL32.WideCharToMultiByte via IAT dword [0x47a0d4]
                  (EXTERNAL:0x36)
Caller:           0x4720c3

What it does (literal):
  CRT __wctomb(dst, wchar): NULL dst -> 0; C locale (lc_ctype_handle == 0)
  with wchar <= 0xff stores the byte directly (returns 1); otherwise
  WideCharToMultiByte(lc_codepage, 0x220 /*WC_NO_BEST_FIT_CHARS*/,
  &wchar, 1, dst, mb_cur_max, 0, &usedDefault) — success with no
  default-char use returns the count; anything else sets errno = EILSEQ
  (0x2a) and returns -1.
  dst is a native address in `mem` (optional trailing arg).

Translation notes:
- WideCharToMultiByte is an external KERNEL32 import; modelled as a stub
  (native semantics live in kernel32.dll, outside the binary).
- lc_ctype_handle == 0 is the C-locale test per the MSVCRT source shape;
  the 0x220 flag is WC_NO_BEST_FIT_CHARS.


Moved from the flat ``port_sync/FUN_00476a08.py`` to
``pansym/native/__wctomb.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00476a08.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

_lc_ctype_handle = 0     # @ 0x6078bc, image-initial value (0 == C locale)
_lc_codepage = 0         # @ 0x6078cc, image-initial value
_mb_cur_max = 1          # @ 0x48a630, PE image value
_crt_errno = 0           # @ 0x607734 (MSVCRT errno; this module keeps its
                         # own slot per project convention)


def _KERNEL32_WideCharToMultiByte(cp: int, flags: int, src: int,
                                  srclen: int, dst: int, dstlen: int,
                                  defchar: int, useddef, mem=None) -> int:
    """IAT 0x47a0d4: KERNEL32.WideCharToMultiByte (external import stub).

    UNRESOLVED: native semantics live in kernel32.dll; stub returns 0.
    `useddef` is the out-flag cell (1-element list in this model).
    """
    return 0


def __wctomb(dst: int, wchar: int,
             mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x476a08..0x476a6f (CRT __wctomb).

    dst:    int (u32) — native `LPSTR param_1` (dst native address in mem).
    wchar:  int — native `WCHAR param_2`.
    Returns: int — byte count, 0 for NULL dst, -1 (0xffffffff) on failure.
    """
    global _crt_errno
    if dst == 0:
        return 0
    if _lc_ctype_handle == 0:
        if (wchar & 0xFFFF) <= 0xFF:
            mem[dst & 0xFFFFFFFF] = wchar & 0xFF
            return 1
    else:
        used_cell = [0]
        count = _KERNEL32_WideCharToMultiByte(
            _lc_codepage, 0x220, wchar, 1, dst & 0xFFFFFFFF, _mb_cur_max,
            0, used_cell, mem)
        if count != 0 and used_cell[0] == 0:
            return count
    # Failure paths converge: errno = EILSEQ (0x2a), return -1.
    _crt_errno = 0x2A
    return 0xFFFFFFFF


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_00476a08 = __wctomb
