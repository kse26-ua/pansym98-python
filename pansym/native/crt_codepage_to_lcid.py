"""crt_codepage_to_lcid — CRT code-page to locale-id mapper
(Pansym98.exe @ 0x474a70; MSVCRT CPtoLocaleID shape).

Native address range: 0x474a70 .. 0x474aa3 (exclusive end), 51 addresses,
9 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00474a70(int param_1)   [__cdecl]
Frame:            register-only; RET
Globals touched:  none
Calls:            -
Caller:           crt_setmbcp (0x47488d)

What it does (literal):
  Small code-page-to-locale switch (SUB/DEC chain on EAX):
    0x3a4 -> 0x411
    0x3a8 -> 0x804
    0x3b5 -> 0x412
    0x3b6 -> 0x404
    else  -> 0

Translation notes:
- The native dispatch is SUB EAX,0x3a4 / JZ, SUB EAX,0x4 / JZ,
  SUB EAX,0xd / JZ, DEC EAX / JZ; the Python if-chain reproduces the
  same accepted value set exactly.
- POLISH NOTE: function renamed crt_codepage_to_lcid; no behavioural
  change.


Moved from the flat ``port_sync/FUN_00474a70.py`` to
``pansym/native/crt_codepage_to_lcid.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474a70.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def crt_codepage_to_lcid(param_1: int) -> int:
    """Mirror of 0x474a70..0x474aa2.

    param_1: int (u32) — the code page.
    Returns: int — the mapped locale id, or 0.
    """
    # 0x474a73-0x474a76: MOV EAX,[ESP+4]; SUB EAX,0x3a4; JZ 0x474a9d
    eax = _u32(param_1 - 0x3A4)
    if eax == 0:
        # 0x474a9d: MOV EAX,0x411; RET
        return 0x411
    # 0x474a78-0x474a7b: SUB EAX,0x4; JZ 0x474a97
    eax = _u32(eax - 0x4)
    if eax == 0:
        # 0x474a97: MOV EAX,0x804; RET
        return 0x804
    # 0x474a7d-0x474a80: SUB EAX,0xd; JZ 0x474a91
    eax = _u32(eax - 0xD)
    if eax == 0:
        # 0x474a91: MOV EAX,0x412; RET
        return 0x412
    # 0x474a82-0x474a84: DEC EAX; JZ 0x474a8b
    eax = _u32(eax - 1)
    if eax == 0:
        # 0x474a8b: MOV EAX,0x404; RET
        return 0x404
    # 0x474a86-0x474a88: XOR EAX,EAX; RET
    return 0


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00474a70 = crt_codepage_to_lcid
