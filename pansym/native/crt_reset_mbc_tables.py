"""crt_reset_mbc_tables — CRT MBCS state reset
(Pansym98.exe @ 0x474aa3; MSVCRT setmbcp reset helper shape).

Native address range: 0x474aa3 .. 0x474acc (exclusive end), 41 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void FUN_00474aa3(void)   [__cdecl]
Frame:            PUSH EDI; ... POP EDI; RET
Globals touched:   the 257-byte class table at 0x26c8340 (written via
                   `mem`), DAT_026c8214 (0x26c8214), DAT_026c822c
                   (0x26c822c), DAT_026c8444 (0x26c8444),
                   DAT_026c8220/224/228 (0x26c8220/0x26c8224/0x26c8228)
                   — all image bss (UNRESOLVED runtime values).
Calls:            -
Caller:           crt_setmbcp (0x47488d)

What it does (literal):
  Zeroes the class table (0x40 dwords + 1 byte = 257 bytes at
  0x26c8340) and the six dword globals 0x26c8214, 0x26c822c, 0x26c8444,
  0x26c8220, 0x26c8224, 0x26c8228.

Translation notes:
- The class table bytes live in `mem` because sibling modules
  (crt_rebuild_mbc_tables writer, FUN_00474c6d reader) address 0x26c8340
  inside the image; the six dword cells are kept as module-level globals
  per house convention.
- POLISH NOTE: function renamed crt_reset_mbc_tables; no behavioural
  change.


Moved from the flat ``port_sync/FUN_00474aa3.py`` to
``pansym/native/crt_reset_mbc_tables.py`` (deep-refactor step 29i,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00474aa3.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

# Globals at their native addresses (image-initial values).
# UNRESOLVED: runtime-initialised CRT state, modelled zero-filled.
current_code_page = 0        # @ 0x26c8214, DAT_026c8214
mbcs_enabled = 0             # @ 0x26c822c, DAT_026c822c
mb_locale_id = 0             # @ 0x26c8444, DAT_026c8444
cp_dword_0 = 0               # @ 0x26c8220, DAT_026c8220
cp_dword_1 = 0               # @ 0x26c8224, DAT_026c8224
cp_dword_2 = 0               # @ 0x26c8228, DAT_026c8228
_CLASS_TABLE = 0x26C8340     # 257-byte class table, in `mem`


def crt_reset_mbc_tables(mem: Optional[MutableMapping[int, int]] = None
                         ) -> None:
    """Mirror of 0x474aa3..0x474acb."""
    global current_code_page, mbcs_enabled, mb_locale_id
    global cp_dword_0, cp_dword_1, cp_dword_2

    if mem is None:
        raise ValueError("UNRESOLVED: crt_reset_mbc_tables needs `mem` for "
                         "the class table")

    # 0x474aa4-0x474ab0: PUSH 0x40; POP ECX; XOR EAX,EAX; MOV EDI,0x26c8340;
    #                   STOSD.REP; STOSB  (0x40 dwords + 1 byte = 257 bytes)
    for off in range(0x101):
        mem[(_CLASS_TABLE + off) & 0xFFFFFFFF] = 0

    # 0x474ab1-0x474ac4: XOR EAX,EAX; MOV EDI,0x26c8220;
    #                   MOV [0x26c8214],EAX; MOV [0x26c822c],EAX;
    #                   MOV [0x26c8444],EAX; STOSD x3
    current_code_page = 0
    mbcs_enabled = 0
    mb_locale_id = 0
    cp_dword_0 = 0
    cp_dword_1 = 0
    cp_dword_2 = 0

    # 0x474ac6-0x474acb: POP EDI; RET
    return None


# Import-contract aliases: callers importing the Ghidra stem keep working.
FUN_00474aa3 = crt_reset_mbc_tables
