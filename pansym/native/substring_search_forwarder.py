"""substring_search_forwarder (FUN_0044a570) — readable translation of
Pansym98.exe code at 0x44a570.

Native address range: 0x44a570 .. 0x44a58c (exclusive end), 28 addresses,
2 basic blocks (Ghidra 12.2).  Callers: -.  Callee: FUN_0044a58c
(substring_search).

__fastcall tail wrapper:  forwards ECX (haystack_len) and EAX (needle_len)
to substring_search,  which does the real work (see its module).  No
registers are modified by the wrapper itself.


Moved from the flat ``port_sync/FUN_0044a570.py`` to
``pansym/native/substring_search_forwarder.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a570.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.substring_search import substring_search  # native 0x44a58c


def substring_search_forwarder(haystack_len: int, needle_len: int,
                               haystack, needle) -> int:
    """Mirror of 0x44a570..0x44a58b (tail JMP to 0x44a58c)."""
    return substring_search(haystack_len, needle_len, haystack, needle)


FUN_0044a570 = substring_search_forwarder  # legacy native alias
