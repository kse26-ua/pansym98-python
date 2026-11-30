"""HeapAlloc — KERNEL32 IAT stub. No native code address (KERNEL32.dll import).

Hands out distinct non-zero pseudo addresses from a stable base; the
translation models these as opaque address keys (no backing store).

Moved from the flat ``port_sync/HeapAlloc.py`` to ``pansym/native/k32/HeapAlloc.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``HeapAlloc.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""

_NEXT = [0x00600000]


def HeapAlloc(hHeap: int, dwFlags: int, dwBytes: int) -> int:
    addr = _NEXT[0]
    _NEXT[0] += (int(dwBytes) + 0xF) & ~0xF
    return addr
