"""HeapCreate — KERNEL32 IAT stub. No native code address (KERNEL32.dll import).

Returns a stable non-zero pseudo heap handle so CRT heap init succeeds.

Moved from the flat ``port_sync/HeapCreate.py`` to ``pansym/native/k32/HeapCreate.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``HeapCreate.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""

_KERNEL32_RESULT = {"HeapCreate": 0x00500000}


def HeapCreate(flOptions: int, dwInitialSize: int, dwMaximumSize: int) -> int:
    return _KERNEL32_RESULT["HeapCreate"]
