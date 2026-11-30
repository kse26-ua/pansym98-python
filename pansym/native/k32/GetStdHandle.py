"""GetStdHandle — KERNEL32 IAT stub. No native code address (KERNEL32.dll import).

Returns a distinct non-(-1) pseudo-handle per std-device id so the CRT
handle table records stdin/stdout/stderr as character devices.

Moved from the flat ``port_sync/GetStdHandle.py`` to ``pansym/native/k32/GetStdHandle.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``GetStdHandle.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""


def GetStdHandle(nStdHandle: int) -> int:
    return 0x1000 + (-nStdHandle)
