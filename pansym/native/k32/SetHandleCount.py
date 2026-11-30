"""SetHandleCount — KERNEL32 IAT stub (no-op, returns 1). No native code address (KERNEL32.dll import).

Moved from the flat ``port_sync/SetHandleCount.py`` to ``pansym/native/k32/SetHandleCount.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``SetHandleCount.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""


def SetHandleCount(dwNumber: int) -> int:
    return 1
