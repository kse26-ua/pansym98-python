"""WideCharToMultiByte — KERNEL32 IAT stub (unused on the ANSI path). No native code address (KERNEL32.dll import).

Moved from the flat ``port_sync/WideCharToMultiByte.py`` to ``pansym/native/k32/WideCharToMultiByte.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``WideCharToMultiByte.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""


def WideCharToMultiByte(*args) -> int:
    return 0
