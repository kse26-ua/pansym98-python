"""GetEnvironmentStringsW — KERNEL32 IAT stub. No native code address (KERNEL32.dll import).

Returns None so the CRT takes the ANSI path (GetEnvironmentStringsA),
matching the raw translation's model.

Moved from the flat ``port_sync/GetEnvironmentStringsW.py`` to ``pansym/native/k32/GetEnvironmentStringsW.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``GetEnvironmentStringsW.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""


def GetEnvironmentStringsW():
    return None
