"""GetStartupInfoA — KERNEL32 IAT stub. No native code address (KERNEL32.dll import).

Returns (cbReserved2, lpReserved2).  Default (0, None): no inherited
handles block, so the CRT falls through to GetStdHandle defaulting.

Moved from the flat ``port_sync/GetStartupInfoA.py`` to ``pansym/native/k32/GetStartupInfoA.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``GetStartupInfoA.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""


def GetStartupInfoA():
    return (0, None)
