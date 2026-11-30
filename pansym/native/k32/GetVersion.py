"""GetVersion — KERNEL32 IAT stub (injectable via _KERNEL32_RESULT).

Native semantics live in kernel32.dll; the stub returns the configured
DWORD so the CRT startup version-split branch structure is exercised.
Default 0x0A000004 matches the raw translation's configured value.

Moved from the flat ``port_sync/GetVersion.py`` to ``pansym/native/k32/GetVersion.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``GetVersion.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""

_KERNEL32_RESULT = {"GetVersion": 0x0A000004}


def GetVersion() -> int:
    return _KERNEL32_RESULT["GetVersion"] & 0xFFFFFFFF
