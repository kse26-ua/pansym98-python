"""GetEnvironmentStringsA — KERNEL32 IAT stub. No native code address (KERNEL32.dll import).

Returns a small stable double-NUL-terminated environment block
(NAME=VALUE pairs, empty-string terminator).

Moved from the flat ``port_sync/GetEnvironmentStringsA.py`` to ``pansym/native/k32/GetEnvironmentStringsA.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``GetEnvironmentStringsA.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""

_KERNEL32_RESULT = {"GetEnvironmentStringsA": b"PATH=C:\\\x00\x00"}


def GetEnvironmentStringsA() -> bytes:
    return _KERNEL32_RESULT["GetEnvironmentStringsA"]
