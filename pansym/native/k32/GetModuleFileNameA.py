"""GetModuleFileNameA — KERNEL32 IAT stub. No native code address (KERNEL32.dll import).

Returns the module path bytes; the caller pads to its buffer size.

Moved from the flat ``port_sync/GetModuleFileNameA.py`` to ``pansym/native/k32/GetModuleFileNameA.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``GetModuleFileNameA.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""

_KERNEL32_RESULT = {"GetModuleFileNameA": b"Pansym98.exe"}


def GetModuleFileNameA(hModule: int, nSize: int) -> bytes:
    path = _KERNEL32_RESULT["GetModuleFileNameA"]
    return path[: max(0, int(nSize) - 1)]
