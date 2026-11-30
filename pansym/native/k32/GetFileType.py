"""GetFileType — KERNEL32 IAT stub. No native code address (KERNEL32.dll import).

Returns FILE_TYPE_CHAR (2) for every pseudo-handle, matching a console
run of the native program.

Moved from the flat ``port_sync/GetFileType.py`` to ``pansym/native/k32/GetFileType.py``
(deep-refactor step 9, docs/refactor/ARCHITECTURE.md);
the flat module ``GetFileType.py`` is now a module-alias
transition shim resolving to this module object.  This
module deliberately keeps its own module-level state
(e.g. ``_KERNEL32_RESULT``): merging the KERNEL32 stubs
would unify per-module bindings — a semantic change, not
a move (see docs/refactor/PROGRESS.md step 6/9 notes).
"""


def GetFileType(hFile: int) -> int:
    return 2
