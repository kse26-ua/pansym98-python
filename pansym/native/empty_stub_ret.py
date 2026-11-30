"""empty_stub_ret — polished from FUN_00478960 (Pansym98.exe @ 0x478960).

Native address range: 0x478960 .. 0x478961 (exclusive end), 1 byte,
1 basic block (Ghidra 12.2).
Native signature:  void FUN_00478960(void)   [unknown convention — single RET]
Frame:             none (body is exactly one RET instruction).
Globals touched:   none.  Callees: none.
Caller:            FUN_00447ba0 (0x447ba0) — listed as a caller in the export
                   index; the empty body is consistent with a no-op hook or
                   an alignment stub reached through a function pointer.

Translation notes:
- The body contains a single RET. No operation is performed and no state is
  observed or modified. Modeled as an empty Python function body.


Moved from the flat ``port_sync/FUN_00478960.py`` to
``pansym/native/empty_stub_ret.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478960.py``
is now a module-alias transition shim resolving to this
module object."""


def empty_stub_ret() -> None:
    """Mirror of 0x478960 (single RET)."""
    # 0x478960: RET
    return
