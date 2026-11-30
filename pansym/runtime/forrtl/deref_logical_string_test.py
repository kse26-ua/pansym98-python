"""deref_logical_string_test (FUN_0045bde0) — null-guarded two-step logical
string predicate, in Pansym98.exe.

Native address range: 0x45bde0 .. 0x45be14 (exclusive end), 52 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_0045bde0(int param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI
Globals touched:   none
Calls:             FUN_0046e42e (0x46e42e), FUN_0045be20 (0x45be20)
Callers:           0x457f20, 0x457710, 0x458b30, 0x456d50, 0x447ba0,
                   0x447fb0, 0x448d90

Translation notes:
- Null-guarded two-step predicate: FUN_0046e42e(param_1) then
  FUN_0045be20(iVar1); returns 1 only when both succeed (non-zero),
  0 otherwise (including param_1 == 0 short-circuit).
- FUN_0046e42e is a raw-name callee owned by another slice (its return is
  passed on to the logical-string predicate); FUN_0045be20 is
  string_to_logical_value (this slice).  Both are imported lazily so this
  module stays importable out of order.


Moved from the flat ``port_sync/FUN_0045bde0.py`` to
``pansym/runtime/forrtl/deref_logical_string_test.py`` (deep-refactor step 29e,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045bde0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def deref_logical_string_test(param_1: int) -> int:
    """Mirror of 0x45bde0..0x45be13 (see docstring).  Returns 0 or 1."""
    from pansym.runtime.forrtl.string_to_logical_value import string_to_logical_value  # native 0x45be20
    from pansym.native.crt_getenv import FUN_0046e42e             # native 0x46e42e

    result = 0
    if param_1 == 0:
        return 0
    fetched = FUN_0046e42e(param_1)
    if fetched != 0:
        fetched = string_to_logical_value(fetched)
        if fetched != 0:
            result = 1
    return result


# Backward-compatible native alias.
FUN_0045bde0 = deref_logical_string_test
