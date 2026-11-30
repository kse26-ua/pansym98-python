"""free_notify_callback (FUN_00459a00) — one-shot callback shim wrapping the
CRT free dispatch: crt_free_dispatch(param_1); return 0.

Native address range: 0x459a00 .. 0x459a13 (exclusive end), 19 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00459a00()  [unknown]
Frame:             PUSH EBP; MOV EBP,ESP
Globals touched:   none
Calls:             crt_free_dispatch (0x46e184 — CRT free dispatch:
                   FUN_00470ae1(param_1) nonzero -> FUN_00470b0c(iVar1,
                   param_1), else HeapFree(process heap, 0, param_1);
                   param_1 == 0 is a no-op)
Callers:           0x44b660, 0x45cf00, 0x446c90, 0x45c250, 0x456d50,
                   0x447ba0, 0x44ae80, 0x459230, 0x45dc00, 0x4466a0,
                   0x44a400, 0x4613b0, 0x452cd0, 0x44cde0, 0x458f20,
                   0x456790, 0x456be0, 0x4609c0, 0x4495b0, 0x455780,
                   0x45d190, 0x4455e0

Translation notes (facts preserved from the literal translation):
- One-shot callback shim: crt_free_dispatch(param_1); return 0.  The wide
  caller list (unit-CB maintenance paths) treats this as a
  notification hook whose result is ignored (native XOR EAX,EAX).
- crt_free_dispatch (0x46e184) is owned by another slice and is imported
  lazily so this module stays importable out of order.


Moved from the flat ``port_sync/FUN_00459a00.py`` to
``pansym/runtime/forrtl/free_notify_callback.py`` (deep-refactor step 17b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00459a00.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def free_notify_callback(param_1):
    """Mirror of 0x459a00..0x459a12 (see docstring).

    param_1: forwarded verbatim to crt_free_dispatch (native 0x46e184).
    Always returns 0.
    """
    from pansym.native.crt_free import FUN_0046e184 as crt_free_dispatch  # native 0x46e184

    crt_free_dispatch(param_1)
    return 0


# Backward-compatible native aliases.
FUN_00459a00 = free_notify_callback
