"""console_control_handler (FUN_00447f00) — SetConsoleCtrlHandler routine:
maps control events to FORRTL signal handling + message reports.

Native: 0x447f00 .. 0x447fa9 (exclusive end), 169 addresses, 23 basic
blocks (Ghidra 12.2).  Callers: - (registered via
SetConsoleCtrlHandler in FUN_00447ba0).
Callees: error_report_basic (0x456760), crt_signal (0x46e803),
exit_finalize_and_math_dispatch (0x45c490).

Translation notes (facts preserved from the literal translation):
- Console-control handler: param_1 0 -> "control_C" (0x483a54),
  1 -> "control_BREAK" (0x483a60), 2 -> "window_CLOSE" (0x483a70);
  other values return 0.
- For 0/1: crt_signal(sig,0); continue iff result in {-1,0,1,3,4}
  (asm: CMP/JZ cascade at 0x447f27-0x447f41 and 0x447f5f-0x447f79
  verified); the second call crt_signal(sig, iVar2) is evaluated for
  its side effect (comma operator) before the value test.
- Message: error_report_basic(0x800000c8, 1, string);
  exit_finalize_and_math_dispatch(&param_1); return 0.
- FUN_00456760(code, source_ref) two-argument calls (asm PUSH pairs):
  the on-disk error_report_basic model takes (code, source_ref, param_3,
  *_ignored) -- integration discrepancy UNRESOLVED (native cdecl caller
  leaves the third formal slot unread garbage).  The call structure and
  arity are kept native via the legacy alias.
- FUN_0045c490(&param_1): native 1-pointer call; the on-disk
  exit_finalize_and_math_dispatch model takes (param_1, mem) with a
  buffer object -- integration discrepancy UNRESOLVED.
- All comma operators ((a, b) in C) are modelled as tuple-index [1] with
  the side-effect call evaluated (iteration-13 convention).


Moved from the flat ``port_sync/FUN_00447f00.py`` to
``pansym/runtime/forrtl/console_control_handler.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00447f00.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.runtime.forrtl.error_report_basic import FUN_00456760   # native 0x456760 (error_report_basic)
from pansym.native.crt_signal import crt_signal      # native 0x46e803
from pansym.runtime.crt.math import FUN_0045c490    # native 0x45c490 (exit_finalize_and_math_dispatch)

CONTROL_C_MESSAGE = 0x483a54       # "control_C" string address placeholder
CONTROL_BREAK_MESSAGE = 0x483a60   # "control_BREAK" string address placeholder
WINDOW_CLOSE_MESSAGE = 0x483a70    # "window_CLOSE" string address placeholder

S_CONTROL_C_00483A54 = CONTROL_C_MESSAGE        # legacy aliases
S_CONTROL_BREAK_00483A60 = CONTROL_BREAK_MESSAGE
S_WINDOW_CLOSE_00483A70 = WINDOW_CLOSE_MESSAGE


def console_control_handler(param_1) -> int:
    """Mirror of 0x447f00..0x447fa8 (console control handler)."""
    if param_1 == 0:
        iVar2 = crt_signal(2, 0)
        if ((((iVar2 != -1 and (crt_signal(2, iVar2), iVar2 != 0)[1])
              and iVar2 != 1)) and ((iVar2 != 3 and (iVar2 != 4)))):
            return 0
        pcVar1 = CONTROL_C_MESSAGE
    elif param_1 == 1:
        iVar2 = crt_signal(0x15, 0)
        if (((iVar2 != -1 and (crt_signal(0x15, iVar2), iVar2 != 0)[1])
             and (iVar2 != 1 and ((iVar2 != 3 and (iVar2 != 4)))))):
            return 0
        pcVar1 = CONTROL_BREAK_MESSAGE
    else:
        if param_1 != 2:
            return 0
        pcVar1 = WINDOW_CLOSE_MESSAGE
    # native 3-arg call site (asm PUSH string / PUSH 1 / PUSH 0x800000c8)
    FUN_00456760(0x800000c8, 1, pcVar1)
    # native FUN_0045c490(&param_1) -- 1-pointer call; on-disk model is
    # (param_1, mem) -- integration discrepancy UNRESOLVED
    FUN_0045c490([param_1])
    return 0


# Backward-compatible native alias.
FUN_00447f00 = console_control_handler
