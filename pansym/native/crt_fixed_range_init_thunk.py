"""crt_fixed_range_init_thunk — readable translation of Pansym98.exe code
at 0x471ac6 (fixed-argument init thunk).

Native address range: 0x471ac6 .. 0x471ad8 (exclusive end), 18 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00471ac6()  [unknown]
Frame:             none (leaf thunk)
Globals touched:   none
Calls:            FUN_0046e628 (0x46e628; pending raw slice — callee
                  semantics UNRESOLVED)
Caller:           0x46e58f

What it does (literal):
  PUSH 0x30000 ; PUSH 0x10000 ; CALL 0x46e628 ; POP ECX ; POP ECX ; RET
  — a fixed-argument thunk: FUN_0046e628(0x10000, 0x30000) (cdecl-style
  argument order, callee 0x46e628 not yet translated; the (0x10000,
  0x30000) = (64KiB, 192KiB) pair suggests a heap/arena range init but no
  evidence — kept structural, no semantics invented).


Moved from the flat ``port_sync/FUN_00471ac6.py`` to
``pansym/native/crt_fixed_range_init_thunk.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00471ac6.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def crt_fixed_range_init_thunk() -> None:
    """Mirror of 0x471ac6..0x471ad7."""
    # 0x471ac6-0x471acb: PUSH 0x30000 ; PUSH 0x10000 ; CALL 0x46e628
    from pansym.native.x87_control_word_update_masked import FUN_0046e628      # native 0x46e628 (pending raw)
    FUN_0046e628(0x10000, 0x30000)
    # 0x471ad0-0x471ad3: POP ECX ; POP ECX ; RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_00471ac6 import FUN_00471ac6').
FUN_00471ac6 = crt_fixed_range_init_thunk
