"""math_evaluator_stub (FUN_00467f50) — math-intrinsic evaluator stub (Pansym98.exe).

Native address range: 0x467f50 .. 0x467f5c (exclusive end), 12 addresses,
1 basic block.
Native signature (Ghidra):
    void FUN_00467f50(void)
Callers: math_operation_evaluate (0x45c990), math_operation_dispatch
         (0x45c4d0) — both treat this as the pending math-operation
         evaluator (called with (name, len, &len, &type, &param) and
         expected to return the x87 ST0 result).
Callees: -
Globals touched: none
UNRESOLVED: none

Callee-clean-up stub (RET 0x14): zeroes the word at [ESP+4+0x14] (the
argument at stack offset 0x14 from the CALLER's frame, i.e. the 6th
argument) and returns, popping 0x14 bytes (5 arguments) from the stack.
Ghidra models the target as `undefined2 *in_stack_00000014`.

NOTE: despite the callers' "evaluator" role, the native body contains no
evaluation logic — it only clears one caller-provided word slot.  It is
kept as a behavioural stub; no result value is produced (the callers are
polished against this same fact).


Moved from the flat ``port_sync/FUN_00467f50.py`` to
``pansym/native/math_evaluator_stub.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00467f50.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def math_evaluator_stub(out_word_cell: list[int]) -> None:
    """Mirror of 0x467f50..0x467f5b.

    MOV EAX,[ESP + 0x4](arg1); MOV word ptr [EAX],0x0; RET 0x14.
    Modelled as a callee that clears a caller-provided word slot.
    """
    out_word_cell[0] = 0  # *(undefined2 *)out = 0
    return  # callee cleans up 5 stack arguments (RET 0x14)


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_00467f50 = math_evaluator_stub  # legacy alias for raw importers
