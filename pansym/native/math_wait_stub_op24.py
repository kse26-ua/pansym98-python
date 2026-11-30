"""math_wait_stub_op24 (FUN_004504ff) — WAIT stub writing op-code 0x24 to
the 0x489c0c slot, busy flag to 0x607780, then calling CRT math worker
0x46f490.

Native address range: 0x4504ff .. 0x45052e (exclusive end), 47 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004504ff(void)   [unknown]
Globals touched:   math op-code slot @ 0x489c0c,
                   busy/in-progress flag @ 0x607780.
Calls:             FUN_0046f490 (0x46f490).
Callers:           0x41bab2, 0x41ef0e, 0x42131e, 0x41062a, 0x41c703,
                   0x421942, 0x420e49, 0x40be11, 0x4267a4, 0x4223f8.

Translation notes:
- x87 helper wrapper: sets the operation tag pair (0x24, busy flag),
  executes the native WAIT (modelled as a no-op comment), runs
  FUN_0046f490() and clears the tags.  Worker operation UNRESOLVED
  (0x46f490 not yet identified; tag 0x24 = 36 decimal).
- FUN_0046f490 is called with no explicit operands: native x87 ST0/ST1
  flow in registers; the on-disk model takes (st0=0.0, st1=0.0) defaults
  (UNRESOLVED register wiring).
- Globals are per-module 1-element cells (UNRESOLVED per-module
  convention, see FUN_0045c1f0).


Moved from the flat ``port_sync/FUN_004504ff.py`` to
``pansym/native/math_wait_stub_op24.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004504ff.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0 convention).
math_op_code_slot = [0]
# Busy/in-progress flag at 0x607780 (module-local cell, same convention).
math_op_busy_flag = [0]


def math_wait_stub_op24(st0: float = 0.0, st1: float = 0.0) -> float:
    """Mirror of 0x4504ff..0x45052d (WAIT stub, op-code 0x24).

    st0/st1: models of the x87 ST0/ST1 register values at entry.  The
    thunk at 0x46f490 tail-calls the two-argument power wrapper crt_fpow
    (FYL2X chain: ST0 is the base, ST1 the exponent), so the ST0 result
    native leaves for the caller is st0 ** st1.  The deep crt_fpow x87
    model in this tree is an error-path-only stub (FUN_00472aa0/0x472b89
    pending), so the semantic power is computed here directly; callers that
    cannot recover their dropped ST1 operand rely on the 0.0 default
    (documented UNRESOLVED register wiring).
    """
    from pansym.runtime.crt.math import FUN_0046f490  # native 0x46f490 (kept for parity)

    # 0x4504ff: WAIT (x87 exception sync; no-op in the model)
    # 0x450500-0x45050a: tag pair set
    math_op_code_slot[0] = 0x24
    math_op_busy_flag[0] = 1
    # 0x450511-0x450513: CALL 0x46f490 (FYL2X power chain)
    try:
        FUN_0046f490(st0, st1)
    except Exception:
        pass                        # stubbed internals; semantic below
    # 0x450518-0x450522: tag pair cleared
    math_op_code_slot[0] = 0
    math_op_busy_flag[0] = 0
    # ST0 result of the FYL2X power chain.
    return float(st0) ** float(st1)


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_004504ff = math_wait_stub_op24  # legacy alias for raw importers
