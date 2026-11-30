"""x87_exception_clear — readable translation of Pansym98.exe code at
0x46e5df (save x87 status word, clear x87 exceptions, forward status word).

Native address range: 0x46e5df .. 0x46e5f3 (exclusive end), 20 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046e5df(void)  [unknown]
Callers:          0x00447ba0
Callees:          x87_status_bits_to_mask (0x46e759)

What it does (literal):
  FNSTSW [EBP-4] saves the x87 status word, FNCLEX clears the x87
  exception flags, then the saved status-word dword is pushed and forwarded
  to FUN_0046e759 (which translates the status bits into a control-word-
  style mask).

Translation notes:
- ASM sequence: FNSTSW [EBP-4] (store x87 status word), FNCLEX (clear x87
  exceptions), then PUSH [EBP-4] ; CALL 0x46e759.  The saved status word
  dword is passed as the single argument; Ghidra's pseudocode elides the
  parameter, so the Python passes it explicitly.
- UNRESOLVED: the runtime value of the x87 status word is modelled as 0.


Moved from the flat ``port_sync/FUN_0046e5df.py`` to
``pansym/native/x87_exception_clear.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e5df.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.x87_status_bits_to_mask import x87_status_bits_to_mask  # native 0x46e759


def x87_exception_clear() -> None:
    """Mirror of 0x46e5df..0x46e5f3 (clear x87 exceptions via 0x46e759)."""
    # 0x46e5df-0x46e5e2: PUSH EBP ; MOV EBP,ESP ; PUSH ECX
    # 0x46e5e6-0x46e5e8: FNSTSW word ptr [EBP + -0x4]
    # UNRESOLVED: the runtime value of the x87 status word is modelled as 0.
    x87_status_word = 0                    # word at [EBP-4]
    # 0x46e5eb-0x46e5ec: FNCLEX
    # (clears x87 exception flags; no Python-visible effect)
    # 0x46e5ed-0x46e5f1: PUSH dword ptr [EBP + -0x4] ; CALL 0x0046e759
    x87_status_bits_to_mask(x87_status_word)
    # 0x46e5f2-0x46e5f3: POP ECX ; LEAVE ; RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e5df import FUN_0046e5df').
FUN_0046e5df = x87_exception_clear
