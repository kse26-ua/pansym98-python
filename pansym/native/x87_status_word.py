"""x87_status_word — polished from FUN_00478277 (Pansym98.exe @ 0x478277).

Native address range: 0x478277 .. 0x478285 (exclusive end), 14 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_00478277()  [frame: PUSH EBP; LEAVE; RET]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX; FSTSW [EBP-2]; ...
Globals touched:   - (reads the live x87 status word)
Calls:            -
Caller:           0x477d87

What it does (literal):
  Reads the x87 status word and returns it sign-extended:
      FSTSW  word [EBP-2]
      MOVSX  EAX, word [EBP-2]
  (Ghidra renders the read as the pseudo-variable `in_FPUStatusWord`.)

Translation notes:
- Python has no x87; the status word is modelled by the module-level slot
  _X87_SW (16-bit, default 0 — UNRESOLVED runtime value; written by the
  x87_status_word_clear model's FNCLEX emulation and settable by test
  harnesses).  x87_status_word_clear keeps a slot of its own, per project
  convention for this codebase's per-module global modelling.
- POLISH NOTE: function renamed x87_status_word.  No behavioural change.


Moved from the flat ``port_sync/FUN_00478277.py`` to
``pansym/native/x87_status_word.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478277.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u16(x: int) -> int:
    """Wrap to unsigned 16-bit, modelling x86 16-bit register/memory ops."""
    return x & 0xFFFF


def _i16(x: int) -> int:
    """Wrap to signed 16-bit, modelling x86 16-bit register arithmetic."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


class _U16:
    """One unsigned 16-bit slot; models the native x87 status word."""

    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _u16(value)


# The x87 status word (architectural register, modelled).
# UNRESOLVED: runtime value depends on native x87 execution state.
_X87_SW = _U16(0)


def x87_status_word() -> int:
    """Mirror of 0x478277..0x478285.

    Returns: int (i16) — the x87 status word (FSTSW), sign-extended.
    """
    # 0x47827d-0x478280: FSTSW word [EBP-2]; MOVSX EAX,word [EBP-2]
    return _i16(_X87_SW.value)


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_00478277 = x87_status_word
