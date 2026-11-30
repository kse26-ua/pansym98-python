"""x87_status_word_clear — polished from FUN_00478285 (Pansym98.exe @ 0x478285).

Native address range: 0x478285 .. 0x478294 (exclusive end), 15 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_00478285()  [frame: PUSH EBP; LEAVE; RET]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX; FNSTSW [EBP-2]; FNCLEX; ...
Globals touched:   - (reads/clears the live x87 status word)
Calls:            -
Caller:           0x477d87

What it does (literal):
  Identical to x87_status_word but with a no-wait status store plus
  exception clear:
      FNSTSW word [EBP-2]     ; store status word (pre-clear value)
      FNCLEX                  ; clear x87 exception flags + condition codes
      MOVSX  EAX, word [EBP-2]
  Returns the PRE-clear status word.

Translation notes:
- See FUN_00478277.py for the status-word slot convention.  This module
  keeps its own slot (project convention for per-module global modelling);
  the FNCLEX effect is modelled architecturally: FCLEX clears the six
  exception flags (bits 0-5), SF (bit 6), ES (bit 7) and the condition codes
  C0/C3/C2 (bits 8, 12, 14) -> mask ~0x45ff on the 16-bit word.
- POLISH NOTE: function renamed x87_status_word_clear.  No behavioural
  change.


Moved from the flat ``port_sync/FUN_00478285.py`` to
``pansym/native/x87_status_word_clear.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478285.py``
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

# FCLEX clears exception flags (0x00ff) and C0|C3|C2 (0x4500).
_FCLEX_CLEAR = 0x45FF


def x87_status_word_clear() -> int:
    """Mirror of 0x478285..0x478294.

    Returns: int (i16) — the x87 status word BEFORE the FNCLEX clear.
    """
    # 0x47828b-0x47828e: FNSTSW word [EBP-2] (pre-clear value)
    old = _X87_SW.value
    # 0x47828f-0x478291: FNCLEX — clear exception flags and condition codes.
    _X87_SW.value = _u16(_X87_SW.value & ~_FCLEX_CLEAR)
    # 0x478292-0x478294: MOVSX EAX,word [EBP-2]; LEAVE; RET
    return _i16(old)


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_00478285 = x87_status_word_clear
