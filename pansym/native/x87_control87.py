"""x87_control87 — polished from FUN_00478294 (Pansym98.exe @ 0x478294).

Native address range: 0x478294 .. 0x4782b7 (exclusive end), 35 addresses,
1 basic block (Ghidra 12.2).
Native signature:  undefined FUN_00478294()  [frame: PUSH EBP; LEAVE; RET]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ECX; FSTCW [EBP-4]; ...
Globals touched:   - (reads/writes the live x87 control word)
Calls:            -
Callers:          0x476a70

What it does (literal):
  Masked update of the x87 control word, in the shape of the CRT
  _control87(new, mask):
      FSTCW  word [EBP-4]                 ; old control word
      EAX    = param_2  (mask)
      ECX    = param_2
      EAX    = EAX & param_1              ; new bits selected by mask
      ECX    = ~ECX & [EBP-4]             ; old bits where mask is 0
      ECX    = ECX | EAX
      [EBP+0xc] = ECX                     ; through the param_2 stack slot
      FLDCW  word [EBP+0xc]               ; load the new control word
      return MOVSX(old control word)
  i.e. cw = (cw & ~mask) | (new & mask); returns the OLD control word.

Translation notes:
- The Ghidra pseudocode for this function is degenerate (it shows only
  `return (int)in_FPUControlWord` with no parameters and no body); the
  translation therefore follows the ASSEMBLY, which shows the full
  two-argument masked-update sequence.  The two dword parameters are read at
  [EBP+8] and [EBP+0xc]; the result is written back through the [EBP+0xc]
  slot before FLDCW.
- The only caller (FUN_00476a70.py) calls FUN_00478294(param_3_val, 0xffff),
  consistent with (new, mask).
- The x87 control word is modelled by the module-level slot _X87_CW,
  initialised to the architectural post-FINIT value 0x037f (UNRESOLVED:
  the runtime value may differ once the image's initialisation runs; the
  slot is the single point of truth for this module).
- All arithmetic is 16-bit at heart (FSTCW/FLDCW are word ops); the 32-bit
  register dance of the asm only touches the low 16 bits that FLDCW loads.
- POLISH NOTE: function renamed x87_control87 (CRT _control87 shape).  No
  behavioural change.


Moved from the flat ``port_sync/FUN_00478294.py`` to
``pansym/native/x87_control87.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478294.py``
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
    """One unsigned 16-bit slot; models the x87 control word."""

    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _u16(value)


# The x87 control word (architectural register, modelled).
# 0x037f is the architectural default after FINIT; the runtime value is
# UNRESOLVED (depends on image initialisation), this slot is the model's
# single point of truth for this module.
_X87_CW = _U16(0x037F)


def x87_control87(param_1: int, param_2: int) -> int:
    """Mirror of 0x478294..0x4782b7.

    param_1: int (u32) — native new-value dword [EBP+8] (new control bits).
    param_2: int (u32) — native mask dword [EBP+0xc] (1 = take from param_1).
    Returns: int (i16) — the OLD control word (MOVSX of the FSTCW result).
    """
    param_1 = _u16(param_1)
    param_2 = _u16(param_2)

    # 0x47829d-0x4782a0: FSTCW word [EBP-4]  (old control word)
    old = _X87_CW.value

    # 0x4782a1-0x4782b0: EAX = [EBP+0xc] (param_2); ECX = EAX;
    #                   EAX = EAX & [EBP+8] (param_1); ECX = ~ECX & [EBP-4];
    #                   ECX = ECX | EAX; [EBP+0xc] = ECX
    new = _u16((~param_2 & old) | (param_1 & param_2))

    # 0x4782b1-0x4782b3: FLDCW word [EBP+0xc]
    _X87_CW.value = new

    # 0x4782b4-0x4782b7: MOVSX EAX,word [EBP-4]; LEAVE; RET
    return _i16(old)


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_00478294 = x87_control87
