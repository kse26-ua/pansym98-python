"""add_u32_carry — 32-bit unsigned add with carry-out. Native 0x477456.

Native address range: 0x477456 .. 0x477477 (exclusive end), 33 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  uint __cdecl add_u32_carry(uint a, uint b, uint *out)
                   [__cdecl: plain RET, caller cleans]
Frame:             PUSH ESI ... POP ESI
Globals touched:   -
Calls:             -
Callers:           0x478649, 0x477477 (add_u96_carry), 0x476404

Semantics (literal):
  *out = a + b (mod 2^32); returns 1 if the sum wrapped (unsigned carry),
  else 0.  The carry test is the standard double compare in the asm:
    CMP ECX,EDX; JC carry   (sum < a)
    CMP ECX,ESI; JNC done   (sum >= b -> no carry); else carry

Translation notes:
- The pseudocode renders the same test as `(uVar1 < a) || (uVar1 < b)`;
  both forms agree (unsigned wrap detected iff the sum is below at least
  one operand).  Code below follows both.
- out is a uint* out-slot; modelled with a _U32 cell.


Moved from the flat ``port_sync/FUN_00477456.py`` to
``pansym/native/add_u32_carry.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00477456.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


class _U32:
    """One unsigned 32-bit slot; models a native `uint *` out-parameter."""

    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value: int = _u32(value)


def add_u32_carry(a: int, b: int, out: _U32) -> int:
    """Mirror of 0x477456..0x477477.

    a:   int (u32) — first operand (native EDX).
    b:   int (u32) — second operand (native ESI).
    out: _U32 — native `uint *out` (receives the sum).
    Returns: int — 1 on unsigned carry, else 0.
    """
    a = _u32(a)
    b = _u32(b)

    # 0x47745c-0x47745d: XOR EAX,EAX (carry = 0)
    carry = 0
    # 0x47745e: LEA ECX,[EDX + ESI*0x1]  (total = a + b)
    total = _u32(a + b)
    # 0x477461-0x477464: CMP ECX,EDX; JC 0x47746c (carry)
    if total >= a:
        # 0x477466-0x477468: CMP ECX,ESI; JNC 0x47746f (no carry)
        if total < b:
            # 0x47746a-0x47746b: PUSH 0x1; POP EAX (carry = 1)
            carry = 1
        # else fall through with carry = 0
    else:
        carry = 1

    # 0x47746f-0x477476: MOV EDX,[ESP+0x10] (out); POP ESI;
    #                    MOV [EDX],ECX; RET
    out.value = total
    return _u32(carry)


# Backward-compatible alias: the raw translation used the Ghidra name.
FUN_00477456 = add_u32_carry
