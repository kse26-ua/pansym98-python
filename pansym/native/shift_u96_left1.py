"""shift_u96_left1 — 96-bit (three-dword) left shift by 1, in place.
(Pansym98.exe @ 0x4774d5).

Native address range: 0x4774d5 .. 0x477503 (exclusive end), 46 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void shift_u96_left1(uint *p)   [__cdecl: plain RET,
                   caller cleans]
Frame:             PUSH ESI; PUSH EDI ... POP EDI; POP ESI
Globals touched:   -
Calls:             -
Callers:           0x478649, 0x477530, 0x477ac8

What it does (literal):
      p[0] = u1 * 2
      p[1] = u2 * 2 | (u1 >> 0x1f)
      p[2] = p[2] << 1 | (u2 >> 0x1f)
  where u1 = old p[0], u2 = old p[1] (read before write, per the asm's
  ESI/EDI/ECX staging).


Moved from the flat ``port_sync/FUN_004774d5.py`` to
``pansym/native/shift_u96_left1.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004774d5.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableSequence


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def shift_u96_left1(p: MutableSequence[int]) -> None:
    """Mirror of 0x4774d5..0x477503.

    p: 3-element mutable sequence of u32 (native `uint *`).
    Returns: None (void).
    """
    # 0x4774d9-0x4774e0: MOV EAX,[ESP+4]; PUSH ESI; PUSH EDI;
    #                   MOV ESI,[EAX]   (u1 = p[0]);
    #                   MOV EDI,[EAX+4] (u2 = p[1])
    u1 = _u32(p[0])
    u2 = _u32(p[1])

    # 0x4774e1-0x4774e6: MOV ECX,ESI; ADD ESI,ESI; MOV [EAX],ESI
    #                   (p[0] = u1 * 2)
    p[0] = _u32(u1 * 2)

    # 0x4774e7-0x4774e9: LEA ESI,[EDI + EDI*0x1]; SHR ECX,0x1f
    #                   (carry = u1 >> 0x1f)
    # 0x4774ea: OR ESI,ECX
    # 0x4774f0: MOV [EAX+4],ESI   (p[1] = u2 * 2 | carry)
    p[1] = _u32(u2 * 2 | (u1 >> 0x1F))

    # 0x4774eb-0x4774ec: MOV ECX,[EAX+8]; MOV EDX,EDI
    # 0x4774f1-0x4774f4: SHR EDX,0x1f (carry2 = u2 >> 0x1f);
    #                   SHL ECX,0x1; OR ECX,EDX
    # 0x4774f6: MOV [EAX+8],ECX
    p[2] = _u32((_u32(p[2]) << 1) | (u2 >> 0x1F))

    # 0x4774f7-0x477502: POP EDI; POP ESI; RET
    return


# Backward-compatible alias: the raw translation used the FUN_ name.
FUN_004774d5 = shift_u96_left1
