"""shift_u96_right1 — 96-bit (three-dword) LOGICAL right shift by 1, in place.
(Pansym98.exe @ 0x477503).

Native address range: 0x477503 .. 0x477530 (exclusive end), 45 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void shift_u96_right1(uint *p)   [__cdecl: plain RET,
                   caller cleans]
Frame:             PUSH ESI; PUSH EDI ... POP EDI; POP ESI
Globals touched:   -
Calls:             -
Callers:           0x478649, 0x477ac8

What it does (literal):
  SHR throughout, no sign propagation:
      p[1] = (old p[1] >> 1) | (old p[2] << 0x1f)
      p[2] =  old p[2] >> 1
      p[0] = (old p[0] >> 1) | (old p[1] << 0x1f)
  The asm writes [EAX+4] first, then [EAX+8], then [EAX]; the ECX/EDX/
  ESI/EDI staging preserves the old-dword reads, so the sequential
  Python model stages old values first (done below).


Moved from the flat ``port_sync/FUN_00477503.py`` to
``pansym/native/shift_u96_right1.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00477503.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableSequence


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def shift_u96_right1(p: MutableSequence[int]) -> None:
    """Mirror of 0x477503..0x477530.

    p: 3-element mutable sequence of u32 (native `uint *`).
    Returns: None (void).
    """
    # 0x477507-0x47750e: MOV EAX,[ESP+4]; PUSH ESI; PUSH EDI;
    #                   MOV EDX,[EAX+8] (old p[2]);
    #                   MOV ECX,[EAX+4] (old p[1]);
    #                   MOV ESI,EDX; MOV EDI,ECX
    d2 = _u32(p[2])     # native EDX
    d1 = _u32(p[1])     # native ECX / EDI (old)
    d0 = _u32(p[0])     # read later at 0x477512 into ECX

    # 0x47750f-0x477514: SHL ESI,0x1f; SHR ECX,0x1; OR ECX,ESI;
    #                   MOV [EAX+4],ECX
    p[1] = _u32((d1 >> 1) | _u32(d2 << 0x1F))

    # 0x477512: MOV ECX,[EAX] (old p[0])
    # 0x47751e-0x477522: SHL EDI,0x1f; SHR ECX,0x1; OR ECX,EDI
    # 0x477526: MOV [EAX],ECX
    p[0] = _u32((d0 >> 1) | _u32(d1 << 0x1F))

    # 0x477523: SHR EDX,0x1
    # 0x477525: MOV [EAX+8],EDX
    p[2] = _u32(d2 >> 1)

    # 0x477527-0x477530: POP EDI; POP ESI; RET
    return


# Backward-compatible alias: the raw translation used the FUN_ name.
FUN_00477503 = shift_u96_right1
