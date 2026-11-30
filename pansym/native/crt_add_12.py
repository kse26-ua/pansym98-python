"""crt_add_12 (add_u96_carry) — 96-bit (three-dword) accumulate. Native 0x477477.

Native address range: 0x477477 .. 0x4774d5 (exclusive end), 94 addresses,
10 basic blocks (Ghidra 12.2).
Native signature:  void __cdecl add_u96_carry(u32 *acc, const u32 *addend)
                   [__cdecl: ADD ESP,0xc after each call, caller cleans]
Frame:             PUSH ESI; PUSH EDI ... POP EDI; POP ESI
Globals touched:   -
Calls:             add_u32_carry (0x477456)
Callers:           0x477530, 0x477ac8

Semantics (literal):
  Visual Studio 2003 Release CRT helper: acc[0..2] += addend[0..2], carry
  propagated through add_u32_carry (32-bit add-with-carry-out):
    - add low dwords into acc[0]; on carry add 1 into acc[1],
      on another carry increment acc[2]
    - add middle dwords into acc[1]; on carry increment acc[2]
    - add high dwords into acc[2] (final carry discarded)

Translation notes:
- acc / addend are modelled as indexable 3-element u32 sequences
  (native dword triples).  The out-slot writes of add_u32_carry go through
  a _U32 cell per call, written back into the sequence — this mirrors the
  by-pointer semantics exactly.


Moved from the flat ``port_sync/___add_12.py`` to
``pansym/native/crt_add_12.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``___add_12.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableSequence, Sequence

from pansym.native.add_u32_carry import _U32, add_u32_carry


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def add_u96_carry(acc: MutableSequence[int], addend: Sequence[int]) -> None:
    """Mirror of 0x477477..0x4774d5.

    acc:    3-element mutable sequence of u32 (native `undefined4 *`).
    addend: 3-element sequence of u32 (native `undefined4 *`, read-only).
    Returns: None (void).
    """
    # 0x477477-0x47747d: PUSH ESI; MOV ESI,[ESP+8] (acc); PUSH EDI;
    #                    MOV EDI,[ESP+0x10] (addend)
    # 0x47747e-0x477489: PUSH ESI; PUSH [EDI]; PUSH [ESI];
    #                   CALL 0x477456; ADD ESP,0xc
    cell = _U32(acc[0])
    carry = add_u32_carry(acc[0], addend[0], cell)
    acc[0] = cell.value
    # 0x47748e: TEST EAX,EAX; JZ 0x4774a9
    if _u32(carry) != 0:
        # 0x477494-0x47749f: LEA EAX,[ESI+4]; PUSH EAX; PUSH 1;
        #                   PUSH [EAX]; CALL 0x477456; ADD ESP,0xc
        cell = _U32(acc[1])
        carry = add_u32_carry(acc[1], 1, cell)
        acc[1] = cell.value
        # 0x4774a4: TEST EAX,EAX; JZ 0x4774a9
        if _u32(carry) != 0:
            # 0x4774a6: INC dword [ESI+8]   (acc[2] += 1)
            acc[2] = _u32(acc[2] + 1)

    # 0x4774a9-0x4774b6: LEA EAX,[ESI+4]; PUSH EAX; PUSH [EDI+4];
    #                   PUSH [EAX]; CALL 0x477456; ADD ESP,0xc
    cell = _U32(acc[1])
    carry = add_u32_carry(acc[1], addend[1], cell)
    acc[1] = cell.value
    # 0x4774bb: TEST EAX,EAX; JZ 0x4774c1
    if _u32(carry) != 0:
        # 0x4774bd: INC dword [ESI+8]
        acc[2] = _u32(acc[2] + 1)

    # 0x4774c1-0x4774ce: LEA EAX,[ESI+8]; PUSH EAX; PUSH [EDI+8];
    #                   PUSH [EAX]; CALL 0x477456; ADD ESP,0xc
    cell = _U32(acc[2])
    add_u32_carry(acc[2], addend[2], cell)
    acc[2] = cell.value

    # 0x4774d3-0x4774d4: POP EDI; POP ESI; RET
    return


# Backward-compatible alias: the raw translation used the CRT helper name.
___add_12 = add_u96_carry
