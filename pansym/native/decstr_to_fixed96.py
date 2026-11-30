"""decstr_to_fixed96 — decimal-string-to-96-bit-fixed-point conversion.
(Pansym98.exe @ 0x477530).

Native address range: 0x477530 .. 0x4775f7 (exclusive end), 199 addresses,
16 basic blocks (Ghidra 12.2).
Native signature:  void decstr_to_fixed96(char *s, int n, uint *acc)
                   [__cdecl: ADD ESP,0x1c in the loop, caller cleans]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x10;
                   PUSH EBX/ESI/EDI ... POP EDI/ESI/EBX; LEAVE; RET
Globals touched:   -
Calls:             add_u96_carry (0x477477); shift_u96_left1 (0x4774d5)
Caller:           0x4775f7

What it does (literal):
  acc is a three-dword accumulator (modelled as 3 u32 slots); s points
  at n signed chars (n also reused as the loop counter in the
  [EBP+0x10] arg slot).
    1. acc[0..2] = 0; exp = 0x404e.
    2. Per character c (MOVSX — sign-extended byte):
         save = acc[0..2]
         shift_u96_left1(acc) x2          (acc <<= 2)
         add_u96_carry(acc, save)         (acc = acc*4 + save = save*5)
         shift_u96_left1(acc)             (acc <<= 1)
         add_u96_carry(acc, {c,0,0})      (acc = save*10 + c)
       i.e. acc = acc*10 + c per char.
    3. Normalize: while acc[2] == 0:
         acc[2] = acc[1] >> 0x10
         acc[1] = acc[0] >> 0x10 | acc[1] << 0x10
         acc[0] = acc[0] << 0x10
         exp += 0xfff0                  (== exp -= 16)
    4. Normalize: while (acc[2] & 0x8000) == 0:
         shift_u96_left1(acc)             (acc <<= 1)
         exp += 0xffff                    (== exp -= 1)
    5. *(u16*)((byte*)acc + 10) = (u16)exp
       — i.e. the HIGH word of acc[2] is overwritten with the low
       16 bits of exp (the binary exponent).

Translation notes:
- The asm reuses the [EBP+0x10] argument slot as the loop counter
  (MOV [EBP+0x10],EAX ... DEC [EBP+0x10]; JNZ).  Modelled with a local.
- Loop-entry test in the asm is `CMP EAX,0; JBE` (unsigned <=), i.e. the
  loop is skipped only when n == 0; the pseudocode renders this as
  `if (n != 0)`.  Code below follows both (equivalent for all values
  except the never-passed negative-as-unsigned case, where the asm would
  loop 2^32-n times — the pseudocode would too; the loop body is
  identical, so the difference is only iteration count).
- The char read is MOVSX (sign-extending); a byte >= 0x80 yields a
  negative addend, exactly as in the binary.
- Step 5 writes only 16 bits at byte offset +10 (high word of acc[2]);
  the low word of acc[2] is preserved.
- POLISH NOTE: function renamed decstr_to_fixed96; callees wired to
  their polished names; no behavioural change.


Moved from the flat ``port_sync/FUN_00477530.py`` to
``pansym/native/decstr_to_fixed96.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00477530.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableSequence, Sequence, Union

from pansym.native.crt_add_12 import add_u96_carry            # native 0x477477 (clean)
from pansym.native.shift_u96_left1 import shift_u96_left1       # native 0x4774d5 (clean)


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def decstr_to_fixed96(s: Union[bytes, Sequence[int]],
                      n: int,
                      acc: MutableSequence[int]) -> None:
    """Mirror of 0x477530..0x4775f7 (see docstring).

    s:   sequence of int (each a signed byte value) or bytes — native
         `char *`, advanced one element per iteration.
    n:   int (i32) — native `int n`, char count.
    acc: mutable 3+ element sequence of u32 (native `uint *`); the
         high word of element [2] receives the exponent at the end.
    Returns: None (void).
    """
    # 0x477530-0x477544: frame setup; MOV EAX,[EBP+0xc] (n);
    #                   XOR EDX,EDX; CMP EAX,EDX; MOV [EBP-4],0x404e
    exp = _i32(0x404E)
    # 0x477547-0x477551: MOV [EBX],EDX; MOV [EBX+4],EDX; MOV [EBX+8],EDX
    acc[0] = 0
    acc[1] = 0
    acc[2] = 0

    # 0x477553: JBE 0x475a4  (skip loop if n <=u 0; see docstring)
    if _u32(n) > 0:
        # 0x477555-0x477559: MOV [EBP+0x10],EAX (counter = n);
        #                   MOV ESI,EBX; LEA EDI,[EBP-0x10]
        counter = _u32(n)
        idx = 0    # s cursor (INC [EBP+8] in the asm)
        while True:
            # 0x47757a-0x477581: MOVSD x3 — save0/save1/save2 =
            #                    acc[0..2] (saved copy)
            save0 = _u32(acc[0])
            save1 = _u32(acc[1])
            save2 = _u32(acc[2])

            # 0x477583-0x47586: PUSH EBX; CALL 0x4774d5  (acc <<= 1)
            shift_u96_left1(acc)
            # 0x47587-0x47589: PUSH EBX; CALL 0x4774d5  (acc <<= 1)
            shift_u96_left1(acc)
            # 0x4758a-0x47592: LEA EAX,[EBP-0x10]; PUSH EAX; PUSH EBX;
            #                  CALL add_u96_carry   (acc += saved)
            add_u96_carry(acc, [save0, save1, save2])
            # 0x47593-0x47595: PUSH EBX; CALL 0x4774d5  (acc <<= 1)
            shift_u96_left1(acc)

            # 0x47596-0x4759f: EAX = [EBP+8] (s);
            #   AND [EBP-0xc],0; AND [EBP-0x8],0; MOVSX EAX,byte [EAX];
            #   MOV [EBP-0x10],EAX
            save1 = 0
            save2 = 0
            b = s[idx]
            if isinstance(b, bytes):          # allow raw-bytes input
                b = b[0]
            save0 = _i32(_i32(b) << 24 >> 24)   # MOVSX of the byte
            # 0x475a0-0x475a8: LEA EAX,[EBP-0x10]; PUSH EAX; PUSH EBX;
            #                  CALL add_u96_carry; ADD ESP,0x1c
            add_u96_carry(acc, [save0, save1, save2])

            # 0x475ab-0x475b1: INC [EBP+8]; DEC [EBP+0x10]; JNZ 0x47557
            idx += 1
            counter = _u32(counter - 1)
            if counter == 0:
                break

    # 0x475a4: XOR EDX,EDX; CMP [EBX+8],EDX; JNZ 0x475d1
    while _u32(acc[2]) == 0:
        # 0x475b4-0x475c1: ECX = [EBX+4]; EAX = ECX; SHR EAX,0x10;
        #                  [EBX+8] = EAX
        acc[2] = _u32(acc[1]) >> 0x10
        # 0x475c2-0x475c8: EAX = [EBX]; ESI = EAX; SHR ESI,0x10;
        #                  ECX <<= 0x10; ESI |= ECX
        # 0x475cf-0x475d1: EAX <<= 0x10
        d0 = _u32(acc[0])
        d1 = _u32(acc[1])
        acc[1] = _u32((d0 >> 0x10) | _u32(d1 << 0x10))
        acc[0] = _u32(d0 << 0x10)
        # 0x475cb: ADD [EBP-4],0xfff0
        exp = _i32(exp + 0xFFF0)

    # 0x475d1-0x475d6: MOV ESI,0x8000; TEST [EBX+8],ESI; JNZ 0x475eb
    while (_u32(acc[2]) & 0x8000) == 0:
        # 0x475dc-0x475e1: PUSH EBX; CALL 0x4774d5 (acc <<= 1)
        shift_u96_left1(acc)
        # 0x475e2: ADD [EBP-4],0xffff
        exp = _i32(exp + 0xFFFF)

    # 0x475eb-0x475f3: MOV AX,[EBP-4]; MOV [EBX+0xa],AX
    #                  — 16-bit store at byte offset +10 (high word of
    #                  acc[2]); low word of acc[2] preserved.
    d2 = _u32(acc[2])
    acc[2] = _u32((d2 & 0x0000FFFF) | ((_u32(exp) & 0xFFFF) << 16))
    return


# Backward-compatible alias: the raw translation used the FUN_ name.
FUN_00477530 = decstr_to_fixed96
