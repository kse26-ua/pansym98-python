"""fpctxt_store_operand10 — polished from FUN_0047935a (Pansym98.exe @
0x47935a).

Native address range: 0x47935a .. 0x4793cb (exclusive end), 113 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0047935a(int param_1, int param_2, int *param_3)
                   [caller cleans 12 bytes; CALL followed by ADD ESP,0xc]
Frame:             PUSH EBX / PUSH ESI / PUSH EDI only (no EBP frame)
Globals touched:   none
Calls:             fpctxt_set_tag_field (0x4793cb)
Caller:            fpctxt_store_operand (0x479166)

Translation notes:
- EBX = [ESP+0x8] after one push = param_1 (record base); [ESP+0xc] =
  param_2; [ESP+0x18] after three pushes = param_3.  Matches Ghidra's
  decompiled parameter order.
- param_2 is recomputed as ((*(uint*)(param_1+4) >> 11) & 7) + param_2;
  SHR is logical; the ADD wraps mod 2**32 and JS tests the wrapped sign.
  Signed bounds: 0 <= param_2 < 8, else immediate return.
- The 10-byte copy at 0x479386-0x47938f (MOVSD x2 + MOVSW) writes FROM
  param_3 TO param_1 - param_2*10 + 0x62 (destination EDI).  Both are
  modeled as P pointers (byte buffer + offset).
- The word examined at 0x479390 (MOV SI,[ECX+0x8]; AND ESI,0x7fff) is
  the low 16 bits of the dword param_3[2]; the AND discards ESI's upper
  bits (leftover pointer high-half after the string-op increments), so a
  plain 16-bit read masked with 0x7fff is exact.
- The SETZ/DEC/AND/INC/INC chain computes, in 32-bit wrap:
    iVar1 = (((bits == 0x7fff) - 1) & 0xfffffffe) + 2
  which is 2 when bits == 0x7fff and 0 otherwise (0xfffffffe + 2 wraps
  to 0).  No formula substitution made — the chain is mirrored literally.
- fpctxt_set_tag_field is called as fpctxt_set_tag_field(param_1 + 8,
  param_2, iVar1); ADD ESP,0xc cleans the three pushed arguments (cdecl).


Moved from the flat ``port_sync/FUN_0047935a.py`` to
``pansym/native/fpctxt_store_operand10.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0047935a.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _rd32u(p) -> int:
    """Little-endian dword read through a P, as an unsigned 32-bit value."""
    return struct.unpack_from('<I', p.buf, p.off)[0]


def fpctxt_store_operand10(param_1, param_2: int, param_3) -> None:
    """Mirror of 0x47935a..0x4793ca.

    param_1: P — record base (>= 0x6c bytes); native `int param_1` used
             as a pointer.
    param_2: int32 index adjustment (native `int`).
    param_3: P — source operand record (>= 10 bytes), native `int *`.
    Returns: None (void).
    """
    # 0x47935f-0x47936e: MOV EAX,[EBX+0x4]; SHR EAX,0xb; AND EAX,0x7;
    #                    ADD EAX,[ESP+0xc]   (param_2 recomputed)
    param_2 = _i32(((_rd32u(param_1 + 4) >> 11) & 7) + param_2)

    # 0x479370: JS 0x4793c9  (signed: param_2 < 0 -> return)
    # 0x479372-0x479374: CMP EAX,0x8; JGE 0x4793c9  (param_2 >= 8 -> return)
    if 0 <= param_2 < 8:
        # 0x47937a-0x479383: LEA ECX,[EAX+EAX*4]; SHL ECX,0x1 (=*10);
        #                    SUB EDI,ECX; ADD EDI,0x62
        #   (EDI = param_1 - param_2*10 + 0x62, the destination)
        dest = param_1 + (0x62 - param_2 * 10)

        # 0x479386-0x47938f: MOV ESI,ECX (param_3); MOVSD x2; MOVSW —
        #                    copy 10 bytes param_3 -> dest
        dest.buf[dest.off:dest.off + 10] = param_3.buf[param_3.off:param_3.off + 10]

        # 0x479390-0x479396: MOV SI,[ECX+0x8]; MOV EDX,0x7fff; AND ESI,EDX
        bits = struct.unpack_from('<H', param_3.buf, param_3.off + 8)[0] & 0x7FFF

        # 0x479397: JZ 0x4793a7  ((bits & 0x7fff) == 0)
        if bits == 0:
            # 0x4793a7-0x4793b1: CMP [ECX],0; JNZ 0x4793b6;
            #                    CMP [ECX+4],0; JNZ 0x4793b6
            if _rd32u(param_3) == 0 and _rd32u(param_3 + 4) == 0:
                # 0x4793a7-0x4793ae: PUSH 0x1 ; (JMP 0x4793b8)
                tag_bits = 1
            else:
                # 0x4793b6: PUSH 0x2
                tag_bits = 2
        else:
            # 0x479399-0x4793a5: XOR ECX,ECX; CMP ESI,EDX; SETZ CL;
            #                    DEC ECX; AND ECX,0xfffffffe; INC ECX; INC ECX
            ecx = 1 if bits == 0x7FFF else 0
            ecx = _i32(ecx - 1)
            ecx = ecx & 0xFFFFFFFE
            ecx = _i32(ecx + 1)
            ecx = _i32(ecx + 1)
            tag_bits = ecx

        # 0x4793b8-0x4793c3: ADD EBX,0x8; PUSH ECX (tag_bits); PUSH EAX
        #                    (param_2); PUSH EBX (param_1+8);
        #                    CALL 0x4793cb; ADD ESP,0xc
        from pansym.native.fpctxt_set_tag_field import fpctxt_set_tag_field   # native 0x4793cb
        fpctxt_set_tag_field(param_1 + 8, param_2, tag_bits)

    # 0x4793c9 (fall-through / early exit): POPs; RET
    return
