"""fpctxt_set_tag_field — polished from FUN_004793cb (Pansym98.exe @
0x4793cb).

Native address range: 0x4793cb .. 0x4793ec (exclusive end), 33 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void FUN_004793cb(uint *param_1, char param_2, int param_3)
                   [caller cleans 12 bytes of arguments]
Frame:             none (args read directly off the stack; PUSH 0x3 / POP EAX
                   is a constant load, no frame)
Globals touched:   none
Calls:             none
Callers:           fpctxt_store_operand10 (0x47935a),
                   fpctxt_adjust_tag_field (0x479275)

Translation notes:
- Shift count: LEA ECX,[EAX+EAX*1] doubles param_2 (wraps mod 2**32); the
  subsequent SHL instructions mask the count to 5 bits (x86 semantics,
  CL & 0x1f).  Modelled as s = (2 * param_2) & 0x1f.
- *param_1 = (param_3 << s) & (3 << s) | ~(3 << s) & *param_1 — a 2-bit
  tag-field insert into the dword at param_1.  Mirrored literally as the
  AND/OR/NOT chain; the shifts and NOT are all 32-bit (NOT EAX keeps 32
  bits; Python ~ is unbounded, so mask explicitly).
- The destination pointer param_1 is modeled as a P pointer; native
  pointer arithmetic is done by the caller (e.g. param_1 + 8).


Moved from the flat ``port_sync/FUN_004793cb.py`` to
``pansym/native/fpctxt_set_tag_field.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004793cb.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct


class P:
    """Native pointer: (emulated buffer, byte offset)."""
    __slots__ = ("buf", "off")

    def __init__(self, buf, off=0):
        self.buf = buf
        self.off = off

    def __add__(self, n: int) -> "P":
        return P(self.buf, self.off + n)


def _rd32(p: P) -> int:
    """Little-endian dword read through a P (unaligned-safe)."""
    return struct.unpack_from('<I', p.buf, p.off)[0]


def _wr32(p: P, val: int) -> None:
    """Little-endian dword write through a P, value wrapped to 32 bits."""
    struct.pack_into('<I', p.buf, p.off, val & 0xFFFFFFFF)


def fpctxt_set_tag_field(dest: P, shift_sel: int, tag_bits: int) -> None:
    """Mirror of 0x4793cb..0x4793eb.

    dest:      P — dword holding the 2-bit-per-operand tag fields.
    shift_sel: int8-ish shift selector (native `char param_2`); the field
               is inserted at bit offset 2*shift_sel.
    tag_bits:  int32 value bits (native `int param_3`); only the low 2
               bits land in the field.
    Returns: None (void).
    """
    # 0x4793cb-0x4793d4: MOV EAX,[ESP+0x8] (param_2); MOV EDX,[ESP+0xc]
    #                    (param_3); PUSH 0x3; LEA ECX,[EAX+EAX*1];
    #                    POP EAX; SHL EAX,CL; SHL EDX,CL
    s = (2 * shift_sel) & 0x1F            # SHL count mask (x86: CL & 0x1f)
    mask = (3 << s) & 0xFFFFFFFF          # uVar1 = 3 << (shift_sel*2 & 0x1f)
    field = (tag_bits << s) & 0xFFFFFFFF

    # 0x4793d5-0x4793e9: MOV ECX,[ESP+0x4] (param_1); AND EDX,EAX;
    #                    NOT EAX; AND EAX,[ECX]; OR EDX,EAX; MOV [ECX],EDX
    field = field & mask
    keep = (~mask) & 0xFFFFFFFF
    keep = keep & _rd32(dest)
    field = field | keep
    _wr32(dest, field)

    # 0x4793eb: RET
    return
