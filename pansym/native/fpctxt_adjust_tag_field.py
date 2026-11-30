"""fpctxt_adjust_tag_field — polished from FUN_00479275 (Pansym98.exe @
0x479275).

Native address range: 0x479275 .. 0x4792f1 (exclusive end), 124 addresses,
9 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00479275(int param_1, int param_2)
                   [cdecl; PUSH ESI frame; no EBP]
Frame:             PUSH ESI; ...; POP ESI; RET (caller cleans 8 bytes).
Globals touched:   none.
Calls:             fpctxt_set_tag_field (0x4793cb).
Caller:            __UpdateFpCtxt (0x47912d).

Translation notes:
- The (ushort) casts in the pseudocode are materialized by the asm as
  16-bit register ops (AND AX,0xf800): the AND with 0x0000f800 clears the
  upper 16 bits of EAX, so the subtraction/increment below is a 32-bit op
  on a value that is already at most 0xf800.
- The XOR/AND/XOR triple is the native read-modify-write idiom for the
  0x3800 field of *(param_1+4); it is kept verbatim.
- param_1 is modeled as a P pointer (context record); +4 dword, +8 the
  dword whose 2-bit tag fields are updated via fpctxt_set_tag_field.
- param_2 is the repeat count (positive steps the 3-bit operand index up,
  negative steps it down once); it may be negative for the down-adjust
  path.


Moved from the flat ``port_sync/FUN_00479275.py`` to
``pansym/native/fpctxt_adjust_tag_field.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00479275.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

_PTRS = {}                      # (id(buf), off) -> P : dword slot holding a ptr


class P:
    """Native pointer: (emulated buffer, byte offset)."""
    __slots__ = ("buf", "off")

    def __init__(self, buf, off=0):
        self.buf = buf
        self.off = off

    def __add__(self, n: int) -> "P":
        return P(self.buf, self.off + n)


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _ld32(p: P):
    v = _PTRS.get((id(p.buf), p.off))
    if v is not None:
        return v
    return struct.unpack_from('<i', p.buf, p.off)[0]


def _st32(p: P, v) -> None:
    if isinstance(v, P):
        _PTRS[(id(p.buf), p.off)] = v
    else:
        _PTRS.pop((id(p.buf), p.off), None)
        struct.pack_into('<I', p.buf, p.off, _u32(v))


def fpctxt_adjust_tag_field(param_1: P, param_2: int) -> None:
    """Mirror of 0x479275..0x4792f0.

    param_1: P — context record. param_2: int — repeat count (may be
    negative for the down-adjust path).
    """
    # 0x479275-0x47927d: EAX=[ESP+8] (param_2); ESI=[ESP+4] (param_1);
    #                    TEST EAX,EAX; JLE 0x4792c2
    if param_2 <= 0:
        # 0x4792c2: JGE 0x4792ef (param_2 == 0 -> plain return)
        if param_2 < 0:
            # 0x4792c9-0x4792ee: decrement the 0x3800 field, then
            #   fpctxt_set_tag_field(param_1+8, (new_value >> 0xb) & 7, 0)
            from pansym.native.fpctxt_set_tag_field import fpctxt_set_tag_field   # native 0x4793cb
            control = _u32(_ld32(param_1 + 4))
            # AND AX,0xf800; DEC EAX; XOR EAX,ECX; AND EAX,0x3800; XOR EAX,ECX
            new = ((((control & 0xF800) - 1) & 0xFFFFFFFF) ^ control) \
                & 0x3800 ^ control
            _st32(param_1 + 4, new)
            fpctxt_set_tag_field(param_1 + 8, (new >> 0xB) & 7, 0)
        return
    # param_2 > 0: do/while loop (asm 0x479289-0x4792bd)
    from pansym.native.fpctxt_set_tag_field import fpctxt_set_tag_field           # native 0x4793cb
    while True:
        # fpctxt_set_tag_field(param_1+8, (*(param_1+4) >> 0xb) & 7, 3)
        fpctxt_set_tag_field(param_1 + 8,
                             (_u32(_ld32(param_1 + 4)) >> 0xB) & 7, 3)
        control = _u32(_ld32(param_1 + 4))
        param_2 = param_2 - 1                        # DEC EBX
        # AND CX,0xf800; ADD ECX,0x800; XOR; AND 0x3800; XOR
        new = ((((control & 0xF800) + 0x800) & 0xFFFFFFFF) ^ control) \
            & 0x3800 ^ control
        _st32(param_1 + 4, new)
        if param_2 != 0:                             # JNZ 0x479289
            continue
        break
    return


# Native-name alias: the clean __UpdateFpCtxt module (0x47912d) imports
# this module's function under its export name.
FUN_00479275 = fpctxt_adjust_tag_field
