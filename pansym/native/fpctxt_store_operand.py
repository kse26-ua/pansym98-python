"""fpctxt_store_operand — polished from FUN_00479166 (Pansym98.exe @ 0x479166).

Native address range: 0x479166 .. 0x479275 (exclusive end), 271 addresses,
29 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00479166(int param_1, int *param_2, int param_3)
                   [cdecl PUSH EBP frame; PUSH ESI/EDI]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI; PUSH EDI; ...;
                   POP EDI; POP ESI; POP EBP; RET.
Globals touched:   none.
Calls:             fpctxt_store_operand10 (0x47935a).
Caller:            __UpdateFpCtxt (0x47912d).

Translation notes:
- param_1 is a pointer to a context record: +4 control dword, +5 byte,
  +0x14 a pointer to the destination storage. It is modeled as a P
  pointer; the record's pointer slot is resolved through the _PTRS side
  table.
- param_2 is a pointer to the source value (1, 2 or 3 dwords wide
  depending on param_3).
- FLD/FSTP double (param_3 == 0xe) and FLD/FSTP float (param_3 == 0xd,
  in fpctxt_store_operand10's family) are same-width FPU moves:
  bit-exact, modeled with struct pack/unpack.


Moved from the flat ``port_sync/FUN_00479166.py`` to
``pansym/native/fpctxt_store_operand.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00479166.py``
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


def _st16(p: P, v: int) -> None:
    struct.pack_into('<h', p.buf, p.off,
                     ((v & 0xFFFF) - 0x10000) if v & 0x8000 else v & 0xFFFF)


def _rd8(p: P) -> int:
    return p.buf[p.off]


def _wr8(p: P, v: int) -> None:
    p.buf[p.off] = v & 0xFF


def fpctxt_store_operand(param_1: P, param_2: P, param_3: int) -> None:
    """Mirror of 0x479166..0x479274.

    param_1: P — context record (+4 control dword, +5 byte, +0x14 dest ptr).
    param_2: P — source value (1, 2 or 3 dwords wide per param_3).
    param_3: int — type selector.
    """
    # 0x47916c-0x479179: EAX=[EBP+0x10] (param_3); CMP EAX,0xc; JG 0x479238;
    #                    JZ 0x479223; TEST EAX,EAX; JL ret; CMP EAX,7;
    #                    JLE 0x479212
    if param_3 < 0xD:
        if param_3 == 0xC:
            # 0x479223-0x479235: piVar2=*(param_1+0x14);
            #   piVar2[0]=param_2[0]; piVar2[1]=param_2[1]
            dst = _ld32(param_1 + 0x14)
            _st32(dst, _ld32(param_2))
            _st32(dst + 4, _ld32(param_2 + 4))
            return
        if param_3 < 0:
            return
        if param_3 < 8:
            # 0x479212-0x47921e: fpctxt_store_operand10(param_1, param_3, param_2)
            from pansym.native.fpctxt_store_operand10 import fpctxt_store_operand10   # native 0x47935a
            fpctxt_store_operand10(param_1, param_3, param_2)
            return
        if param_3 == 9:
            # 0x4791c7-0x47920d: iVar1 = *param_2
            src_dword = _ld32(param_2)
            if src_dword == 0:
                # CH&=0xfa; CH|=0x40
                control = _u32(_ld32(param_1 + 4)) & 0xFFFFFAFF | 0x4000
                _st32(param_1 + 4, control)
            elif src_dword == 1:
                # byte (param_1+5) &= 0xba
                _wr8(param_1 + 5, _rd8(param_1 + 5) & 0xBA)
                return
            elif src_dword == 2:
                # CH&=0xbb; CH|=1
                control = _u32(_ld32(param_1 + 4)) & 0xFFFFBBFF | 0x100
                _st32(param_1 + 4, control)
            elif src_dword == 3:
                # byte (param_1+5) |= 0x45
                _wr8(param_1 + 5, _rd8(param_1 + 5) | 0x45)
                return
            else:
                return
            return
        if param_3 == 10:
            # 0x4791b3-0x4791c2: **(word**)(param_1+0x14) = (short)*param_2
            dst = _ld32(param_1 + 0x14)
            _st16(dst, _ld32(param_2) & 0xFFFF)
            return
        if param_3 == 0xB:
            # 0x47919c-0x4791ab: **(dword**)(param_1+0x14) = *param_2
            dst = _ld32(param_1 + 0x14)
            _st32(dst, _ld32(param_2))
            return
        return
    # 0x479238: SUB EAX,0xd; JZ 0x479264 (0xd); DEC; JZ 0x479255 (0xe);
    #           DEC; JZ 0x479246 (0xf/0x10); JNZ ret
    if param_3 == 0xD:
        dst = _ld32(param_1 + 0x14)
        _st32(dst, _ld32(param_2))
        return
    if param_3 == 0xE:
        # 0x479255: FLD double [param_2]; FSTP double [*(param_1+0x14)]
        dst = _ld32(param_1 + 0x14)
        d = struct.unpack_from('<d', param_2.buf, param_2.off)[0]
        struct.pack_into('<d', dst.buf, dst.off, d)
        return
    if param_3 in (0xF, 0x10):
        # 0x479246-0x479258: MOVSD/MOVSD/MOVSW copy of 10 bytes
        dst = _ld32(param_1 + 0x14)
        _st32(dst, _ld32(param_2))
        _st32(dst + 4, _ld32(param_2 + 4))
        w = struct.unpack_from('<H', param_2.buf, param_2.off + 8)[0]
        _st16(dst + 8, w)
        return
    return


# Native-name alias: the clean __UpdateFpCtxt module (0x47912d) imports
# this module's function under its export name.
FUN_00479166 = fpctxt_store_operand
