"""fpieee_fill_operand — polished from FUN_00478fb6 (Pansym98.exe @ 0x478fb6).

Native address range: 0x478fb6 .. 0x47912d (exclusive end), 375 addresses,
35 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00478fb6(undefined8 *param_1, int param_2,
                   int param_3)   [cdecl PUSH EBP frame; SUB ESP,0xc;
                   PUSH ESI/EDI]
                   NOTE: Ghidra's `undefined8 *` arithmetic means
                   `*(uint *)(param_1 + 2)` is the dword at BYTE offset 16
                   and `*(undefined2 *)(param_1 + 1)` is at BYTE offset 8.
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc; local_10 (12 bytes)
                   at [EBP-0xc] used only as scratch for fpctxt_load_operand10.
Globals touched:   DAT_00607968 (10-byte constant @ 0x607968 — the source
                   copied for param_3 == 0x11).
Calls:             fpctxt_load_operand10 (0x479322).
Caller:            fpieee_flt_filter (0x478a80).

Translation notes:
- The record written through param_1 has: dword value @ +0, dword @ +4,
  word @ +8, dword tag @ +0x10. param_1 is modeled as a P pointer; the
  writes use _st32/_st16 on the underlying buffer.
- FLD/FSTP float and double moves (param_3 0xd and 0xe) go through the FPU;
  the binary performs binary32/binary64 round-trips (load then store of the
  same width), which is bit-exact, so plain struct pack/unpack is a faithful
  model here.


Moved from the flat ``port_sync/FUN_00478fb6.py`` to
``pansym/native/fpieee_fill_operand.py`` (deep-refactor step 29k,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00478fb6.py``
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

    def __add__(self, n):
        return P(self.buf, self.off + n)


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _ld32(p):
    v = _PTRS.get((id(p.buf), p.off))
    if v is not None:
        return v
    return struct.unpack_from('<i', p.buf, p.off)[0]


def _st32(p, v) -> None:
    if isinstance(v, P):
        _PTRS[(id(p.buf), p.off)] = v
    else:
        _PTRS.pop((id(p.buf), p.off), None)
        struct.pack_into('<I', p.buf, p.off, _u32(v))


def _st16(p, v: int) -> None:
    struct.pack_into('<H', p.buf, p.off, v & 0xFFFF)


DAT_00607968 = bytearray(10)    # 10-byte constant @ 0x607968


def fpieee_fill_operand(param_1, param_2, param_3: int) -> None:
    """Mirror of 0x478fb6..0x47912c.

    param_1: P — record to fill (offsets +0,+4,+8 value, +0x10 tag).
    param_2: P — context pointer; *(param_2+0x14) is the source pointer,
             *(param_2+4) is a dword used by case 9.
    param_3: int — type selector.
    """
    # 0x478fc0-0x478fc9: OR dword [EDI+0x10],1; EAX=[EDI+0x10]
    _st32(param_1 + 0x10, _ld32(param_1 + 0x10) | 1)
    uVar1 = _ld32(param_1 + 0x10)
    # 0x478fcc-0x478fd7: CMP ECX,0xd; JG 0x4790d7; JZ 0x4790c6;
    #                    TEST ECX,ECX; JL 0x479129; CMP ECX,7; JLE 0x4790ab
    if param_3 < 0xE:
        if param_3 == 0xD:
            # 0x4790c6-0x4790d4: [EDI+0x10]=EAX&0xffffffe1; EAX=[ECX+0x14];
            #                   FLD float [EAX]; FSTP float [EDI]
            _st32(param_1 + 0x10, uVar1 & 0xFFFFFFE1)
            src = _ld32(param_2 + 0x14)
            f = struct.unpack_from('<f', src.buf, src.off)[0]
            struct.pack_into('<f', param_1.buf, param_1.off, f)
            return
        if param_3 < 0:
            return
        if param_3 <= 7:
            # 0x4790ab-0x4790c4: [EDI+0x10]=AL&0xe5|4;
            #   puVar2 = fpctxt_load_operand10(local_10, param_2, param_3); goto copy10
            _st32(param_1 + 0x10, uVar1 & 0xFFFFFFE5 | 4)
            from pansym.native.fpctxt_load_operand10 import fpctxt_load_operand10   # native 0x479322
            local_10 = bytearray(12)
            puVar2 = fpctxt_load_operand10(P(local_10), param_2, param_3)
            _copy10(param_1, puVar2)
            return
        # param_3 in 8..0xc
        if param_3 == 8:
            # 0x4790ea: [EDI+0x10]=EAX&0xfffffffe
            _st32(param_1 + 0x10, uVar1 & 0xFFFFFFFE)
            return
        if param_3 == 9:
            # 0x479058-0x4790a5: [EDI+0x10]=AL&0xf7|0x16;
            #   uVar1 = ((*(param_2+4)>>3 & 0xa0) | (*(param_2+4) & 0x100)) >> 5
            _st32(param_1 + 0x10, uVar1 & 0xFFFFFFF7 | 0x16)
            d = _u32(_ld32(param_2 + 4))
            uVar1 = (((d >> 3) & 0xA0) | (d & 0x100)) >> 5
            if uVar1 == 0:
                _st32(param_1, 1)
            elif uVar1 == 1:
                _st32(param_1, 2)
            elif uVar1 == 0x100:
                _st32(param_1, 0)
            else:
                _st32(param_1, 3)
            return
        if param_3 == 10:
            # 0x479040-0x4790a9-ish: [EDI+0x10]=AL&0xe9|8; *(word*)param_1 =
            #   **(word**)(param_2+0x14)
            _st32(param_1 + 0x10, uVar1 & 0xFFFFFFE9 | 8)
            src = _ld32(param_2 + 0x14)
            w = struct.unpack_from('<H', src.buf, src.off)[0]
            _st16(param_1, w)
            return
        if param_3 == 0xB:
            # [EDI+0x10]=AL&0xeb|0xa; *param_1 = **(dword**)(param_2+0x14)
            _st32(param_1 + 0x10, uVar1 & 0xFFFFFFEB | 0xA)
            src = _ld32(param_2 + 0x14)
            _st32(param_1, _ld32(src))
            return
        if param_3 == 0xC:
            # [EDI+0x10]=AL&0xed|0xc; copy two dwords from *(param_2+0x14)
            _st32(param_1 + 0x10, uVar1 & 0xFFFFFFED | 0xC)
            puVar2 = _ld32(param_2 + 0x14)
            _st32(param_1, _ld32(puVar2))
            _st32(param_1 + 4, _ld32(puVar2 + 4))
            return
        return
    # param_3 >= 0xe
    if param_3 == 0xE:
        # 0x479118: [EDI+0x10]=AL&0xe3|2; FLD double [src]; FSTP double [EDI]
        _st32(param_1 + 0x10, uVar1 & 0xFFFFFFE3 | 2)
        src = _ld32(param_2 + 0x14)
        d = struct.unpack_from('<d', src.buf, src.off)[0]
        struct.pack_into('<d', param_1.buf, param_1.off, d)
        return
    # 0x4790d7: SUB ECX,0xe; JZ 0x479118(handled); DEC; JZ 0x479109 (0xf);
    #           DEC; JZ 0x479103 (0x10); DEC; JZ 0x4790f1 (0x11);
    #           SUB ECX,0xe; JNZ 0x479129 (0x1f -> clear bit0); else fall
    if param_3 == 0xF:
        uVar1 = uVar1 & 0xFFFFFFE5 | 4
        _st32(param_1 + 0x10, uVar1)
        puVar2 = _ld32(param_2 + 0x14)
        _copy10(param_1, puVar2)
        return
    if param_3 == 0x10:
        uVar1 = uVar1 & 0xFFFFFFF5 | 0x14
        _st32(param_1 + 0x10, uVar1)
        puVar2 = _ld32(param_2 + 0x14)
        _copy10(param_1, puVar2)
        return
    if param_3 == 0x11:
        # 0x4790f1: AL&=0xe5; ESI=0x607968; AL|=4; [EDI+0x10]=EAX;
        #           MOVSD/MOVSD/MOVSW copy from DAT_00607968
        _st32(param_1 + 0x10, uVar1 & 0xFFFFFFE5 | 4)
        _copy10(param_1, P(DAT_00607968, 0))
        return
    if param_3 == 0x1F:
        # 0x4790ea: [EDI+0x10]=EAX&0xfffffffe
        _st32(param_1 + 0x10, uVar1 & 0xFFFFFFFE)
        return
    return


def _copy10(param_1, puVar2) -> None:
    """LAB_004790fd: *(dword*)param_1=puVar2[0]; *(dword*)(param_1+4)=
    puVar2[1]; *(word*)(param_1+8)=puVar2[2]  (MOVSD/MOVSD/MOVSW = 10 bytes)."""
    _st32(param_1, _ld32(puVar2))
    _st32(param_1 + 4, _ld32(puVar2 + 4))
    _st16(param_1 + 8, struct.unpack_from('<H', puVar2.buf, puVar2.off + 8)[0])
