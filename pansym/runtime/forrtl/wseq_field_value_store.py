"""wseq_field_value_store (FUN_00453b60) — FORRTL wseq field-value
decode/store helper: decodes one field through FUN_0045a4d0 into the
output descriptor frame and stores 1/2/4/8 bytes per the item code
(floating path via __ftol, integer path with sign-extend for code 0x11).

Native address range: 0x453b60 .. 0x453da9 (exclusive end), 585 addresses,
36 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00453b60(int *param_1,int *param_2,int param_3,
                    int param_4)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x18; PUSH EBX/ESI/EDI.
Globals touched:   DAT_0047ba7c / DAT_0047b980 (format tables, bytes
                   embedded from the PE image).
Calls:             FUN_0045a4d0, FUN_0046f6b0 (__ftol).
Callers:           0x452cd0.

Translation notes:
- Field-value decode/store helper: param_1 is the iVar4 dword table
  block (tab[off>>2]) whose slot 0 is the unit cb (_UCB); param_2 the
  descriptor record (list; param_2[0] = data pointer cursor, param_2[2]
  = item code); param_3 the local_44 field-width short (0 -> width 0);
  param_4 the raw output frame (bytearray) receiving the format
  descriptor at +0x38..+0x50.
- Table choice by cb[0x120] bit 0x800 (via tab[0], the cb).  Flags
  (tab[8] = +0x20) bit 1 or 0x200 -> return 0.  Bit 2 -> descriptor
  |= 0x4000000 at +0x4c and a bare FUN_0045a4d0(param_4, tab[7],
  param_2) pass-through.  Bit 8 (float path): descriptor block from
  table bytes 0xc1/0xc2/0xc3, local_14 = 0x30, decode via
  FUN_0045a4d0(param_4, tab[7], &local_1c) into an 8-byte cell, then
  FUN_0046f6b0 (__ftol, x87 double -> EDX:EAX int64) and store low
  1/2/4/8 bytes per item code {5,6,0xe}/{7,8,0xf}/{9,10,0x10}/
  {0xb,0xc,0x11}.  Else (integer path): descriptor bytes 0x25..0x27,
  local_14 = 9, local_1c = &param_4 (native stack slot aliasing — the
  decoded integer lands in the param_4 copy), range check
  -0x80000000 <= param_4 (the second native compare,
  CMP EAX,0x80000000; JL, is unreachable for int32 values and is kept
  only via that signed bound), then store per item code
  0xe/0xf/0x10/0x11 (0x11 sign-extends via CDQ into two dwords).
- Fall-through (unknown item code or range violation): tab[5]
  (+0x14) = 0xc0000040 and that is returned.


Moved from the flat ``port_sync/FUN_00453b60.py`` to
``pansym/runtime/forrtl/wseq_field_value_store.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00453b60.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.input_edit_dispatch import FUN_0045a4d0  # native 0x45a4d0 (pending)
from pansym.native.__ftol import __ftol as FUN_0046f6b0  # native 0x46f6b0 (__ftol; export index name __ftol)

DAT_0047BA7C = bytes.fromhex(
    "00000000000000000000000000000000000000000c0000240c0000240c000024"
    "0c0000240c0000240c0000241600002416000024020000260200002602000026"
    "0200002602000026000000000000000000000000000000000000000000000000"
    "000000000f070223100602230f0702230e070223100602230e0702230e070223"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "190f03232a21042317100223170f03231710032318100223180f03232b210423"
    "190f03232b2104232b2104232b2104232a210423000000000000000000000000"
    "ff00001d")
DAT_0047B980 = bytes.fromhex(
    "0000000000000000000000000000000000000000050000240500002407000024"
    "070000240c0000240c0000241600002416000024020000260200002602000026"
    "0200002602000026000000000000000000000000000000000000000000000000"
    "000000000f0702230f0702230f0702230e0702230e0702230e0702230e070223"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "170f03232a21042317100223170f03231710032318100223180f03232b210423"
    "180f03232b2104232b2104232b2104232a210423000000000000000000000000"
    "ff00001d")


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _s8p(p, v: int) -> None:
    """*(char*)ptr = v for a ("PTR", bytearray, off) cursor."""
    buf, off = p[1], p[2]
    buf[off] = v & 0xFF


def _s16p(p, v: int) -> None:
    """*(short*)ptr = v for a ("PTR", bytearray, off) cursor."""
    buf, off = p[1], p[2]
    buf[off:off + 2] = (v & 0xFFFF).to_bytes(2, "little")


def _s32p(p, v: int) -> None:
    """*(int*)ptr = v for a ("PTR", bytearray, off) cursor."""
    buf, off = p[1], p[2]
    buf[off:off + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")


def _s32b(buf: bytearray, off: int, v: int) -> None:
    """Dword store into a raw bytearray frame."""
    buf[off:off + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")


def _s16b(buf: bytearray, off: int, v: int) -> None:
    """Word store into a raw bytearray frame."""
    buf[off:off + 2] = (v & 0xFFFF).to_bytes(2, "little")


def _sx8(v: int) -> int:
    """(short)(char) byte sign extension."""
    return v - 0x100 if v & 0x80 else v


def _ptr_add_4(p):
    """PTR cursor + 4 bytes (native ptr + 1 dword)."""
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + 4)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def wseq_field_value_store(param_1, param_2, param_3: int, param_4) -> int:
    """Mirror of 0x453b60..0x453da8.

    param_1: iVar4 table block (list; slot 0 = cb _UCB).  param_2:
    descriptor record (list).  param_3: field width (int).  param_4:
    raw output frame (bytearray).  Returns int status/result.
    """
    cb = param_1[0]                        # native *param_1
    puVar6 = DAT_0047BA7C                  # native &DAT_0047ba7c
    if (cb.get32(0x120) & 0x800) == 0:
        puVar6 = DAT_0047B980              # native &DAT_0047b980
    uVar1 = _u32(param_1[8])               # native param_1[8] (+0x20)
    if (((uVar1 & 1) == 1) or ((uVar1 & 0x200) == 0x200)):
        return 0
    if (uVar1 & 2) != 0:
        _s32b(param_4, 0x4C, _u32(int.from_bytes(param_4[0x4c:0x50], "little"))
              | 0x4000000)
        iVar4 = FUN_0045a4d0(param_4, param_1[7], param_2)
        return iVar4
    if ((uVar1 & 8) == 8):
        # 0x453bd1-0x453c33: floating-point decode
        local_18 = 8
        local_10 = 8
        _s32b(param_4, 0x4C, 0)
        _s32b(param_4, 0x50, 0)
        local_14 = 0x30
        _s32b(param_4, 0x38, _u32(param_1[6]))
        local_c = [0, 0]                   # native undefined4 local_c[2]
        local_1c = local_c                 # native local_1c = &local_c
        param_4[0x48] = puVar6[0xC3]
        _s16b(param_4, 0x40, _sx8(puVar6[0xC1]))
        _s16b(param_4, 0x42, _sx8(puVar6[0xC2]))
        param_4[0x44] = 0
        if param_3 == 0:
            _s16b(param_4, 0x40, 0)
        iVar4 = FUN_0045a4d0(param_4, param_1[7], [local_1c])
        if iVar4 != 0:
            param_1[5] = iVar4
            return iVar4
        code = param_2[2]
        if code in (5, 6, 0xE):
            uVar7 = FUN_0046f6b0(local_c)  # native __ftol (x87 -> int64)
            _s8p(param_2[0], uVar7)        # native *(undefined1*)*param_2
            return 0
        if code in (7, 8, 0xF):
            uVar7 = FUN_0046f6b0(local_c)
            _s16p(param_2[0], uVar7)       # native *(undefined2*)*param_2
            return 0
        if code in (9, 10, 0x10):
            uVar7 = FUN_0046f6b0(local_c)
            _s32p(param_2[0], uVar7)       # native *(undefined4*)*param_2
            return 0
        if code in (0xB, 0xC, 0x11):
            uVar7 = FUN_0046f6b0(local_c)
            _s32p(param_2[0], uVar7)
            _s32p(_ptr_add_4(param_2[0]), uVar7 >> 0x1F)  # EDX:EAX pair
            return 0
    else:
        # 0x453ca4-0x453d5f: integer decode
        local_14 = 9
        _s32b(param_4, 0x4C, 0)
        _s32b(param_4, 0x50, 0)
        _s32b(param_4, 0x38, _u32(param_1[6]))
        param_4[0x48] = puVar6[0x27]
        _s16b(param_4, 0x40, _sx8(puVar6[0x25]))
        _s16b(param_4, 0x42, _sx8(puVar6[0x26]))
        local_18 = 4
        local_10 = 4
        param_4[0x44] = 0
        p4cell = [param_4]                 # native local_1c = &param_4
        local_1c = p4cell
        iVar4 = FUN_0045a4d0(param_4, param_1[7], [local_1c])
        if iVar4 != 0:
            param_1[5] = iVar4
            return iVar4
        param_4 = p4cell[0]                # native param_4 slot reloaded
        if -0x80000000 <= _i32(param_4):
            code = param_2[2]
            if code == 0xE:
                _s8p(param_2[0], _i32(param_4))
                return 0
            if code == 0xF:
                _s16p(param_2[0], _i32(param_4))
                return 0
            if code == 0x10:
                _s32p(param_2[0], _i32(param_4))
                return 0
            if code == 0x11:
                p = param_2[0]             # native param_2 = (int*)*param_2
                _s32p(p, _i32(param_4))
                _s32p(_ptr_add_4(p), _i32(param_4) >> 0x1F)  # native CDQ EDX
                return 0
    param_1[5] = -0x3FFFFFC0               # native 0xc0000040
    return -0x3FFFFFC0
