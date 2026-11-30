"""x87ext_pack_ieee — pack an x87 80-bit extended value into a 32/64-bit
IEEE-754 float/double (Pansym98.exe @ 0x4765b5).

Native address range: 0x4765b5 .. 0x476721 (exclusive end), 364 addresses,
33 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_004765b5()  [unknown]; Ghidra body
                   signature: undefined4 FUN_004765b5(ushort *param_1,
                   uint *param_2,int *param_3)  [__cdecl]
Frame:            PUSH EBP frame, EBX/ESI/EDI saved, LEAVE/RET
Globals touched:  none (param_3 is the caller's 6-dword format record)
Calls:            bitset96_copy, bitset96_zero, bitset96_is_zero,
                  bitset96_clear_bit_borrow, bitset96_shr
Callers:          0x476737, 0x476721 (fixed-format wrapper)

What it does (literal):
  Packs the x87 80-bit extended value at src_ext (10 bytes: 64-bit
  mantissa in bytes 0..7, sign/exp word at bytes 8..9) into a 32- or
  64-bit IEEE-754 float/double at dst, using rounding/format
  parameters from fmt (int[6]: [0] max/bias-exp bound, [1], [2] guard-bit
  index, [3] round-shift, [4] output size 0x20/0x40, [5] bias-add).
  The 96-bit mantissa bitset is manipulated through the bitset96_*
  helpers (clear-bit-with-borrow rounding, shifts).
  Returns a status dword in EAX: 0 (zero/underflow-to-zero), 1
  (overflow-ish arm), or 2 (normal).

Translation notes:
- Stack frame locals are modelled as a private 24-byte buffer `sbuf`
  standing in for [EBP-0x18 .. EBP+0x0):
    local_1c (12 bytes) @ 0x00  ([EBP-0x18])
    local_10           @ 0x0c  ([EBP-0xc])
    local_c            @ 0x10  ([EBP-0x8])
    local_8            @ 0x14  ([EBP-0x4])
  The native stack dword at [EBP+0x8] (param_1 save slot holding the
  sign word, 0 or 0x8000) is modelled by the variable `sign_w`.
- exp lives in EBX as a signed int; all comparisons against fmt
  dwords are signed (JGE/JG/JL), modelled with _i32.
- bitset96_clear_bit_borrow can return None (captured undefined native
  EAX, see its translation); native TEST EAX,EAX / JZ then behaves as
  "nonzero" in this model, taking the exp+1 arm. Documented model
  limitation.
- The pack shift count is (0x1f - fmt[3]) masked to 5 bits (x86
  SHL semantics).
- `mem` is the flat image for src_ext reads and dst writes only.


Moved from the flat ``port_sync/FUN_004765b5.py`` to
``pansym/native/x87ext_pack_ieee.py`` (deep-refactor step 29j,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004765b5.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import MutableMapping, Optional

from pansym.native.bitset96_clear_bit_borrow import bitset96_clear_bit_borrow  # native 0x47645a
from pansym.native.bitset96_copy import bitset96_copy             # native 0x4764e6
from pansym.native.bitset96_zero import bitset96_zero             # native 0x476501
from pansym.native.bitset96_is_zero import bitset96_is_zero          # native 0x47650d
from pansym.native.bitset96_shr import bitset96_shr              # native 0x476528


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Interpret a u32 as a signed 32-bit value (two's complement)."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _r32(mem: MutableMapping[int, int], a: int) -> int:
    a &= 0xFFFFFFFF
    return (mem[a] | (mem[a + 1] << 8) | (mem[a + 2] << 16)
            | (mem[a + 3] << 24)) & 0xFFFFFFFF


def _w32(mem: MutableMapping[int, int], a: int, v: int) -> None:
    v &= 0xFFFFFFFF
    mem[a] = v & 0xFF
    mem[a + 1] = (v >> 8) & 0xFF
    mem[a + 2] = (v >> 16) & 0xFF
    mem[a + 3] = (v >> 24) & 0xFF


def x87ext_pack_ieee(src_ext: int, dst: int, fmt: int,
                     mem: Optional[MutableMapping[int, int]] = None) -> int:
    """Mirror of 0x4765b5..0x476720.

    src_ext: int (u32) — native `ushort *param_1` (10-byte x87 extended).
    dst:     int (u32) — native `uint *param_2` (output, 4 or 8 bytes).
    fmt:     int (u32) — native `int *param_3` (6-dword format record).
    Returns: u32 status in EAX (0, 1, or 2).
    """
    if mem is None:
        raise ValueError("UNRESOLVED: x87ext_pack_ieee needs `mem` for "
                         "src_ext reads and dst writes")
    src_ext = _u32(src_ext)
    dst = _u32(dst)
    fmt = _u32(fmt)
    # Private stack-frame image: local_1c@0x00, local_10@0x0c,
    # local_c@0x10, local_8@0x14.
    sbuf = bytearray(0x18)

    # 0x4765c3-0x4765e9: ECX = word[param_1+0xa] (uVar1, sign/exp);
    #                    sign word slot [EBP+0x8] = ECX & 0x8000;
    #                    local_10 = dword[param_1+6]; local_c = dword[param_1+2]
    sign_exp = mem[_u32(src_ext + 10)] | (mem[_u32(src_ext + 11)] << 8)
    sign_w = sign_exp & 0x8000              # [EBP+0x8] save slot
    local_10 = _r32(mem, _u32(src_ext + 6))
    local_c = _r32(mem, _u32(src_ext + 2))
    _w32(sbuf, 0x0c, local_10)
    _w32(sbuf, 0x10, local_c)
    # 0x4765de-0x4765f6: EBX = (uVar1 & 0x7fff) - 0x3fff (exp);
    #                    local_8 = word[param_1] << 0x10
    exp_field = sign_exp & 0x7fff
    exp = exp_field - 0x3fff                # signed, kept in EBX
    local_8 = _u32((mem[_u32(src_ext)] | (mem[_u32(src_ext + 1)] << 8))
                   << 16)
    _w32(sbuf, 0x14, local_8)
    # 0x4765f0-0x4765f9: CMP EBX,0xffffc001 (exp == -0x3fff, i.e. exp_field==0)
    if exp == -0x3fff:
        # 0x4765ff-0x47660e: ESI=0; is_zero(&local_10) (all-3-zero test)
        exp = 0
        mantissa_zero = bitset96_is_zero(0x0c, sbuf)
        if mantissa_zero != 0:
            # 0x4766e1: status = 0 ; fall into pack
            status = 0
        else:
            # 0x476614-0x47661f: zero(&local_10); status = 2
            bitset96_zero(0x0c, sbuf)
            local_10 = 0
            local_c = 0
            status = 2
        esi = exp                            # ESI = 0 for pack
    else:
        # 0x476622-0x47662c: copy(local_1c, &local_10) (12-byte copy)
        bitset96_copy(0x00, 0x0c, sbuf)
        # 0x47662d-0x47663e: clear_bit_borrow(&local_10, fmt[2])
        borrowed = bitset96_clear_bit_borrow(0x0c, _r32(mem, fmt + 8), sbuf)
        if borrowed != 0:
            # 0x476640: INC EBX  ->  exp = exp_field - 0x3ffe
            exp = exp_field - 0x3ffe
        # 0x476641-0x476655: iVar2 = fmt[1]; CMP EBX, fmt[1]-fmt[2]
        i_var2 = _i32(_r32(mem, fmt + 4))
        if exp < i_var2 - _i32(_r32(mem, fmt + 8)):
            # 0x476657-0x476662: zero(&local_10); -> status = 2 fall
            bitset96_zero(0x0c, sbuf)
            local_10 = 0
            local_c = 0
            esi = 0
            status = 2
        else:
            # 0x47665b: CMP EBX,EAX(i_var2); JG 0x47669e
            if i_var2 < exp:
                # 0x47669e-0x4766c9: overflow-ish arms
                if _i32(_r32(mem, fmt + 0)) <= exp:
                    # 0x4766ca-0x4766dc: *fmt <= exp arm:
                    # zero(&local_10); local_10 |= 0x80000000;
                    # shr(&local_10, fmt[3]);
                    # exp = fmt[5] + *fmt; status = 1
                    bitset96_zero(0x0c, sbuf)
                    local_10 = 0x80000000
                    _w32(sbuf, 0x0c, local_10)
                    bitset96_shr(0x0c, _r32(mem, fmt + 12), sbuf)
                    local_10 = _r32(sbuf, 0x0c)
                    exp = _i32(_r32(mem, fmt + 20)) + \
                        _i32(_r32(mem, fmt + 0))
                    esi = exp
                    status = 1
                else:
                    # 0x47669e-0x4766b6: local_10 &= 0x7fffffff;
                    # exp = fmt[5] + exp; shr(&local_10, fmt[3]);
                    # -> LAB_004766e1 (status = 0)
                    local_10 = _u32(local_10 & 0x7fffffff)
                    _w32(sbuf, 0x0c, local_10)
                    exp = _i32(_r32(mem, fmt + 20)) + exp
                    bitset96_shr(0x0c, _r32(mem, fmt + 12), sbuf)
                    local_10 = _r32(sbuf, 0x0c)
                    esi = exp
                    status = 0
            else:
                # 0x47665d-0x476697: copy(&local_10, local_1c);
                # shr(&local_10, i_var2 - exp);
                # clear_bit_borrow(&local_10, fmt[2]);
                # shr(&local_10, fmt[3] + 1); -> status = 2
                bitset96_copy(0x0c, 0x00, sbuf)
                bitset96_shr(0x0c, _u32(i_var2 - exp), sbuf)
                bitset96_clear_bit_borrow(0x0c, _r32(mem, fmt + 8), sbuf)
                local_10 = _r32(sbuf, 0x0c)
                bitset96_shr(0x0c, _u32(_r32(mem, fmt + 12) + 1), sbuf)
                local_10 = _r32(sbuf, 0x0c)
                esi = 0
                status = 2
    # ---------------- LAB_004766e3: pack ----------------
    # 0x4766b8-0x4766cf: EAX = status; PUSH 0x1f; POP ECX;
    #                    SUB ECX,fmt[3]; SHL ESI,CL (count & 0x1f);
    #                    ECX = sign_w; NEG; SBB; AND 0x80000000; OR ESI,ECX;
    #                    OR ESI,local_10
    sh = (0x1F - _r32(mem, fmt + 12)) & 0x1f
    esi = _u32(esi << sh)
    sign_d = 0x80000000 if sign_w != 0 else 0
    esi = _u32(esi | sign_d | _r32(sbuf, 0x0c))
    # 0x4766d4-0x47671b: dispatch on fmt[4]
    out_size = _r32(mem, fmt + 16)
    if out_size == 0x40:
        # 0x4766e0-0x4766f5: param_2[1] = esi (local_10); *param_2 = local_c
        _w32(mem, _u32(dst + 4), esi)
        _w32(mem, dst, local_c)
    elif out_size == 0x20:
        # 0x476712-0x47671a: *param_2 = esi
        _w32(mem, dst, esi)
    # 0x47671c-0x476720: POP EDI/ESI/EBX ; LEAVE ; RET
    return _u32(status)


# Import-contract alias: callers importing the Ghidra stem keep working.
FUN_004765b5 = x87ext_pack_ieee
