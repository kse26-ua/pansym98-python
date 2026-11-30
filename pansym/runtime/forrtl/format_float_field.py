"""format_float_field (FUN_00462f40) — FORRTL F/E/D (and comma/edit-flagged)
floating-point field formatter for 32-bit IEEE singles (Pansym98.exe).

Native address range: 0x462f40 .. 0x463a92 (exclusive end), 2898 addresses,
254 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00462f40(undefined4 *param_1, uint param_2,
                   uint param_3, uint param_4, int param_5, int param_6,
                   uint param_7, undefined4 *param_8, undefined4 param_9,
                   uint param_10)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0xac; locals: local_b0[32] @ EBP-0xac
                  (its address kept in [EBP-4] as local_8), local_10
                  @ -0xc, local_c @ -8, local_18 @ -0x14, local_24 @ -0x20,
                  local_14 @ -0x10, local_20 (the float, 4 words view:
                  (short)local_20 @ -0x24, local_20._2_2_ @ -0x22),
                  local_2c @ -0x30 (0x80), local_28 @ -0x2c (0x40),
                  local_30 @ -0x28; the [EBP+0x10] slot (param_3) is
                  reused for uVar6 = |local_c| in the bottom F-format block
Globals touched:  _DAT_0047ace0 = 0.0 (f32 view), _DAT_0047bba8 = 0.1f
                  (0x3dcccccd), _DAT_0047bbac = 10.0f (0x41200000),
                  _DAT_0047bb98 = 1e7 (f32 view), _DAT_0047bba0 = 1.0
                  (f32 view), _DAT_0047bbb0 = 0.0f (all read verbatim
                  from the PE image)
Calls:            _malloc/FUN_0046e1b3 (0x46e1b3; this slice), FUN_0046e184
                  (0x46e184; this slice), FUN_0046b510 (0x46b510, the
                  float-to-ascii engine; other slice)
Caller:           0x459a20 (output_edit_dispatch; tag 0x17 numeric/F/E/D
                  edit, item types 0x1a-0x1e)

Translation notes:
- Single-precision twin of FUN_00462270 (the double F/E/D formatter,
  format_double_field): same control flow with binary32 semantics.
  param_1 is the NATIVE ADDRESS of the 4-byte float inside the caller's
  `mem` (optional trailing argument, same UNRESOLVED call-site convention
  as the double version); param_8 the (buf, off) output pair.
- Local digit buffer: 128-byte stack buffer local_b0, or a _malloc'd
  buffer of max(width + 2, tmp9) * 2 + 4 bytes (tmp9 = 9 when
  (int)frac_digits < 10, else frac_digits + 2; malloc only when the
  respective quantity reaches 0x40).  local_b0 gets the synthetic native
  address 0x1F000D80; heap blocks are native arena addresses per the
  FUN_0046e1f1 contract and both backings are routed by _loc().
- The float value is kept as its 32-bit pattern (`bits`); every
  arithmetic use goes through _f32_of_bits, and each scaling store is
  re-rounded to binary32 (native FMUL + FSTP float), re-splitting the
  two 16-bit words after every store like the pseudo's
  local_20 assignments.
- Differences vs the double version, per the asm: buffer threshold 10/9
  (vs 0x12/0x11); exponent mask 0x7f80/0x7f (vs 0x7ff0/0xf); the zero
  path subtracts tmp9 from width directly; early exits jump to the
  shared LAB_00463589 star block; the F/E/D "does not fit" test is
  `if ((int)width < (int)rem_width) LAB_004634a5`; the bottom F-format
  overflow check is the raw-byte-verified signed JG at 0x46396c
  (`total_with_sign > width` -> star; the pseudocode's SBORROW4 rendering
  is a decompiler artifact, same as in FUN_00462270); cell_status == 10 /
  0xc returns in the stack-buffer case are the literals 10 / 0xc.
- FUN_0046b510 receives (bits32, width, scale, flags, out_native_addr,
  &first, &end, &exp, &sign, &status) with one-element-list out-cells
  (bridge convention).  UNRESOLVED cross-module: FUN_0046b510
  (other slice) must resolve out_native_addr against the same backings.


Moved from the flat ``port_sync/FUN_00462f40.py`` to
``pansym/runtime/forrtl/format_float_field.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00462f40.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

from pansym.native.crt_malloc_core import heap_arena_base, heap_arena_bytes   # arena contract
from pansym.native.heap import _malloc                                  # native 0x46e1b3
from pansym.native.crt_free import FUN_0046e184                        # native 0x46e184

# PE-image constants (read verbatim from the binary).
_F_0047ACE0 = 0.0                       # (float)_DAT_0047ace0
_F_0047BBB0 = 0.0                       # _DAT_0047bbb0 (0.0f)
_F_0047BBA8 = struct.unpack('<f', bytes.fromhex('cdcccc3d'))[0]   # 0.1f
_F_0047BBAC = struct.unpack('<f', bytes.fromhex('00002041'))[0]   # 10.0f
_F_0047BB98 = 10000000.0                # (float)_DAT_0047bb98 (1e7f)
_F_0047BBA0 = 1.0                       # (float)_DAT_0047bba0 (1.0f)

# Synthetic stack buffer local_b0 (128 bytes) + heap-arena routing.
_L_B0 = 0x1F000D80
_STACK_B0 = bytearray(128)
_ARENA_BASE = heap_arena_base()
_ARENA_SIZE = 0x04000000


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _i8(x: int) -> int:
    """Sign-extend a byte to int32 (MOVSX / native char compares)."""
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def _r32m(mem, addr: int) -> int:
    return (mem[addr] | (mem[addr + 1] << 8) | (mem[addr + 2] << 16)
            | (mem[addr + 3] << 24)) & 0xFFFFFFFF


def _f32_of_bits(b: int) -> float:
    return struct.unpack('<f', struct.pack('<I', b & 0xFFFFFFFF))[0]


def _bits_of_f32(f: float) -> int:
    return struct.unpack('<I', struct.pack('<f', f))[0]


def _loc(addr: int):
    """Route a native local-buffer address to (bytearray, offset)."""
    if _ARENA_BASE <= addr < _ARENA_BASE + _ARENA_SIZE:
        return heap_arena_bytes(), addr - _ARENA_BASE
    if _L_B0 <= addr < _L_B0 + 128:
        return _STACK_B0, addr - _L_B0
    raise AssertionError(
        "UNRESOLVED: local buffer address 0x%x outside heap arena and "
        "stack buffer" % addr)


def _rd8l(a: int) -> int:
    m, i = _loc(a)
    return m[i]


def _wr8l(a: int, v: int) -> None:
    m, i = _loc(a)
    m[i] = v & 0xFF


def _rd32l(a: int) -> int:
    m, i = _loc(a)
    return (m[i] | (m[i + 1] << 8) | (m[i + 2] << 16)
            | (m[i + 3] << 24)) & 0xFFFFFFFF


def _wr32l(a: int, v: int) -> None:
    m, i = _loc(a)
    v &= 0xFFFFFFFF
    m[i] = v & 0xFF
    m[i + 1] = (v >> 8) & 0xFF
    m[i + 2] = (v >> 16) & 0xFF
    m[i + 3] = (v >> 24) & 0xFF


def _fill_out(buf, off: int, n: int, dword_val: int, byte_val: int) -> None:
    """STOSD.REP(dword) + STOSB.REP(byte) into the output pair."""
    n &= 0xFFFFFFFF
    for _ in range(n >> 2):
        buf[off] = dword_val & 0xFF
        buf[off + 1] = (dword_val >> 8) & 0xFF
        buf[off + 2] = (dword_val >> 16) & 0xFF
        buf[off + 3] = (dword_val >> 24) & 0xFF
        off += 4
    for _ in range(n & 3):
        buf[off] = byte_val & 0xFF
        off += 1


def _copy_out_l(buf, off: int, src_addr: int, n: int) -> None:
    """MOVSD.REP + MOVSB.REP: n bytes from the local buffer to output."""
    n &= 0xFFFFFFFF
    for _ in range(n >> 2):
        _wr32out(buf, off, _rd32l(src_addr))
        off += 4
        src_addr += 4
    for _ in range(n & 3):
        buf[off] = _rd8l(src_addr)
        off += 1
        src_addr += 1


def _rd32out(buf, off: int) -> int:
    return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16)
            | (buf[off + 3] << 24)) & 0xFFFFFFFF


def _wr32out(buf, off: int, v: int) -> None:
    v &= 0xFFFFFFFF
    buf[off] = v & 0xFF
    buf[off + 1] = (v >> 8) & 0xFF
    buf[off + 2] = (v >> 16) & 0xFF
    buf[off + 3] = (v >> 24) & 0xFF


def format_float_field(value_addr: int, width: int, scale: int,
                       frac_digits: int, exp_width: int, exp_digits: int,
                       flags: int, dest, param_9: int, mode_flags: int,
                       mem=None) -> int:
    """Mirror of 0x462f40..0x463a91 (see docstring).

    Returns 0 (ok), 2 (overflow/star), 4 (bad mode), or the formatter
    status (0xa / 0xb / 0xc ...).
    """
    from pansym.runtime.forrtl.format_float32_to_string import FUN_0046b510    # native 0x46b510 (other slice)

    if mem is None:
        raise ValueError("UNRESOLVED: format_float_field needs `mem` to "
                         "read the float at value_addr (0x%x)"
                         % (value_addr,))
    buf, base = dest
    out_cursor = base                      # the param_8 cursor
    saved_width = width & 0xFFFFFFFF       # entry-saved width ([EBP+8])
    width = width & 0xFFFFFFFF
    scale = scale & 0xFFFFFFFF
    frac_digits = frac_digits & 0xFFFFFFFF
    flags = flags & 0xFFFFFFFF

    # 0x462f4d-0x462f63: the float bit pattern and its two 16-bit words
    bits = _r32m(mem, value_addr)
    w_lo = bits & 0xFFFF                   # (short)local_20
    w_hi = (bits >> 16) & 0xFFFF           # local_20._2_2_

    buf_addr = _L_B0                       # local_8 = &local_b0
    buf_size = 0x80                        # local_2c
    buf_half = 0x40                        # local_28
    cell_first = [0]                       # out-cells (one-list bridge)
    cell_exp = [0]                         # local_c
    cell_sign = [0]                        # local_18
    cell_end = [0]                         # local_24
    cell_status = [0]                      # local_14
    carry = 0                              # local_30

    # 0x462f65-0x462fcf: buffer sizing + optional _malloc
    if _i32(frac_digits) < 10:
        tmp9 = 9
        need_malloc = 0x3F < _i32((width + 2) & 0xFFFFFFFF)
    else:
        tmp9 = (frac_digits + 2) & 0xFFFFFFFF
        need_malloc = not (_i32(tmp9) < 0x41) or \
            0x3F < _i32((width + 2) & 0xFFFFFFFF)
    if need_malloc:
        tmp3 = (width + 2) & 0xFFFFFFFF
        if _i32(tmp3) <= _i32(tmp9):
            tmp3 = tmp9
        size = (tmp3 * 2 + 4) & 0xFFFFFFFF
        buf_size = size
        buf_addr = _malloc(size)
        if buf_addr == 0:
            return 2                         # shared MOV EAX,2 epilogue
        buf_half = size // 2                 # native CDQ/SAR (size >= 0)

    # 0x462fd0-0x462ffb: the 0x200 / 0x400 flag folds (scale := d or k)
    if (flags & 0x200) != 0:
        flags = flags | 1
        frac_digits = (frac_digits + 2) & 0xFFFFFFFF
        scale = 3
    if (flags & 0x400) != 0:
        flags = flags | 1
        scale = 1

    # 0x462ffc-0x46303f: NaN/Inf/denormal test on the raw exponent bits
    if ((w_hi & 0x7F80) == 0x7F80 or
            ((w_hi & 0x7F80) == 0 and
             (((w_hi & 0x7F) != 0 or w_lo != 0)))):
        flags = flags | 1                    # LAB_004631a4
    elif (flags & 3) == 0:
        # finite value, no F/E/D mode bits yet
        fval = _f32_of_bits(bits)
        if fval <= _F_0047BBB0:
            fval = -fval                     # native FCHS
        if fval == _F_0047ACE0:
            # zero value
            if (flags & 0x100000) == 0:
                flags = flags | 9        # goto LAB_00463199 (|= 9)
            else:
                flags = flags | 2
                scale = 0
                if (mode_flags & 1) == 0:
                    if exp_digits == 0:
                        tmp9 = 4
                    else:
                        tmp9 = (exp_digits + 2) & 0xFFFFFFFF
                    width = (width - tmp9) & 0xFFFFFFFF
                    frac_digits = (frac_digits - 1) & 0xFFFFFFFF
                    # native float-view no-op (local_20 = (float)...)
                    if _i32(frac_digits) < 0:
                        # LAB_00463589: star fill, free, return 2
                        _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
                        if buf_addr != _L_B0:
                            FUN_0046e184(buf_addr)
                        return 2
        elif (flags & 0x100000) == 0 and (mode_flags & 1) != 0:
            # range test (same raw-byte-verified shape as the double twin)
            if fval < _F_0047BBA0 or _F_0047BB98 <= fval:
                flags = flags | 1
            else:
                flags = flags | 2
                scale = 0
        else:
            # rounding probe on the shifted buffer half
            half_buf = (buf_half + buf_addr) & 0xFFFFFFFF
            FUN_0046b510(bits, width, tmp9, flags | 0x44000002,
                         half_buf, cell_first, cell_end, cell_exp,
                         cell_sign, cell_status)
            if (cell_status[0] != 0 and cell_status[0] != 10
                    and cell_status[0] != 0xB and cell_status[0] != 0xC):
                # LAB_00463589
                _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
                if buf_addr != _L_B0:
                    FUN_0046e184(buf_addr)
                return 2
            adjusted = False
            if (-2 < _i32(cell_exp[0])
                    and _i32(cell_exp[0]) < _i32((frac_digits + 1)
                                                 & 0xFFFFFFFF)
                    and cell_status[0] != 0xB):
                tmp9 = cell_first[0]
                found_lt9 = False
                while tmp9 < _i32((cell_first[0] + frac_digits)
                                  & 0xFFFFFFFF):
                    if _i8(_rd8l(half_buf + tmp9)) < 0x39:
                        found_lt9 = True
                        break
                    tmp9 = (tmp9 + 1) & 0xFFFFFFFF
                if found_lt9 or _i8(_rd8l(half_buf + tmp9)) < 0x35:
                    # LAB_0046318c
                    if cell_exp[0] != 0xFFFFFFFF:
                        rem_width = cell_exp[0]
                        adjusted = True
                elif _i32(cell_exp[0]) < _i32(frac_digits):
                    rem_width = (cell_exp[0] + 1) & 0xFFFFFFFF
                    adjusted = True
            if adjusted:
                # LAB_004631dc (skips LAB_00463199)
                frac_digits = (frac_digits - rem_width) & 0xFFFFFFFF
                if exp_digits == 0:
                    tmp9 = 4
                else:
                    tmp9 = (exp_digits + 2) & 0xFFFFFFFF
                scale = 0
                width = (width - tmp9) & 0xFFFFFFFF
                flags = flags | 2
            else:
                flags = flags | 9            # LAB_00463199
    # LAB_0046319f: if ((flags & 2) == 0) -> LAB_004631a4
    if (flags & 2) == 0:
        flags = flags | 1

    # ---- (flags & 1): the formatted-field branch ----------------------
    buf_end = buf_addr                     # puVar10
    tmp9 = buf_half                        # iVar9 (shared bottom path)
    if (flags & 1) != 0:
        exp_width = 1
        if _i32(frac_digits) < 1 and _i32(scale) < 1:
            # LAB_00463589
            _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
            if buf_addr != _L_B0:
                FUN_0046e184(buf_addr)
            return 2
        if _i32(scale) < 1:
            tmp9 = (scale + frac_digits) & 0xFFFFFFFF
        else:
            tmp9 = (frac_digits + 1) & 0xFFFFFFFF
        FUN_0046b510(bits, tmp9, frac_digits, flags | 0x44000009,
                     buf_addr, cell_first, cell_end, cell_exp, cell_sign,
                     cell_status)
        if cell_status[0] != 0 and cell_status[0] != 10 \
                and cell_status[0] != 0xB:
            # native float-view no-op (local_20 = (float)...) before the jump
            if cell_status[0] != 0xC:
                # LAB_00463589
                _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
                if buf_addr != _L_B0:
                    FUN_0046e184(buf_addr)
                return 2
            # cell_status == 0xc: goto LAB_00463267
        if cell_status[0] == 0xB:
            # LAB_0046326c
            scale = 0
            if (mode_flags & 2) == 0:
                cell_sign[0] = 1
            cell_exp[0] = 0
            off = buf_addr
            for _ in range(buf_size >> 2):
                _wr32l(off, 0x30303030)
                off += 4
            for _ in range(buf_size & 3):
                _wr8l(off, 0x30)
                off += 1
        # 0x46328a-0x4632aa: space fill the output field
        _fill_out(buf, out_cursor, saved_width, 0x20202020, 0x20)
        if cell_status[0] == 10:
            if _i32(width) < _i32(cell_exp[0]):
                # LAB_004632f9: star fill via the cursor, then LAB_00463340
                _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
                if buf_addr != _L_B0:
                    FUN_0046e184(buf_addr)
                return cell_status[0]
            if (flags & 0x100) == 0:
                out_cursor = out_cursor + 1  # LAB_00463323
        elif cell_status[0] != 0xC:
            # ---- E-format path (0x4633a2-0x4636ae) ----
            if (flags & 0x200) != 0:
                scale = _i32(cell_exp[0]) % 3
                if _i32(scale) < 1:
                    scale = (scale + 3) & 0xFFFFFFFF
                if cell_status[0] == 0xB:
                    scale = 1
                    cell_exp[0] = 1
                elif 2 < _i32(scale):
                    pass                     # goto LAB_00463405
                else:
                    cell_end[0] = (cell_end[0] - 3
                                   + _i32(scale)) & 0xFFFFFFFF
                    frac_digits = ((frac_digits - 3) + _i32(scale)) \
                        & 0xFFFFFFFF
                    if _i8(_rd8l(cell_end[0] + buf_addr)) < 0x35:
                        # LAB_004633f9: terminate the digit string
                        _wr8l(cell_end[0] + buf_addr, 0)
                    else:
                        # comma operator: tmp9 = cell_end - 1, then test
                        tmp9 = (cell_end[0] - 1) & 0xFFFFFFFF
                        if tmp9 < cell_first[0]:
                            # LAB_004633f9
                            _wr8l(cell_end[0] + buf_addr, 0)
                        else:
                            terminated = False
                            while True:      # native do-while
                                if _i8(_rd8l(tmp9 + buf_addr)) != 0x39:
                                    _wr8l(tmp9 + buf_addr,
                                          (_rd8l(tmp9 + buf_addr) + 1) & 0xFF)
                                    _wr8l(cell_end[0] + buf_addr, 0)
                                    terminated = True
                                    break
                                _wr8l(tmp9 + buf_addr, 0x30)
                                if tmp9 == cell_first[0]:
                                    carry = 1
                                tmp9 = (tmp9 - 1) & 0xFFFFFFFF
                                if not (cell_first[0] <= tmp9):
                                    break
                            if not terminated:
                                _wr8l(cell_end[0] + buf_addr, 0)
            # LAB_00463405:
            exp = _i32((cell_exp[0] - scale) & 0xFFFFFFFF)
            exp_nonneg = -1 < exp
            if not exp_nonneg:
                exp = -exp
            tmp3 = 10
            exp_digits_count = 1
            if 9 < exp:
                while True:
                    if tmp3 < 1:
                        break
                    exp_digits_count = (exp_digits_count + 1) & 0xFFFFFFFF
                    tmp3 = (tmp3 * 10) & 0xFFFFFFFF
                    if tmp3 <= exp:
                        continue
                    break
                bits = _bits_of_f32(_f32_of_bits(bits))   # float view
                if tmp3 < 0:
                    # LAB_00463589
                    _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
                    if buf_addr != _L_B0:
                        FUN_0046e184(buf_addr)
                    return 2
            if (flags & 0x40) == 0:
                if exp_digits == 0 and 2 < exp_digits_count:
                    exp_width = exp_digits
                if exp_digits < exp_digits_count:
                    exp_digits = exp_digits_count
                    if exp_digits_count < 2:
                        exp_digits = 2
            elif exp_digits < exp_digits_count:
                # LAB_004634a5
                _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
                if buf_addr == _L_B0:
                    return 2
                FUN_0046e184(buf_addr)
                return 2
            rem_width = (frac_digits + 2 + exp_digits) & 0xFFFFFFFF
            if cell_sign[0] < 0 or (flags & 0x10) != 0:
                rem_width = (rem_width + 1) & 0xFFFFFFFF
            if carry != 0:
                rem_width = (rem_width + 1) & 0xFFFFFFFF
            if 0 < _i32(scale):
                rem_width = (rem_width + 1) & 0xFFFFFFFF
            if exp_width != 0:
                rem_width = (rem_width + 1) & 0xFFFFFFFF
            if _i32(width) < _i32(rem_width):
                # LAB_004634a5
                _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
                if buf_addr == _L_B0:
                    return 2
                FUN_0046e184(buf_addr)
                return 2
            # ---- E-format emit (0x4634e3-0x463636) ----
            tmp3 = exp_digits
            tmp7 = width
            if (flags & 0x100) != 0:
                tmp7 = rem_width
                if cell_status[0] == 0xB and rem_width != width:
                    tmp7 = (rem_width + 1) & 0xFFFFFFFF
            while True:
                width = tmp7
                tmp3 = (tmp3 - 1) & 0xFFFFFFFF
                if _i32(tmp3) < 0:
                    break
                buf[out_cursor + width + (tmp3 - exp_digits)] = \
                    (exp % 10) + 0x30
                exp = exp // 10            # native IDIV; exp > 0 here
                tmp7 = width
            tmp9 = (exp_digits + 2) & 0xFFFFFFFF
            # native: (-exp_nonneg & 0xfe) + 0x2d stored to a byte
            buf[out_cursor + (width - (exp_digits + 1))] = \
                (((-1 if exp_nonneg else 0) & 0xFE) + 0x2D) & 0xFF
            if exp_width != 0:
                tmp3 = width - tmp9
                tmp9 = (exp_digits + 3) & 0xFFFFFFFF
                buf[out_cursor + tmp3] = \
                    (((~(flags >> 2)) & 0xFF) & 1) | 0x44
            out_cursor = frac_digits          # param_8 repurposed (count)
            if 0 < _i32(scale):
                out_cursor = (frac_digits - scale) + 1
            if _i32(scale) < 0:
                saved_width = (scale + frac_digits) & 0xFFFFFFFF
                dst = (base + (width - tmp9 - frac_digits) + 1)
                _fill_out(buf, dst, frac_digits, 0x30303030, 0x30)
                _copy_out_l(buf,
                            base + (width - saved_width - tmp9) + 1,
                            buf_addr + cell_first[0], saved_width)
            else:
                if -1 < _i32(out_cursor):
                    _copy_out_l(buf,
                                base + (width - out_cursor - tmp9) + 1,
                                (buf_addr + scale + cell_first[0]),
                                out_cursor)
                    frac_digits = out_cursor  # native for-update artifact
                else:
                    # LAB_00463589
                    _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
                    if buf_addr != _L_B0:
                        FUN_0046e184(buf_addr)
                    return 2
            # LAB_00463636:
            tmp9 = (tmp9 + frac_digits) & 0xFFFFFFFF
            saved_width = (tmp9 + 1) & 0xFFFFFFFF
            buf[base + (width - tmp9)] = 0x2E
            if _i32(scale) < 1:
                if (_i32(saved_width) <= _i32(width)
                    and (saved_width != width
                         or (-1 < cell_sign[0] and (flags & 0x10) == 0))):
                    tmp3 = (width - saved_width) & 0xFFFFFFFF
                    saved_width = (tmp9 + 2) & 0xFFFFFFFF
                    buf[base + tmp3] = 0x30
            else:
                _copy_out_l(buf,
                            base + (width - saved_width - scale) + 1,
                            buf_addr + cell_first[0], scale)
                saved_width = (saved_width + scale) & 0xFFFFFFFF
            if carry != 0:
                tmp9 = (width - saved_width) & 0xFFFFFFFF
                saved_width = (saved_width + 1) & 0xFFFFFFFF
                buf[base + tmp9] = 0x31
            if cell_sign[0] < 0:
                buf[base + ((width - saved_width) & 0xFFFFFFFF)] = 0x2D
            elif (flags & 0x10) != 0 and _i32(saved_width) <= _i32(width):
                buf[base + ((width - saved_width) & 0xFFFFFFFF)] = 0x2B
            if buf_addr == _L_B0:
                return 0
            FUN_0046e184(buf_addr)
            return 0
        # ---- cell_status == 0xC comma path (0x46378b-0x46380d) ----
        saved_width = 1 if ((1 if cell_sign[0] < 0 else 0)
                            + cell_exp[0]) != 0 else 0
        if (((-width) & 0xFFFFFFFF) != ((-saved_width) & 0xFFFFFFFF)
                and _i32(width) <= _i32(saved_width)):
            # LAB_004632f9
            _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
            if buf_addr != _L_B0:
                FUN_0046e184(buf_addr)
            return cell_status[0]
        if (flags & 0x100) == 0:
            out_cursor = out_cursor + 1
        if cell_sign[0] < 0:
            buf[out_cursor] = 0x2D
            out_cursor = out_cursor + 1        # LAB_00463323
        # 0x4633e2-0x4633f7: copy cell_exp digits to the output cursor
        _copy_out_l(buf, out_cursor, buf_addr + cell_first[0], cell_exp[0])
        out_cursor = out_cursor + cell_exp[0]
        # LAB_00463340:
        if buf_addr != _L_B0:
            FUN_0046e184(buf_addr)
        return cell_status[0]
    # ---- (flags & 1) == 0: the plain F-format path --------------------
    if (flags & 2) == 0:
        _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
        if buf_addr != _L_B0:
            FUN_0046e184(buf_addr)
        return 4
    if scale != 0:
        if _i32(scale) < 1:
            tmp3 = -_i32(scale)
            if 0 < tmp3:
                while True:
                    bits = _bits_of_f32(_f32_of_bits(bits) * _F_0047BBA8)
                    tmp3 = (tmp3 - 1) & 0xFFFFFFFF
                    if tmp3 != 0:
                        continue
                    break
        else:
            while True:
                bits = _bits_of_f32(_f32_of_bits(bits) * _F_0047BBAC)
                scale = (scale - 1) & 0xFFFFFFFF
                if scale != 0:
                    continue
                break
    half_buf = (buf_half + buf_addr) & 0xFFFFFFFF
    FUN_0046b510(bits, width, frac_digits, flags | 0x44000002,
                 half_buf, cell_first, cell_end, cell_exp, cell_sign,
                 cell_status)
    if (cell_status[0] != 0 and cell_status[0] != 10
            and cell_status[0] != 0xB and cell_status[0] != 0xC):
        _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
        if buf_addr == _L_B0:
            return 2
        FUN_0046e184(buf_addr)
        return 2
    abs_exp = cell_exp[0]
    if _i32(cell_exp[0]) < 0:
        abs_exp = (-cell_exp[0]) & 0xFFFFFFFF
    # zero-fill [buf_addr, buf_addr+tmp9+cell_first) and
    # [buf_addr+cell_end+tmp9, buf_addr+buf_size) with 0x30 (tmp9 == buf_half)
    off = buf_addr
    for _ in range(((tmp9 + cell_first[0]) & 0xFFFFFFFF) >> 2):
        _wr32l(off, 0x30303030)
        off += 4
    for _ in range((tmp9 + cell_first[0]) & 3):
        _wr8l(off, 0x30)
        off += 1
    tmp8 = ((buf_size - cell_end[0]) - tmp9) & 0xFFFFFFFF
    off = (cell_end[0] + tmp9 + buf_addr) & 0xFFFFFFFF
    for _ in range(tmp8 >> 2):
        _wr32l(off, 0x30303030)
        off += 4
    for _ in range(tmp8 & 3):
        _wr8l(off, 0x30)
        off += 1
    if cell_status[0] == 0xB:
        if (mode_flags & 2) == 0:
            cell_sign[0] = 1
        cell_exp[0] = 0
        off = buf_addr
        for _ in range(buf_size >> 2):
            _wr32l(off, 0x30303030)
            off += 4
        for _ in range(buf_size & 3):
            _wr8l(off, 0x30)
            off += 1
    _fill_out(buf, out_cursor, saved_width, 0x20202020, 0x20)
    if cell_status[0] == 10:
        if _i32(width) < _i32(cell_exp[0]):
            _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
        else:
            if (flags & 0x100) == 0:
                out_cursor = out_cursor + 1
            _copy_out_l(buf, out_cursor, half_buf + cell_first[0],
                        cell_exp[0])
        if buf_addr == _L_B0:
            return 10
        FUN_0046e184(buf_addr)
        return cell_status[0]
    if cell_status[0] == 0xC:
        saved_width = (1 if ((1 if cell_sign[0] < 0 else 0)
                             + cell_exp[0]) != 0 else 0)
        if (((-width) & 0xFFFFFFFF) == ((-saved_width) & 0xFFFFFFFF)
                or _i32(saved_width) < _i32(width)):
            if (flags & 0x100) == 0:
                out_cursor = out_cursor + 1
            if cell_sign[0] < 0:
                buf[out_cursor] = 0x2D
                out_cursor = out_cursor + 1
            _copy_out_l(buf, out_cursor, half_buf + cell_first[0],
                        cell_exp[0])
        else:
            _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
        if buf_addr == _L_B0:
            return 0xC
        FUN_0046e184(buf_addr)
        return cell_status[0]
    # ---- plain F-format emit (0x46396c-0x463a5e) ----
    total = (frac_digits + 1) & 0xFFFFFFFF   # uVar7
    total_with_sign = total                   # uVar8
    if cell_sign[0] < 0:
        total_with_sign = (frac_digits + 2) & 0xFFFFFFFF
    elif (flags & 0x10) != 0:
        total_with_sign = (frac_digits + 2) & 0xFFFFFFFF
    if 0 < _i32(cell_exp[0]):
        total_with_sign = (total_with_sign + abs_exp) & 0xFFFFFFFF
    if cell_exp[0] == 0:
        if _i32(total_with_sign) < _i32(width):
            total_with_sign = (total_with_sign + 1) & 0xFFFFFFFF
    # LAB_0046396c region / overflow check (raw-byte verified JG at
    # 0x46396c: star when (int)total_with_sign > (int)width; the
    # pseudocode's SBORROW4 rendering is a decompiler artifact, as in
    # FUN_00462270)
    if (_i32(total_with_sign) > _i32(width)
            or (cell_exp[0] > exp_width and exp_width != 0)):
        # LAB_00463589
        _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
        if buf_addr != _L_B0:
            FUN_0046e184(buf_addr)
        return 2
    if (flags & 0x100) != 0:
        width = total_with_sign
    dst = (width - frac_digits) + out_cursor
    _copy_out_l(buf, dst, half_buf + cell_first[0] + cell_exp[0],
                frac_digits)
    buf[dst - 1] = 0x2E
    dash = False
    if _i32(cell_exp[0]) < 1:
        if _i32(width) <= _i32(total):
            pass                                 # goto LAB_00463a13
        elif (frac_digits + 2) != width:
            # LAB_004639db:
            buf[out_cursor + (width - total) - 1] = 0x30
            total = (frac_digits + 2) & 0xFFFFFFFF
        elif -1 < cell_sign[0]:
            if (flags & 0x10) == 0:
                buf[out_cursor + (width - total) - 1] = 0x30
                total = (frac_digits + 2) & 0xFFFFFFFF
            # else goto LAB_00463a13
        else:
            dash = True                          # straight to the '-' write
        # LAB_00463a13:
        if not dash:
            if -1 < cell_sign[0]:
                if 0 < cell_sign[0] and (flags & 0x10) != 0:
                    buf[out_cursor + (width - total) - 1] = 0x2B
            else:
                dash = True
    else:
        _copy_out_l(buf, out_cursor + (width - total) - cell_exp[0],
                    half_buf + cell_first[0], abs_exp)
        total = (total + abs_exp) & 0xFFFFFFFF
        # LAB_00463a13:
        if -1 < cell_sign[0]:
            if 0 < cell_sign[0] and (flags & 0x10) != 0:
                buf[out_cursor + (width - total) - 1] = 0x2B
        else:
            dash = True
    if dash:
        buf[out_cursor + (width - total) - 1] = 0x2D
    # LAB_00463a38:
    if buf_addr == _L_B0:
        return 0
    FUN_0046e184(buf_addr)
    return 0


FUN_00462f40 = format_float_field
