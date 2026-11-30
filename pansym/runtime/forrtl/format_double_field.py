"""format_double_field (FUN_00462270) — FORRTL F/E/D (and comma/edit-flagged)
floating-point field formatter for 64-bit IEEE doubles (Pansym98.exe).

Native address range: 0x462270 .. 0x462eda (exclusive end), 3178 addresses,
265 basic blocks (Ghidra 12.2).
Native signature:  int FUN_00462270(undefined4 *param_1, uint param_2,
                   uint param_3, uint param_4, int param_5, int param_6,
                   uint param_7, undefined4 *param_8, undefined4 param_9,
                   byte param_10)   [cdecl]
Frame:            PUSH EBP; SUB ESP,0xb0; locals: local_b4[32] @ EBP-0xb0
                  (its address kept in [EBP-4] as local_8), local_10
                  @ -0xc, local_c @ -8, local_18 @ -0x14, local_1c @ -0x18,
                  local_14 @ -0x10, local_28/sStack_26 @ -0x24, sStack_24 @
                  -0x20, uStack_22 @ -0x1e, local_34 @ -0x30 (0x80),
                  local_30 @ -0x2c (0x40), local_2c @ -0x28; the param_1
                  stack slot is reused for param_2 (uVar5) and the param_8
                  slot for bVar13 / the mantissa digit count
Globals touched:  _DAT_0047ace0 = 0.0, _DAT_0047bb88 = 0.1,
                  _DAT_0047bb90 = 10.0, _DAT_0047bb98 = 1e7,
                  _DAT_0047bba0 = 1.0 (all read verbatim from the PE image)
Calls:            _malloc/FUN_0046e1b3 (0x46e1b3; this slice), FUN_0046e184
                  (0x46e184; this slice), FUN_00467f60 (0x467f60, the
                  double-to-ascii engine; other slice)
Caller:           0x459a20 (output_edit_dispatch; tags 0x1a-0x1e
                  numeric/F/E/D edit, item types 0x28/0x29/0x2c/0x30/0x31)

Translation notes:
- param_1 is the NATIVE ADDRESS of the 8-byte double inside the caller's
  `mem`; width = param_2, scale (k) = param_3, fraction digits (d) =
  param_4, descriptor words = param_5/param_6, edit flags = param_7,
  output = param_8 as the (buf, off) pair, param_10 a byte of mode flags.
  `mem` is taken as an optional trailing argument; without it the double
  cannot be read (UNRESOLVED at the output_edit_dispatch call sites, which
  currently forward only the address).
- Local digit buffer: 128-byte stack buffer local_b4, or a _malloc'd
  buffer of max(width + 2, tmp9) * 2 + 4 bytes when the field is wide
  (tmp9 = 0x11 when (int)frac_digits < 0x12, else frac_digits + 2; malloc
  only when the respective quantity reaches 0x40).  local_b4 is given the
  synthetic native address 0x1F000D00 (this stream's synthetic frame
  region); heap blocks are native arena addresses per the FUN_0046e1f1
  contract, so the local buffer is addressed UNIFORMLY as a native
  pointer and routed by _loc() to either backing store.
- All output writes go to the (buf, off) pair; the C `param_8` pointer is
  modelled as the integer cursor `out_cursor` (starting at off) and the
  entry-saved value as `base` = off.  Star/space fills are the
  STOSD.REP(imm32) + STOSB.REP(imm8) idioms; copies are MOVSD.REP +
  MOVSB.REP (dword chunks then bytes, literally).  Output pointer adds
  are plain Python adds (house convention); the sums are non-negative in
  every reachable path.
- Star/space FILL COUNTS always reload the entry-saved width from the
  [EBP+8] slot (saved_width); the recomputed comma-width is a comparison
  operand only (Ghidra merges the two into one `uVar5`; the asm reloads
  are `MOV ECX,[EBP+8]` at 0x4623d4/0x46270f/0x462d1c etc.).
- FUN_00467f60 receives (lo32, hi32, width, scale, flags, out_native_addr,
  &first, &end, &exp, &sign, &status) with the out-cells as one-element
  lists (bridge convention).  UNRESOLVED cross-module: FUN_00467f60
  (other slice) must resolve out_native_addr against the same arena /
  dispatcher backings.
- Double arithmetic: the value is loaded/stored through the 8-byte local
  (x87 80-bit intermediates rounded to binary64 at each FSTP, matching
  Python float); the scaled value is re-split into the four 16-bit words
  after every store, mirroring SUB82/(ulonglong) casts.  The zero path,
  the 1.0/1e7 range test and the |9 vs |1 flag merges were verified
  against the raw PE bytes (0x46242d..0x462476, 0x462546..0x462560).
- The signed-overflow idiom `uVar8 != width && SBORROW4(uVar8,width)
  == (iVar9 < 0)` of the pseudocode is, per the raw bytes at
  0x462db1-0x462dc0, a plain signed `JG 0x4628f3` (star when uVar8 >
  width); the translation follows the disassembly (the SBB/NEG comma
  idioms elsewhere were kept as written, being equivalent).


Moved from the flat ``port_sync/FUN_00462270.py`` to
``pansym/runtime/forrtl/format_double_field.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00462270.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

from pansym.native.crt_malloc_core import heap_arena_base, heap_arena_bytes   # arena contract
from pansym.native.heap import _malloc                                  # native 0x46e1b3
from pansym.native.crt_free import FUN_0046e184                        # native 0x46e184

# PE-image constants (read verbatim from the binary).
_D_0047ACE0 = 0.0          # 0x47ace0
_D_0047BB88 = 0.1          # 0x47bb88
_D_0047BB90 = 10.0         # 0x47bb90
_D_0047BB98 = 10000000.0   # 0x47bb98
_D_0047BBA0 = 1.0          # 0x47bba0

# Synthetic stack buffer local_b4 (128 bytes) + heap-arena routing.
_L_B4 = 0x1F000D00
_STACK_B4 = bytearray(128)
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


def _loc(addr: int):
    """Route a native local-buffer address to (bytearray, offset)."""
    if _ARENA_BASE <= addr < _ARENA_BASE + _ARENA_SIZE:
        return heap_arena_bytes(), addr - _ARENA_BASE
    if _L_B4 <= addr < _L_B4 + 128:
        return _STACK_B4, addr - _L_B4
    # Synthetic staging regions of sibling drivers that keep their stack
    # locals in the shared image arena (scratch_name_prompt_driver at
    # FUN_004609c0: 0x1F000A00..0x1F000C50).  Serve through the same arena
    # so cross-module writes stay visible.
    if 0x1F000A00 <= addr < 0x1F000D00:
        from pansym.native.arena import image_arena
        return _ArenaSlice(image_arena(), addr), 0
    raise AssertionError(
        "UNRESOLVED: local buffer address 0x%x outside heap arena and "
        "stack buffer" % addr)


class _ArenaSlice:
    """Bytearray-like fixed window over the shared image arena (see _loc)."""

    __slots__ = ("_arena", "_base")

    def __init__(self, arena: dict, base: int):
        self._arena = arena
        self._base = base

    def __getitem__(self, i):
        if isinstance(i, slice):
            return bytes(self._arena.get((self._base + k) & 0xFFFFFFFF, 0)
                         & 0xFF for k in range(*i.indices(1 << 30)))
        return self._arena.get((self._base + i) & 0xFFFFFFFF, 0) & 0xFF

    def __setitem__(self, i, v) -> None:
        if isinstance(i, slice):
            start = i.start or 0
            for k, b in enumerate(bytes(v)):
                self._arena[(self._base + start + k) & 0xFFFFFFFF] = b & 0xFF
            return
        self._arena[(self._base + i) & 0xFFFFFFFF] = v & 0xFF


class _BufView:
    """Writable char view over a native local-buffer address (routes
    through _loc so callee stores land in the caller's stack/heap
    staging; FUN_00467f60 writes digits through param_6)."""

    __slots__ = ("_addr",)

    def __init__(self, addr: int):
        self._addr = addr

    def __getitem__(self, i):
        if isinstance(i, slice):
            return bytes(_rd8l(self._addr + k) for k in range(*i.indices(1 << 30)))
        return _rd8l(self._addr + i)

    def __setitem__(self, i, v):
        if isinstance(i, slice):
            start = i.start or 0
            for k, b in enumerate(v):
                _wr8l(self._addr + start + k, b)
            return
        _wr8l(self._addr + i, v)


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


def _words_of_double(d: float):
    """The four 16-bit words of a binary64 value (SUB82/(ulonglong) idiom)."""
    b = struct.pack('<d', d)
    w = struct.unpack('<HHHH', b)
    return w[0], w[1], w[2], w[3]


def _double_of_words(w0: int, w1: int, w2: int, w3: int) -> float:
    return struct.unpack('<d', struct.pack('<HHHH', w0 & 0xFFFF, w1 & 0xFFFF,
                                           w2 & 0xFFFF, w3 & 0xFFFF))[0]


def format_double_field(value_addr: int, width: int, scale: int,
                        frac_digits: int, exp_width: int, exp_digits: int,
                        flags: int, dest, param_9: int, mode_flags: int,
                        mem=None) -> int:
    """Mirror of 0x462270..0x462ed9 (see docstring).

    Returns 0 (ok), 2 (overflow/star), 4 (bad mode), or the formatter
    status (0xa / 0xb / 0xc ...).
    """
    from pansym.runtime.forrtl.format_double_to_string import FUN_00467f60    # native 0x467f60 (other slice)

    if mem is None:
        raise ValueError("UNRESOLVED: format_double_field needs `mem` to "
                         "read the double at value_addr (0x%x)"
                         % (value_addr,))
    buf, base = dest
    out_cursor = base                        # the param_8 cursor
    saved_width = width & 0xFFFFFFFF         # entry-saved width ([EBP+8])
    width = width & 0xFFFFFFFF
    scale = scale & 0xFFFFFFFF
    frac_digits = frac_digits & 0xFFFFFFFF
    flags = flags & 0xFFFFFFFF

    # 0x46227d-0x462293: split the double into its four 16-bit words
    _d0 = _r32m(mem, value_addr)
    _d1 = _r32m(mem, value_addr + 4)

    # PANSYM_DUMP_FMT_ENTRY (env-gated, inert by default): dump every
    # formatter call's value bits + field descriptor as JSONL.
    from pansym import trace as _trace
    _f22p = _trace.path("PANSYM_DUMP_FMT_ENTRY")
    if _f22p:
        import json as _f22json
        with open(_f22p, "a") as _f22f:
            _f22f.write(_f22json.dumps({
                "va": value_addr, "d0": _d0, "d1": _d1,
                "width": width, "scale": scale, "frac": frac_digits,
                "expw": exp_width, "expd": exp_digits,
                "flags": flags & 0xFFFFFFFF}) + "\n")

    w0 = _d0 & 0xFFFF                        # (short)local_28
    w1 = (_d0 >> 16) & 0xFFFF                # sStack_26
    w2 = _d1 & 0xFFFF                        # sStack_24
    w3 = (_d1 >> 16) & 0xFFFF                # uStack_22

    buf_addr = _L_B4                         # local_8 = &local_b4
    buf_size = 0x80                          # local_34
    buf_half = 0x40                          # local_30
    cell_first = [0]                         # out-cells (one-list bridge)
    cell_exp = [0]                           # local_c
    cell_sign = [0]                          # local_18
    cell_end = [0]                           # local_1c
    cell_status = [0]                        # local_14
    carry = 0                                # local_2c

    # 0x462295-0x462303: buffer sizing + optional _malloc
    if _i32(frac_digits) < 0x12:
        tmp9 = 0x11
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
            return 2                         # 0x462921: MOV EAX,2
        buf_half = size // 2                 # native CDQ/SAR (size >= 0)

    # 0x462304-0x46232f: the 0x200 / 0x400 flag folds (scale := d or k)
    if (flags & 0x200) != 0:
        flags = flags | 1
        frac_digits = (frac_digits + 2) & 0xFFFFFFFF
        scale = 3
    if (flags & 0x400) != 0:
        flags = flags | 1
        scale = 1

    # 0x462331-0x462373: NaN/Inf/denormal test on the raw exponent bits
    rem_width = width                        # 0x462373: uVar6 = width
    if ((w3 & 0x7FF0) == 0x7FF0 or
            ((w3 & 0x7FF0) == 0 and
             ((((w3 & 0xF) != 0 or w2 != 0)
               or w1 != 0) or w0 != 0))):
        flags = flags | 1                    # LAB_00462555
    elif (flags & 3) == 0:
        # 0x462373-0x4623d0: finite value, no F/E/D mode bits yet
        dval = _double_of_words(w0, w1, w2, w3)
        if dval <= _D_0047ACE0:
            dval = -dval                     # native FCHS
        if dval == _D_0047ACE0:
            # zero value
            if (flags & 0x100000) == 0:
                flags = flags | 9            # goto LAB_0046254a (|= 9)
            else:
                flags = flags | 2
                scale = 0
                if (mode_flags & 1) == 0:
                    if exp_digits == 0:
                        tmp9 = 4
                    else:
                        tmp9 = (exp_digits + 2) & 0xFFFFFFFF
                    frac_digits = (frac_digits - 1) & 0xFFFFFFFF
                    rem_width = (width - tmp9) & 0xFFFFFFFF
                    if _i32(frac_digits) < 0:
                        # 0x4623d4-0x462421: star fill, free, return 2
                        _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A,
                                  0x2A)
                        if buf_addr == _L_B4:
                            return 2
                        FUN_0046e184(buf_addr)
                        return 2
        elif (flags & 0x100000) == 0 and (mode_flags & 1) != 0:
            # 0x46242d-0x462474 (raw-byte verified): |1 outside [1,1e7)
            if dval < _D_0047BBA0 or _D_0047BB98 <= dval:
                flags = flags | 1
            else:
                flags = flags | 2
                scale = 0
        else:
            # 0x462471-0x462503: FUN_00467f60 on the shifted buffer half
            half_buf = (buf_half + buf_addr) & 0xFFFFFFFF
            FUN_00467f60(_d0, _d1, width, tmp9, flags | 0x44000002,
                         _BufView(half_buf), cell_first, cell_end, cell_exp,
                         cell_sign, cell_status)
            if (cell_status[0] != 0 and cell_status[0] != 10
                    and cell_status[0] != 0xB and cell_status[0] != 0xC):
                _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
                if buf_addr == _L_B4:
                    return 2
                FUN_0046e184(buf_addr)
                return 2
            adjusted = False
            if (-2 < _i32(cell_exp[0])
                    and _i32(cell_exp[0]) < _i32((frac_digits + 1)
                                                 & 0xFFFFFFFF)
                    and cell_status[0] != 0xB):
                # digit scan (0x462524-0x46252e)
                tmp9 = cell_first[0]
                found_lt9 = False
                while tmp9 < _i32((cell_first[0] + frac_digits)
                                  & 0xFFFFFFFF):
                    if _i8(_rd8l(half_buf + tmp9)) < 0x39:
                        found_lt9 = True
                        break
                    tmp9 = (tmp9 + 1) & 0xFFFFFFFF
                # on exhaustion tmp9 == cell_first + frac_digits (next read)
                if found_lt9 or _i8(_rd8l(half_buf + tmp9)) < 0x35:
                    # LAB_0046253d
                    if cell_exp[0] != 0xFFFFFFFF:
                        rem_width = cell_exp[0]
                        adjusted = True
                elif _i32(cell_exp[0]) < _i32(frac_digits):
                    rem_width = (cell_exp[0] + 1) & 0xFFFFFFFF
                    adjusted = True
            if adjusted:
                # LAB_004625bc (skips LAB_0046254a)
                frac_digits = (frac_digits - rem_width) & 0xFFFFFFFF
                if exp_digits == 0:
                    tmp9 = 4
                else:
                    tmp9 = (exp_digits + 2) & 0xFFFFFFFF
                scale = 0
                flags = flags | 2
                rem_width = (width - tmp9) & 0xFFFFFFFF
            else:
                flags = flags | 9            # LAB_0046254a
    # LAB_00462550 (all paths funnel here):
    width = rem_width
    if (flags & 2) == 0:
        flags = flags | 1                    # LAB_00462555

    # ---- (flags & 1): the formatted-field branch ----------------------
    if (flags & 1) != 0:
        exp_width = 1
        if _i32(frac_digits) < 1 and _i32(scale) < 1:
            _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
            if buf_addr == _L_B4:
                return 2
            FUN_0046e184(buf_addr)
            return 2
        if _i32(scale) < 1:
            tmp9 = (scale + frac_digits) & 0xFFFFFFFF
        else:
            tmp9 = (frac_digits + 1) & 0xFFFFFFFF
        FUN_00467f60(_d0, _d1, tmp9, frac_digits, flags | 0x44000009,
                     _BufView(buf_addr), cell_first, cell_end, cell_exp, cell_sign,
                     cell_status)
        if cell_status[0] != 0 and cell_status[0] != 10 \
                and cell_status[0] != 0xB and cell_status[0] != 0xC:
            _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
            if buf_addr == _L_B4:
                return 2
            FUN_0046e184(buf_addr)
            return 2
        if cell_status[0] == 0xB:
            # LAB_00462682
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
        # 0x4626b6-0x4626d6: space fill the output field
        _fill_out(buf, out_cursor, saved_width, 0x20202020, 0x20)
        if cell_status[0] == 10:
            if _i32(width) < _i32(cell_exp[0]):
                # LAB_0046270f: star fill via the cursor, then LAB_00462756
                _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
                if buf_addr != _L_B4:
                    FUN_0046e184(buf_addr)
                return cell_status[0]
            if (flags & 0x100) == 0:
                out_cursor = out_cursor + 1      # LAB_00462739
        elif cell_status[0] != 0xC:
            # ---- E-format path (0x46277a-0x462b32) ----
            if (flags & 0x200) != 0:
                scale = _i32(cell_exp[0]) % 3
                if _i32(scale) < 1:
                    scale = (scale + 3) & 0xFFFFFFFF
                if cell_status[0] == 0xB:
                    scale = 1
                    cell_exp[0] = 1
                elif 2 < _i32(scale):
                    pass                     # goto LAB_0046281b
                else:
                    cell_end[0] = (cell_end[0] - 3
                                   + _i32(scale)) & 0xFFFFFFFF
                    frac_digits = ((frac_digits - 3) + _i32(scale)) \
                        & 0xFFFFFFFF
                    if _i8(_rd8l(cell_end[0] + buf_addr)) < 0x35:
                        # LAB_0046280f: terminate the digit string
                        _wr8l(cell_end[0] + buf_addr, 0)
                    else:
                        # comma operator: tmp9 = cell_end - 1, then test
                        tmp9 = (cell_end[0] - 1) & 0xFFFFFFFF
                        if tmp9 < cell_first[0]:
                            # LAB_0046280f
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
            # LAB_0046281b:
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
                if tmp3 < 0:
                    _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A,
                              0x2A)
                    if buf_addr == _L_B4:
                        return 2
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
                # LAB_004628f3
                _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
                if buf_addr != _L_B4:
                    FUN_0046e184(buf_addr)
                return 2
            rem_width = (frac_digits + 2 + exp_digits) & 0xFFFFFFFF
            if _i32(cell_sign[0]) < 0 or (flags & 0x10) != 0:
                rem_width = (rem_width + 1) & 0xFFFFFFFF
            if carry != 0:
                rem_width = (rem_width + 1) & 0xFFFFFFFF
            if 0 < _i32(scale):
                rem_width = (rem_width + 1) & 0xFFFFFFFF
            if exp_width != 0:
                rem_width = (rem_width + 1) & 0xFFFFFFFF
            if _i32(rem_width) <= _i32(width):
                # ---- E-format emit (0x46292d-0x462b1f) ----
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
                    exp = exp // 10    # native IDIV; exp > 0 here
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
                out_cursor = frac_digits        # param_8 repurposed (count)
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
                    if _i32(out_cursor) < 0:
                        # native fills from the ORIGINAL cursor (EBX); the
                        # param_8 slot was repurposed as the digit count
                        _fill_out(buf, base, saved_width, 0x2A2A2A2A, 0x2A)
                        if buf_addr == _L_B4:
                            return 2
                        FUN_0046e184(buf_addr)
                        return 2
                    _copy_out_l(buf,
                                base + (width - out_cursor - tmp9) + 1,
                                (buf_addr + scale + cell_first[0]),
                                out_cursor)
                    frac_digits = out_cursor    # native for-update artifact
                tmp9 = (tmp9 + frac_digits) & 0xFFFFFFFF
                saved_width = (tmp9 + 1) & 0xFFFFFFFF
                buf[base + (width - tmp9)] = 0x2E
                if _i32(scale) < 1:
                    # 2026-11-27 cycle-32 FIX (cdb + disasm-verified): the
                    # sign test is the native SIGNED `test eax,eax / jl`
                    # at 0x462a9f-0x462aa4 on the cell_sign kind code
                    # ([ebp-0x14]); the kind code is a u32 (0xFFFFFFFD for
                    # negative), so the comparison must wrap through _i32.
                    # The unwrapped `-1 < cell_sign[0]` was True for
                    # negative values, emitting a bogus leading '0' and
                    # bumping saved_width past width, which pushed the '-'
                    # store (0x462af9) one byte before the field — the
                    # E-format sign-loss class (ou "-.1416E-02" printed as
                    # "0.1416E-02"; evidence:
                    # validation/debug/yn_sign_20261127/).
                    if (_i32(saved_width) <= _i32(width)
                        and (saved_width != width
                             or (-1 < _i32(cell_sign[0])
                                 and (flags & 0x10) == 0))):
                        tmp3 = width - saved_width
                        saved_width = tmp9 + 2
                        buf[base + tmp3] = 0x30
                else:
                    _copy_out_l(buf, base + (width - saved_width - scale) + 1,
                                buf_addr + cell_first[0], scale)
                    saved_width = (saved_width + scale) & 0xFFFFFFFF
                if carry != 0:
                    tmp9 = (width - saved_width) & 0xFFFFFFFF
                    saved_width = (saved_width + 1) & 0xFFFFFFFF
                    buf[base + tmp9] = 0x31
                # env-gated cycle-32 evidence hook (inert without
                # PANSYM_TRACE_EFMT): dump the E-emit sign decision cells.
                from pansym import trace as _trace
                _e32p = _trace.path("PANSYM_TRACE_EFMT")
                if _e32p:
                    import json as _e32j
                    with open(_e32p,
                              "a") as _e32f:
                        _e32f.write(_e32j.dumps({
                            "fn": "462270e",
                            "cell_sign": cell_sign[0],
                            "width": _i32(width),
                            "saved_width": _i32(saved_width),
                            "tmp9": _i32(tmp9),
                            "scale": _i32(scale),
                            "carry": carry,
                            "flags": flags,
                            "d_lo": _d0, "d_hi": _d1,
                            "field": "".join(
                                chr(buf[base + _k] & 0xFF)
                                for _k in range(max(0, min(_i32(saved_width),
                                                           32)))),
                        }) + "\n")
                if _i32(cell_sign[0]) < 0:
                    buf[base + ((width - saved_width) & 0xFFFFFFFF)] = 0x2D
                elif (flags & 0x10) != 0 and _i32(saved_width) <= _i32(width):
                    buf[base + ((width - saved_width) & 0xFFFFFFFF)] = 0x2B
                if buf_addr == _L_B4:
                    return 0
                FUN_0046e184(buf_addr)
                return 0
            # does not fit: LAB_004628f3
            _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
            if buf_addr != _L_B4:
                FUN_0046e184(buf_addr)
            return 2
        # ---- cell_status == 0xC comma path (0x462d0b-0x462d82) ----
        saved_width = 1 if ((1 if cell_sign[0] < 0 else 0)
                            + cell_exp[0]) != 0 else 0
        if (((-width) & 0xFFFFFFFF) != ((-saved_width) & 0xFFFFFFFF)
                and _i32(width) <= _i32(saved_width)):
            # LAB_0046270f
            _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
            if buf_addr != _L_B4:
                FUN_0046e184(buf_addr)
            return cell_status[0]
        if (flags & 0x100) == 0:
            out_cursor = out_cursor + 1
        if _i32(cell_sign[0]) < 0:
            buf[out_cursor] = 0x2D
            out_cursor = out_cursor + 1        # LAB_00462739
        # 0x4627d7-0x4627ec: copy cell_exp digits to the output cursor
        _copy_out_l(buf, out_cursor, buf_addr + cell_first[0], cell_exp[0])
        out_cursor = out_cursor + cell_exp[0]
        # LAB_00462756:
        if buf_addr != _L_B4:
            FUN_0046e184(buf_addr)
        return cell_status[0]
    # ---- (flags & 1) == 0: the plain F-format path --------------------
    if (flags & 2) == 0:
        _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
        if buf_addr != _L_B4:
            FUN_0046e184(buf_addr)
        return 4
    if scale != 0:
        if _i32(scale) < 1:
            tmp3 = -_i32(scale)
            if 0 < tmp3:
                while True:
                    dval = _double_of_words(w0, w1, w2, w3) * _D_0047BB88
                    tmp3 = (tmp3 - 1) & 0xFFFFFFFF
                    w0, w1, w2, w3 = _words_of_double(dval)
                    if tmp3 != 0:
                        continue
                    break
        else:
            while True:
                dval = _double_of_words(w0, w1, w2, w3) * _D_0047BB90
                scale = (scale - 1) & 0xFFFFFFFF
                w0, w1, w2, w3 = _words_of_double(dval)
                if scale != 0:
                    continue
                break
    half_buf = (buf_half + buf_addr) & 0xFFFFFFFF
    _d0 = ((w1 << 16) | w0) & 0xFFFFFFFF
    _d1 = ((w3 << 16) | w2) & 0xFFFFFFFF
    FUN_00467f60(_d0, _d1, width, frac_digits, flags | 0x44000002,
                 _BufView(half_buf), cell_first, cell_end, cell_exp, cell_sign,
                 cell_status)
    if (cell_status[0] != 0 and cell_status[0] != 10
            and cell_status[0] != 0xB and cell_status[0] != 0xC):
        _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
        if buf_addr == _L_B4:
            return 2
        FUN_0046e184(buf_addr)
        return 2
    abs_exp = cell_exp[0]
    if _i32(cell_exp[0]) < 0:
        abs_exp = (-cell_exp[0]) & 0xFFFFFFFF
    # zero-fill [buf_addr, buf_addr+buf_half+cell_first) and
    # [buf_addr+cell_end+buf_half, buf_addr+buf_size) with 0x30
    off = buf_addr
    for _ in range(((buf_half + cell_first[0]) & 0xFFFFFFFF) >> 2):
        _wr32l(off, 0x30303030)
        off += 4
    for _ in range((buf_half + cell_first[0]) & 3):
        _wr8l(off, 0x30)
        off += 1
    tmp8 = ((buf_size - cell_end[0]) - buf_half) & 0xFFFFFFFF
    off = (cell_end[0] + buf_half + buf_addr) & 0xFFFFFFFF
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
        if buf_addr != _L_B4:
            FUN_0046e184(buf_addr)
        return cell_status[0]
    if cell_status[0] == 0xC:
        saved_width = (1 if ((1 if cell_sign[0] < 0 else 0)
                             + cell_exp[0]) != 0 else 0)
        if (((-width) & 0xFFFFFFFF) == ((-saved_width) & 0xFFFFFFFF)
                or _i32(saved_width) < _i32(width)):
            if (flags & 0x100) == 0:
                out_cursor = out_cursor + 1
            if _i32(cell_sign[0]) < 0:
                buf[out_cursor] = 0x2D
                out_cursor = out_cursor + 1
            _copy_out_l(buf, out_cursor, half_buf + cell_first[0],
                        cell_exp[0])
        else:
            _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
        if buf_addr != _L_B4:
            FUN_0046e184(buf_addr)
        return cell_status[0]
    # ---- plain F-format emit (0x462d8c-0x462e96) ----
    total = (frac_digits + 1) & 0xFFFFFFFF   # uVar7
    total_with_sign = total                   # uVar8
    if _i32(cell_sign[0]) < 0:
        total_with_sign = (frac_digits + 2) & 0xFFFFFFFF
    elif (flags & 0x10) != 0:
        total_with_sign = (frac_digits + 2) & 0xFFFFFFFF
    if 0 < _i32(cell_exp[0]):
        total_with_sign = (total_with_sign + abs_exp) & 0xFFFFFFFF
    if cell_exp[0] == 0:
        gap = (total_with_sign - width) & 0xFFFFFFFF
        if _i32(total_with_sign) < _i32(width):
            total_with_sign = (total_with_sign + 1) & 0xFFFFFFFF
        gap = (total_with_sign - width) & 0xFFFFFFFF  # LAB_00462db7
    else:
        gap = (total_with_sign - width) & 0xFFFFFFFF  # LAB_00462db7
    # PSEUDOCODE/DISASSEMBLY DISCREPANCY (bytes verified at
    # 0x462db1-0x462dc0): Ghidra renders this as
    # `uVar8 != width && SBORROW4(uVar8,width) == gap < 0`, but the
    # machine code is `CMP EAX,[EBP+0xc]; JG 0x4628f3`, i.e. a plain
    # signed `total_with_sign > width` overflow test (the gap recompute is
    # its dead left-over).  The disassembly is authoritative.
    if (_i32(total_with_sign) > _i32(width)
            or (_i32(cell_exp[0]) > _i32(exp_width) and exp_width != 0)):
        # LAB_004628f3
        _fill_out(buf, out_cursor, saved_width, 0x2A2A2A2A, 0x2A)
        if buf_addr != _L_B4:
            FUN_0046e184(buf_addr)
        return 2
    if (flags & 0x100) != 0:
        width = total_with_sign
    dst = (width - frac_digits) + out_cursor
    _copy_out_l(buf, dst,
                (half_buf + cell_first[0] + cell_exp[0]) & 0xFFFFFFFF,
                frac_digits)
    buf[dst - 1] = 0x2E
    dash = False
    if _i32(cell_exp[0]) < 1:
        if _i32(width) <= _i32(total):
            pass                                 # goto LAB_00462e5b
        elif (frac_digits + 2) != width:
            # LAB_00462e23:
            buf[out_cursor + (width - total) - 1] = 0x30
            total = (frac_digits + 2) & 0xFFFFFFFF
        elif -1 < _i32(cell_sign[0]):
            if (flags & 0x10) == 0:
                buf[out_cursor + (width - total) - 1] = 0x30
                total = (frac_digits + 2) & 0xFFFFFFFF
            # else goto LAB_00462e5b
        else:
            dash = True                          # straight to the '-' write
        # LAB_00462e5b:
        if not dash:
            if -1 < _i32(cell_sign[0]):
                if 0 < _i32(cell_sign[0]) and (flags & 0x10) != 0:
                    buf[out_cursor + (width - total) - 1] = 0x2B
            else:
                dash = True
    else:
        _copy_out_l(buf, out_cursor + (width - total) - cell_exp[0],
                    half_buf + cell_first[0], abs_exp)
        total = (total + abs_exp) & 0xFFFFFFFF
        # LAB_00462e5b:
        if -1 < _i32(cell_sign[0]):
            if 0 < _i32(cell_sign[0]) and (flags & 0x10) != 0:
                buf[out_cursor + (width - total) - 1] = 0x2B
        else:
            dash = True
    if dash:
        buf[out_cursor + (width - total) - 1] = 0x2D
    # LAB_00462e80:
    if buf_addr != _L_B4:
        FUN_0046e184(buf_addr)
    return 0


FUN_00462270 = format_double_field
