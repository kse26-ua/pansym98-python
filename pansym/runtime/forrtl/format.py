"""format — FORRTL format compiler/interpreter + field formatters
(deep-refactor step 14 merge, docs/refactor/ARCHITECTURE.md section 2.10).

This module merges the collision-free subset of the format family
(AST-verified: the only shared top-level names are the identical pure
helpers _DIGITS/_fill/_s32/_sar32 — no per-module cell mirrors, no
mutable state, no import cycles in the collapsed top-level import
graph).  Each original module docstring is kept verbatim as a bare
string literal at the head of its section; no statement was edited,
reordered within a section, or removed except the duplicated
``from __future__ import annotations`` lines (only one may head a
module).

The colliding siblings moved as individual package modules under
``pansym/runtime/forrtl/`` per the collision rule (PROGRESS.md open
questions): the format interpreter/compiler core (FUN_0045af20,
FUN_00455780, FUN_004533a0, FUN_004536e0, FUN_00453b60, FUN_00453df0,
FUN_00453f10, FUN_0045b690, FUN_004565c0) and the F/E/D field
formatters (FUN_00462270, FUN_00462f40) plus FUN_00461a00 /
FUN_00461f60 / FUN_004620f0 carry per-module mirrors that a merge
would unify (_Ref cell-wrapper class, _ARENA_BASE, and _i32/_u32/_fill/
_byte_at defs with differing bodies).  Every flat source module is now
a module-alias transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_00453e10.py (moved verbatim; original docstring below)
# =====================================================================

"""wseq_scale_factor_skip (FUN_00453e10) — FORRTL wseq scale-factor
("kP" trailing syntax) skipper: after a refill-safe whitespace skip,
consumes ',' [+-] digits [. digits] [EeDdQq digits] ')' and clears the
table flag bits 0x10/0x1000.

Native address range: 0x453e10 .. 0x453f0a (exclusive end), 250 addresses,
31 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00453e10(int param_1)   [cdecl]
Frame:             PUSH EBP; MOV EBP,ESP; PUSH ESI/EDI.
Globals touched:   none.
Calls:             format_skip_whitespace_refill (0x453f10).
Callers:           0x452cd0 (wseq_record_emit_engine).

Translation notes:
- Scale-factor skipper (wseq "kP" trailing syntax): param_1 is the unit
  cb (_UCB of FUN_00458cb0); iVar2 = cb[0x4c] table block; cb+0x2c /
  cb+0x34 are the char* cursor / bound pointer slots.
  format_skip_whitespace_refill error -> *(iVar2+0x14) = status and
  return.
- On ',' the cursor advances; an optional '+'/'-' is consumed; the first
  digit test is STRICTLY between '0' and '9' (native JLE/JGE at
  0x453e44-0x453e4b exclude both endpoints — kept literally).  Integer
  digits, an optional '.' fraction and an optional E/e/D/d/Q/q exponent
  are skipped (each step bounded by cursor < cb+0x34); a closing ')'
  advances once more and clears flag bits 0x10 and 0x1000
  (&= 0xffffefef).  Any mismatch leaves 0xc000003b in *(iVar2+0x14).
"""


from pansym.runtime.forrtl.format_skip_whitespace_refill import format_skip_whitespace_refill  # native 0x453f10 (this batch)


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _ptr_add(p, n: int):
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return ("PTR", p[1], p[2] + n)
    raise TypeError(f"UNRESOLVED pointer arithmetic on: {p!r}")


def _byte_at(p) -> int:
    if isinstance(p, tuple) and len(p) == 3 and p[0] == "PTR":
        return p[1][p[2]]
    raise TypeError(f"UNRESOLVED byte read on: {p!r}")


def _ptr_lt(a, b) -> bool:
    if (isinstance(a, tuple) and isinstance(b, tuple)
            and a[0] == "PTR" and b[0] == "PTR" and a[1] is b[1]):
        return a[2] < b[2]
    raise TypeError(f"UNRESOLVED pointer comparison: {a!r} < {b!r}")


def _tg32(tab, off: int) -> int:
    return _u32(tab[off >> 2])


def _ts32(tab, off: int, val: int) -> None:
    tab[off >> 2] = _u32(val)


def wseq_scale_factor_skip(cb) -> None:
    """Mirror of 0x453e10..0x453f09.

    cb: unit cb (_UCB).  Returns None (native void).
    """
    tab = cb.get_ptr(0x4C)                 # native *(int*)(param_1 + 0x4c)
    status = format_skip_whitespace_refill(cb, tab)
    if status != 0:
        _ts32(tab, 0x14, status)
        return
    pcVar5 = cb.get_ptr(0x2C)              # native *(char**)(param_1 + 0x2c)
    if _byte_at(pcVar5) == 0x2C:           # native ','
        cb.set_ptr(0x2C, _ptr_add(pcVar5, 1))
        cVar1 = _byte_at(_ptr_add(pcVar5, 1))   # native pcVar5[1]
        if (cVar1 == 0x2B) or (cVar1 == 0x2D):    # '+' '-'
            cb.set_ptr(0x2C, _ptr_add(pcVar5, 2))
        pcVar5 = cb.get_ptr(0x2C)
        c = _byte_at(pcVar5)
        if (0x30 < c) and (c < 0x39):      # native STRICT '0' < c < '9'
            pcVar3 = cb.get_ptr(0x34)      # native *(char**)(param_1+0x34)
            while _ptr_lt(cb.get_ptr(0x2C), pcVar3):
                cVar1 = _byte_at(cb.get_ptr(0x2C))
                if (cVar1 < 0x30) or (0x39 < cVar1):
                    break
                pcVar5 = _ptr_add(cb.get_ptr(0x2C), 1)
                cb.set_ptr(0x2C, pcVar5)
            if _byte_at(cb.get_ptr(0x2C)) == 0x2E:    # '.'
                pcVar5 = _ptr_add(cb.get_ptr(0x2C), 1)
                cb.set_ptr(0x2C, pcVar5)
                while _ptr_lt(pcVar5, pcVar3) \
                        and (0x2F < _byte_at(pcVar5)) \
                        and (_byte_at(pcVar5) < 0x3A):
                    pcVar5 = _ptr_add(pcVar5, 1)
                    cb.set_ptr(0x2C, pcVar5)
            cVar1 = _byte_at(cb.get_ptr(0x2C))
            if cVar1 in (0x45, 0x65, 0x44, 0x64, 0x51, 0x71):  # E e D d Q q
                pcVar5 = _ptr_add(cb.get_ptr(0x2C), 1)
                cb.set_ptr(0x2C, pcVar5)
                while _ptr_lt(pcVar5, pcVar3) \
                        and (0x2F < _byte_at(pcVar5)) \
                        and (_byte_at(pcVar5) < 0x3A):
                    pcVar5 = _ptr_add(pcVar5, 1)
                    cb.set_ptr(0x2C, pcVar5)
            if _byte_at(cb.get_ptr(0x2C)) == 0x29:      # ')'
                cb.set_ptr(0x2C, _ptr_add(cb.get_ptr(0x2C), 1))
                _ts32(tab, 0x20, _tg32(tab, 0x20) & 0xFFFFEFEF)
                return
    _ts32(tab, 0x14, 0xC000003B)
    return


# Backward-compat alias: earlier polished modules import the raw name.
FUN_00453e10 = wseq_scale_factor_skip


# =====================================================================
# Section: FUN_00461b60.py (moved verbatim; original docstring below)
# =====================================================================

"""format_logical_field_split (FUN_00461b60) — FORRTL logical (L-format)
field formatter, sibling of FUN_00461a00 (Pansym98.exe).

Native address range: 0x461b60 .. 0x461cbb (exclusive end), 347 addresses,
26 basic blocks (Ghidra 12.2, body range 0x461b60-0x461cbb).
Native signature:  undefined4 FUN_00461b60(uint param_1, int param_2,
                   int param_3, uint param_4, undefined4 *param_5)
                   [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI; ... POP EDI/ESI/EBX;
                  POP EBP; RET
Caller:           0x459a20
Calls:            none (leaf)

What it does (literal):
  Logical (L-format) field formatter, sibling of format_logical_field
  without the flag byte and with the value split over (value | value_hi).
  Width = field_width, flags = flag_word, destination = dest.
  Returns 6 if field_width < 0, 4 if (int)flag_word < 0, else 0.
  - flags == 0: right-justified "1" (value odd) / "0".
  - flags & 0x4000000: "T" (value odd) / "F".
  - flags & 0x2000000: "TRUE" (value != 0 or value_hi != 0) / "FALSE",
    right-justified in width.
  Space fill via the STOSD 0x20202020 + STOSB 0x20 idiom.

Translation notes:
- Verified against FUN_00461b60.asm.txt: the 0x4000000 arm tests only
  (value & 1) (asm AND ECX,1; OR with zero; JZ -> 'F'), and the 0x2000000
  arm tests value | value_hi (asm OR EDX,ESI; JZ -> "FALSE").
- value_hi is used only in the 0x2000000 arm (native [EBP+0xc]).
- dest modelled as a (buf, off) pair (house convention).
"""


def _s32(x: int) -> int:
    """Reinterpret u32 as signed int32."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x


def _fill(buf, off: int, n: int, dword_val: int, byte_val: int) -> int:
    """Mirror of the STOSD.REP(dword) + STOSB.REP(byte) fill idiom."""
    for _ in range(n >> 2):
        buf[off] = dword_val & 0xFF
        buf[off + 1] = (dword_val >> 8) & 0xFF
        buf[off + 2] = (dword_val >> 16) & 0xFF
        buf[off + 3] = (dword_val >> 24) & 0xFF
        off += 4
    for _ in range(n & 3):
        buf[off] = byte_val & 0xFF
        off += 1
    return off


def format_logical_field_split(value: int, value_hi: int, field_width: int,
                               flag_word: int, dest) -> int:
    """Mirror of 0x461b60..0x461cba.

    value: int (u32) — value low word flag (odd/even).
    value_hi: int — value high part (OR-ed with value in the 0x2000000 arm).
    field_width: int — field width in bytes.
    flag_word: int (u32) — flag word.
    dest: (buf, off) — destination buffer.
    Returns: 0, 4, or 6 per the guard chain.
    """
    buf, base = dest
    fill_start = 0
    # 0x461b6a-0x461b7c: TEST field_width; JZ 0x461cb4; JGE 0x461b7f; return 6
    if field_width != 0:
        if field_width < 0:
            return 6
        # 0x461b7f-0x461b87: TEST (int)flag_word; JGE 0x461b90; return 4
        if _s32(flag_word) < 0:
            return 4
        if flag_word == 0:
            # ---- flags == 0: emit '1'/'0' right-justified ----
            if field_width > 1:
                fill_start = field_width - 1
                _fill(buf, base, fill_start, 0x20202020, 0x20)
            if (value & 1) == 0:
                buf[fill_start + base] = 0x31  # '1'
                return 0
            buf[fill_start + base] = 0x30  # '0'
            return 0
        if (flag_word & 0x4000000) != 0:
            # ---- flags & 0x4000000: emit 'T'/'F' ----
            if field_width > 1:
                fill_start = field_width - 1
                _fill(buf, base, fill_start, 0x20202020, 0x20)
            if (value & 1) == 0:
                buf[fill_start + base] = 0x46  # 'F'
                return 0
            buf[fill_start + base] = 0x54  # 'T'
            return 0
        if (flag_word & 0x2000000) != 0:
            # ---- flags & 0x2000000: emit "TRUE"/"FALSE" ----
            if value != 0 or value_hi != 0:
                pad = (field_width - 4) & 0xFFFFFFFF
                if _s32(pad) > 0:
                    _fill(buf, base, pad, 0x20202020, 0x20)
                    fill_start = pad
                buf[fill_start + base] = 0x54       # 'T'
                buf[fill_start + 1 + base] = 0x52   # 'R'
                buf[fill_start + 2 + base] = 0x55   # 'U'
                buf[fill_start + 3 + base] = 0x45   # 'E'
                return 0
            pad = (field_width - 5) & 0xFFFFFFFF
            if _s32(pad) > 0:
                _fill(buf, base, pad, 0x20202020, 0x20)
                fill_start = pad
            buf[fill_start + base] = 0x46       # 'F'
            buf[fill_start + 1 + base] = 0x41   # 'A'
            buf[fill_start + 2 + base] = 0x4C   # 'L'
            buf[fill_start + 3 + base] = 0x53   # 'S'
            buf[fill_start + 4 + base] = 0x45   # 'E'
    return 0


FUN_00461b60 = format_logical_field_split


# =====================================================================
# Section: FUN_00461cc0.py (moved verbatim; original docstring below)
# =====================================================================

"""format_uint_field (FUN_00461cc0) — FORRTL unsigned-integer (I-format)
field formatter (Pansym98.exe).

Native address range: 0x461cc0 .. 0x461e1b (exclusive end), 347 addresses,
36 basic blocks (Ghidra 12.2, body range 0x461cc0-0x461e1b).
Native signature:  undefined4 FUN_00461cc0(uint param_1, uint param_2,
                   int param_3, uint param_4, undefined4 *param_5)
                   [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ECX/EBX/ESI/EDI;
                  epilogue: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET
Caller:           0x459a20
Calls:            none (leaf)

What it does (literal):
  Unsigned-integer (I-format) field formatter.  Value = value, width =
  field_width, digits/minimum = min_digits, flags = flag_word,
  destination = dest.
  Guard chain: field_width == 0 -> 0; (int)field_width < 0 or
  min_digits < 0 -> 6; (int)flag_word < 0 or 0x10 < (int)flag_word -> 4.
  - value == 0 && min_digits == 0: flag_word = 0 (sign/plus suppressed).
  - (int)value < 0: is_negative = true; magnitude via NEG (0x80000000
    stays 0x80000000 — the CMP EAX,EDX / MOV EDX,0x80000000 sequence).
  Digits are produced right-to-left (digit = value % 10, value //= 10 —
  the asm uses the 0xCCCCCCCD multiply-shift unsigned /10, byte-truncated:
  digit_byte = ((value & 0xff) - ((q * 10) & 0xff)) & 0xff, stored +
  0x30), then zero padding '0' while digits remain, then on overflow
  (buffer exhausted with value/sign/zeros pending) the whole field is
  filled with '*' from the buffer base and 2 is returned; otherwise '-'
  (negative) or '+' (flag_word & 0x10) is placed and the rest space-filled
  from the base.  Returns 0 on success, 2 on overflow.

Translation notes:
- All division is UNSIGNED 32-bit (asm DIV/magic-multiply), so value is
  kept as u32 throughout; only the (int) casts are signed.
- dest modelled as a (buf, off) pair; the star/space fills restart at the
  buffer base (asm reloads [EBP+0x18]).
- The comma-sequence while `bVar4 = 0 < min_digits, min_digits =
  min_digits - 1, bVar4 && 0 < (int)uVar3` is emulated statement-by-statement.
"""


_DIGITS = b"0123456789ABCDEF"  # 0x48a024, s_0123456789ABCDEF (shared table)


def _s32(x: int) -> int:
    """Reinterpret u32 as signed int32."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x


def _fill(buf, off: int, n: int, dword_val: int, byte_val: int) -> int:
    """Mirror of the STOSD.REP(dword) + STOSB.REP(byte) fill idiom."""
    for _ in range(n >> 2):
        buf[off] = dword_val & 0xFF
        buf[off + 1] = (dword_val >> 8) & 0xFF
        buf[off + 2] = (dword_val >> 16) & 0xFF
        buf[off + 3] = (dword_val >> 24) & 0xFF
        off += 4
    for _ in range(n & 3):
        buf[off] = byte_val & 0xFF
        off += 1
    return off


def format_uint_field(value: int, field_width: int, min_digits: int,
                      flag_word: int, dest) -> int:
    """Mirror of 0x461cc0..0x461e1a.

    value: int (u32) — value to format.
    field_width: int (u32) — field width in bytes.
    min_digits: int — digit count / zero-padding minimum.
    flag_word: int (u32) — flag word (bit 0x10 = force '+').
    dest: (buf, off) — destination buffer.
    Returns: 0 (ok), 2 (overflow), 4 or 6 (argument error).
    """
    buf, base = dest
    is_negative = False
    # 0x461cc8-0x461cd8: TEST field_width; JZ -> return 0
    if field_width == 0:
        return 0
    # 0x461cdc-0x461ce5: (int)field_width < 0 || min_digits < 0 -> return 6
    if _s32(field_width) < 0 or min_digits < 0:
        return 6
    # 0x461ce7-0x461cf4: (int)flag_word < 0 || 0x10 < (int)flag_word -> return 4
    if _s32(flag_word) < 0 or _s32(flag_word) > 0x10:
        return 4
    cursor = field_width & 0xFFFFFFFF
    # 0x461cfa-0x461d11: value/sign pre-processing
    if value == 0:
        if min_digits == 0:
            flag_word = 0
    elif _s32(value) < 0:
        is_negative = True
        neg_self = ((-value) & 0xFFFFFFFF) == value  # value == -value
        value = (-value) & 0xFFFFFFFF
        if neg_self:
            value = 0x80000000
    # ---- digit loop (0x461d15-0x461d3b): value % 10, right-to-left ----
    while value != 0 and cursor != 0:
        min_digits -= 1
        # 0x461d1d-0x461d36: unsigned /10 via 0xcccccccd; digit via byte
        # truncation: CL = (value & 0xff) - ((q*10) & 0xff) + 0x30
        q = value // 10
        digit = ((value & 0xFF) - ((q * 10) & 0xFF) + 0x30) & 0xFF
        cursor = (cursor - 1) & 0xFFFFFFFF
        buf[cursor + base] = digit
        value = q
    # ---- zero-pad loop (0x461d3e-0x461d5e): comma-sequence condition ----
    while True:
        bVar4 = 0 < min_digits
        min_digits -= 1
        if not (bVar4 and _s32(cursor) > 0):
            break
        cursor = (cursor - 1) & 0xFFFFFFFF
        buf[cursor + base] = 0x30  # '0'
    # ---- overflow / sign placement ----
    placed_sign = False
    if cursor == 0:
        if 0 < min_digits or value != 0 or is_negative:
            if _s32(field_width) > 0:
                _fill(buf, base, field_width, 0x2A2A2A2A, 0x2A)
            return 2
    elif is_negative:
        cursor = (cursor - 1) & 0xFFFFFFFF
        buf[cursor + base] = 0x2D  # '-'
        placed_sign = True
    if not placed_sign:
        # 0x461dd0-0x461ddd: if (flag_word & 0x10): place '+'
        if (flag_word & 0x10) != 0:
            cursor = (cursor - 1) & 0xFFFFFFFF
            buf[cursor + base] = 0x2B  # '+'
    # ---- LAB_00461dde: space fill from the buffer base ----
    if _s32(cursor) > 0:
        _fill(buf, base, cursor, 0x20202020, 0x20)
    return 0


FUN_00461cc0 = format_uint_field


# =====================================================================
# Section: FUN_00461e20.py (moved verbatim; original docstring below)
# =====================================================================

"""format_base_uint_field (FUN_00461e20) — FORRTL base-formatted
unsigned-integer (O/Z/B-format style) field formatter (Pansym98.exe).

Native address range: 0x461e20 .. 0x461f60 (exclusive end), 320 addresses,
35 basic blocks (Ghidra 12.2, body range 0x461e20-0x461f60).
Native signature:  undefined4 FUN_00461e20(uint param_1, uint param_2,
                   uint param_3, int param_4, undefined4 *param_5)
                   [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI; ... POP EDI/ESI/EBX;
                  POP EBP; RET
Caller:           0x459a20 (output_edit_dispatch)
Calls:            none (leaf)

What it does (literal):
  Value = value, width = field_width, radix = radix, digits = min_digits,
  destination = dest.  Guard chain: field_width == 0 -> 0;
  (int)field_width < 0 or min_digits < 0 -> 6; (int)radix < 2 or
  0x10 < (int)radix -> 5.
  - radix 2 / 8 / 16: shift-mask loop — digit = value & (radix - 1),
    value >>= (1 / 3 / 4), digits taken from s_hex_digit_table (0x48a024).
  - any other radix 3..15: unsigned DIV loop — digit = value % radix
    (computed as value - (value/radix)*radix), value //= radix.
  Then zero padding '0' while digits remain, overflow -> '*' fill from the
  buffer base returning 2, else space fill from the base.  Returns 0.

Translation notes:
- All division/shifts are UNSIGNED 32-bit.
- The digit table address 0x48a024 is confirmed by the asm ([reg + 0x48a024]);
  its 16 bytes are the ASCII digits "0123456789ABCDEF" (registry name
  s_hex_digit_table).
- dest modelled as a (buf, off) pair (house convention); star/space fills
  restart at the buffer base (asm reloads [EBP+0x18]).
"""


_DIGITS = b"0123456789ABCDEF"  # 0x48a024, s_hex_digit_table (shared table)


def _s32(x: int) -> int:
    """Reinterpret u32 as signed int32."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x


def _fill(buf, off: int, n: int, dword_val: int, byte_val: int) -> int:
    """Mirror of the STOSD.REP(dword) + STOSB.REP(byte) fill idiom."""
    for _ in range(n >> 2):
        buf[off] = dword_val & 0xFF
        buf[off + 1] = (dword_val >> 8) & 0xFF
        buf[off + 2] = (dword_val >> 16) & 0xFF
        buf[off + 3] = (dword_val >> 24) & 0xFF
        off += 4
    for _ in range(n & 3):
        buf[off] = byte_val & 0xFF
        off += 1
    return off


def format_base_uint_field(value: int, field_width: int, radix: int,
                           min_digits: int, dest) -> int:
    """Mirror of 0x461e20..0x461f5f.

    value: int (u32) — value to format.
    field_width: int (u32) — field width in bytes.
    radix: int (u32) — radix (2..16).
    min_digits: int — digit count / zero-padding minimum.
    dest: (buf, off) — destination buffer.
    Returns: 0 (ok), 2 (overflow), 5 or 6 (argument error).
    """
    buf, base = dest
    # 0x461e2a-0x461e31: TEST field_width; JZ -> return 0
    if field_width == 0:
        return 0
    # 0x461e34-0x461e3d: (int)field_width < 0 || min_digits < 0 -> return 6
    if _s32(field_width) < 0 or min_digits < 0:
        return 6
    # 0x461e3f-0x461e4c: (int)radix < 2 || 0x10 < (int)radix -> return 5
    if _s32(radix) < 2 or _s32(radix) > 0x10:
        return 5
    cursor = field_width & 0xFFFFFFFF
    # 0x461e4e-0x461e64: radix dispatch (SUB 2 / SUB 6 / SUB 8 chain)
    shift = None
    if radix == 2:
        shift = 1
    elif radix == 8:
        shift = 3
    elif radix == 0x10:
        shift = 4
    if shift is not None:
        # ---- shift-mask digit loop (0x461e7e-0x461ea8) ----
        while value != 0 and cursor != 0:
            cursor = (cursor - 1) & 0xFFFFFFFF
            digit = value & ((radix - 1) & 0xFFFFFFFF)
            value = (value >> shift) & 0xFFFFFFFF
            buf[cursor + base] = _DIGITS[digit]
            min_digits -= 1
    else:
        # ---- unsigned DIV digit loop (0x461eaa-0x461eda) ----
        while value != 0 and cursor != 0:
            cursor = (cursor - 1) & 0xFFFFFFFF
            q = value // radix
            buf[cursor + base] = _DIGITS[(value - q * radix) & 0xFFFFFFFF]
            min_digits -= 1
            value = q
    # ---- zero-pad loop (joined_r0x00461ee1, 0x461ee1-0x461f01) ----
    while True:
        more_digits = 0 < min_digits
        min_digits -= 1
        if not (more_digits and _s32(cursor) > 0):
            break
        cursor = (cursor - 1) & 0xFFFFFFFF
        buf[cursor + base] = 0x30  # '0'
    # ---- overflow: '*' fill from base, return 2 (0x461f02-0x461f22) ----
    if cursor == 0 and (0 < min_digits or value != 0):
        if _s32(field_width) > 0:
            _fill(buf, base, field_width, 0x2A2A2A2A, 0x2A)
        return 2
    # ---- space fill from base (0x461f29-0x461f45) ----
    if _s32(cursor) > 0:
        _fill(buf, base, cursor, 0x20202020, 0x20)
    return 0


FUN_00461e20 = format_base_uint_field


# =====================================================================
# Section: FUN_00463b00.py (moved verbatim; original docstring below)
# =====================================================================

"""format_based_byte_field (FUN_00463b00) — FORRTL base-formatted
output converter that renders a big-endian binary digit-byte buffer into
an ASCII field (O/Z/B-format style, power-of-two radixes)
(Pansym98.exe).

Native range: 0x00463b00..0x00463d05.
Native signature (Ghidra):
    undefined4 FUN_00463b00(byte *param_1, uint param_2, int param_3,
                            int param_4, int param_5, undefined4 *param_6)
Callers: 0x00459a20 (output_edit_dispatch)
Callees: -
Globals touched:
    0x0048a04c: s_0123456789ABCDEF_0048a04c = "0123456789ABCDEF"
                (digit table; a third copy of the shared digit table
                s_hex_digit_table at 0x48a024)
UNRESOLVED: none

Notes:
- param_1: input byte buffer (big-endian digit bytes), param_3 = its length.
- param_2: output buffer length (uint; the dest buffer).
- param_4: radix, must be a power of two in [2, 16] (2/8/16 accepted;
  anything else returns 2).
- param_5: minimum field width for zero padding.
- Returns 0 on success, 2 on overflow/'*' fill, 5/6 on bad arguments.
- dest is modelled as a mutable byte sequence (bytearray-like); integer
  indices are used for the pointer arithmetic (cursor + dest etc.).
"""


# global at 0x0048a04c
S_DIGITS_0048A04C = "0123456789ABCDEF"


def _sar32(x: int, n: int) -> int:
    """Arithmetic shift right on a 32-bit signed value (SAR)."""
    x &= 0xFFFFFFFF
    if x & 0x80000000:
        x -= 0x100000000
    return (x >> n) & 0xFFFFFFFF  # keep uint32 representation


def format_based_byte_field(src, out_len: int, src_len: int, radix: int,
                            min_width: int, dest) -> int:
    """Mirror of 0x463b00..0x463d04 (see docstring).

    src: big-endian digit-byte buffer; out_len: dest length; src_len:
    src length; radix: 2/8/16; min_width: zero-padding minimum;
    dest: mutable byte sequence.
    Returns 0 (ok), 2 (overflow/'*' fill or unsupported radix),
    5/6 (argument error).
    """
    # TEST EDI,EDI / JZ -> out_len == 0
    if out_len == 0:
        return 0
    # ((((int)out_len < 0) || (min_width < 0)) || (src_len < 1)) -> return 6
    if (out_len < 0) or (min_width < 0) or (src_len < 1):
        return 6
    # ((radix < 2) || (0x10 < radix)) -> return 5
    if (radix < 2) or (0x10 < radix):
        return 5
    # bits_per_digit = bits per digit
    if radix == 2:
        bits_per_digit = 1
    elif radix == 8:
        bits_per_digit = 3
    else:
        if radix != 0x10:
            return 2
        bits_per_digit = 4

    acc_bits = 0                             # iVar6: bits accumulated
    read_idx = src_len - 1                   # index into src, scanned backwards
    sig_len = src_len                        # iVar2: significant length
    # trim trailing zero bytes (do { bVar1 = *pbVar4--; if (bVar1 != 0) break;
    #                             iVar2 = iVar2 + -1; } while (0 < iVar2);)
    while True:
        bVar1 = src[read_idx]
        read_idx -= 1
        if bVar1 != 0:
            break
        sig_len -= 1
        if not (0 < sig_len):
            break
    digit_count = (sig_len << 3) // bits_per_digit  # SHL EAX,3; CDQ; IDIV ESI
    cursor = 0                               # uVar5: bit accumulator
    out_pos = out_len                        # uVar8: write cursor (descending)
    src_len = src_len - 1                    # DEC dword ptr [EBP + 0x10]
    p1 = 0                                   # current read offset into src
    goto_tail = False
    goto_stars = False
    # outer do-while
    while True:
        if goto_tail:
            goto_tail = False
        else:
            if (out_pos == 0) or (digit_count == 0):
                break
            bVar1 = src[p1]
            p1 += 1
            in_byte = bVar1
            cursor = (cursor | ((in_byte & 0xFF) << (acc_bits & 0x1F))) \
                & 0xFFFFFFFF
            acc_bits = acc_bits + 8
            while True:  # inner digit-emit loop
                if (acc_bits < bits_per_digit) or (digit_count == 0):
                    goto_tail = True
                    break
                if out_pos < 1:
                    break  # falls out to "if (cursor != 0) goto joined_r0x00463c3b"
                out_pos = out_pos - 1
                acc_bits = acc_bits - bits_per_digit
                dest[out_pos] = ord(S_DIGITS_0048A04C[cursor & (radix - 1)])
                cursor = _sar32(cursor, bits_per_digit)
                digit_count = digit_count - 1
            if goto_tail:
                pass  # continue to LAB_00463c03 tail below
            elif cursor != 0:
                goto_stars = True
                break
        if goto_stars:
            break
        # LAB_00463c03 tail of outer do-while
        iVar2 = src_len - 1
        more = src_len != 0
        src_len = iVar2
        if not more:
            break
    if not goto_stars:
        # if (acc_bits != 0) { trailing partial digit }
        if acc_bits != 0:
            if out_pos < 1:
                if cursor != 0:
                    goto_stars = True
            elif cursor != 0:
                out_pos = out_pos - 1
                dest[out_pos] = ord(S_DIGITS_0048A04C[cursor & (radix - 1)])
    scan_pos = None
    if not goto_stars:
        # do { if (src_len < 0) { scan_pos = &dest[out_pos];
        #          goto joined_r0x00463c6b; }
        #      src_len = src_len + -1; bVar1 = *src++; } while (bVar1 == 0);
        while True:
            if src_len < 0:
                scan_pos = out_pos
                break
            src_len = src_len - 1
            bVar1 = src[p1]
            p1 += 1
            if bVar1 != 0:
                goto_stars = True  # falls into joined_r0x00463c3b (star fill)
                break
    if goto_stars:
        # joined_r0x00463c3b: fill buffer with '*' (0x2a), return 2
        if 0 < out_len:
            n = out_len
            while (n >> 2) != 0:  # dword fill 0x2a2a2a2a
                dest[out_len - n] = 0x2A
                dest[out_len - n + 1] = 0x2A
                dest[out_len - n + 2] = 0x2A
                dest[out_len - n + 3] = 0x2A
                n -= 4
            for _ in range(out_len & 3):
                dest[out_len - n] = 0x2A
                n -= 1
        return 2
    # joined_r0x00463c6b: scan forward skipping '0' / ' ' while room remains
    while True:
        if out_len <= out_pos:
            # LAB_00463ca9
            min_width = min_width + (out_pos - out_len)
            while True:
                if min_width < 1:
                    if 0 < out_pos:
                        n = out_pos
                        while (n >> 2) != 0:  # dword fill 0x20202020
                            dest[out_pos - n] = 0x20
                            dest[out_pos - n + 1] = 0x20
                            dest[out_pos - n + 2] = 0x20
                            dest[out_pos - n + 3] = 0x20
                            n -= 4
                        for _ in range(out_pos & 3):
                            dest[out_pos - n] = 0x20
                            n -= 1
                    return 0
                min_width = min_width - 1
                if out_pos < 1:
                    break
                out_pos = out_pos - 1
                dest[out_pos] = 0x30  # '0'
            return 0
        if dest[scan_pos] == 0x30:           # '0'
            dest[scan_pos] = 0x20            # ' '
        elif dest[scan_pos] != 0x20:         # ' '
            continue  # goto LAB_00463ca9 (loop re-entry at the out_len<=out_pos branch)
        out_pos = out_pos + 1
        scan_pos = scan_pos + 1
        # goto joined_r0x00463c6b


FUN_00463b00 = format_based_byte_field


# =====================================================================
# Section: FUN_00463d10.py (moved verbatim; original docstring below)
# =====================================================================

"""format_based_byte_field_alt (FUN_00463d10) — FORRTL base-formatted output
converter (second copy) that renders a big-endian binary digit-byte buffer
into an ASCII field (O/Z/B-format style, power-of-two radixes)
(Pansym98.exe).

Native range: 0x00463d10..0x00463f15.
Native signature (Ghidra):
    undefined4 FUN_00463d10(byte *param_1, uint param_2, int param_3,
                            int param_4, int param_5, undefined4 *param_6)
Callers: 0x00459a20 (output_edit_dispatch)
Callees: -
Globals touched:
    0x0048a060: s_0123456789ABCDEF_0048a060 = "0123456789ABCDEF"
                (digit table; verified byte-for-byte identical to the one at
                0x0048a04c used by format_based_byte_field 0x00463b00)
UNRESOLVED: none

Notes:
- Structure is identical to format_based_byte_field (0x00463b00); only the
  digit-table address differs (a second copy of the shared digit table
  s_hex_digit_table at 0x48a024).
- src: input byte buffer (big-endian digit bytes), src_len = its length.
- out_len: output buffer length (uint; the dest buffer).
- radix: must be a power of two in [2, 16] (2/8/16 accepted; anything else
  returns 2).
- min_width: minimum field width for zero padding.
- Returns 0 on success, 2 on overflow/'*' fill, 5/6 on bad arguments.
- dest is modelled as a mutable byte sequence (bytearray-like); integer
  indices are used for the pointer arithmetic (cursor + dest etc.).
"""


# global at 0x0048a060
S_DIGITS_0048A060 = "0123456789ABCDEF"


def _sar32(x: int, n: int) -> int:
    """Arithmetic shift right on a 32-bit signed value (SAR)."""
    x &= 0xFFFFFFFF
    if x & 0x80000000:
        x -= 0x100000000
    return (x >> n) & 0xFFFFFFFF  # keep uint32 representation


def format_based_byte_field_alt(src, out_len: int, src_len: int, radix: int,
                                min_width: int, dest) -> int:
    """Mirror of 0x463d10..0x463f14 (see docstring).

    src: big-endian digit-byte buffer; out_len: dest length; src_len:
    src length; radix: 2/8/16; min_width: zero-padding minimum;
    dest: mutable byte sequence.
    Returns 0 (ok), 2 (overflow/'*' fill or unsupported radix),
    5/6 (argument error).
    """
    # TEST EDI,EDI / JZ -> out_len == 0
    if out_len == 0:
        return 0
    # ((((int)out_len < 0) || (min_width < 0)) || (src_len < 1)) -> return 6
    if (out_len < 0) or (min_width < 0) or (src_len < 1):
        return 6
    # ((radix < 2) || (0x10 < radix)) -> return 5
    if radix < 2 or (0x10 < radix):
        return 5
    # bits_per_digit = bits per digit
    if radix == 2:
        bits_per_digit = 1
    elif radix == 8:
        bits_per_digit = 3
    else:
        if radix != 0x10:
            return 2
        bits_per_digit = 4

    acc_bits = 0                             # iVar6: bits accumulated
    read_idx = src_len - 1                   # index into src, scanned backwards
    sig_len = src_len                        # iVar2: significant length
    # trim trailing zero bytes (do { bVar1 = *pbVar4--; if (bVar1 != 0) break;
    #                             iVar2 = iVar2 + -1; } while (0 < iVar2);)
    while True:
        bVar1 = src[read_idx]
        read_idx -= 1
        if bVar1 != 0:
            break
        sig_len -= 1
        if not (0 < sig_len):
            break
    digit_count = (sig_len << 3) // bits_per_digit  # SHL EAX,3; CDQ; IDIV ESI
    cursor = 0                               # uVar5: bit accumulator
    out_pos = out_len                        # uVar8: write cursor (descending)
    src_len = src_len - 1                    # DEC dword ptr [EBP + 0x10]
    p1 = 0                                   # current read offset into src
    goto_tail = False
    goto_stars = False
    # outer do-while
    while True:
        if goto_tail:
            goto_tail = False
        else:
            if (out_pos == 0) or (digit_count == 0):
                break
            bVar1 = src[p1]
            p1 += 1
            in_byte = bVar1
            cursor = (cursor | ((in_byte & 0xFF) << (acc_bits & 0x1F))) \
                & 0xFFFFFFFF
            acc_bits = acc_bits + 8
            while True:  # inner digit-emit loop
                if (acc_bits < bits_per_digit) or (digit_count == 0):
                    goto_tail = True
                    break
                if out_pos < 1:
                    break  # falls out to "if (cursor != 0) goto joined_r0x00463e4b"
                out_pos = out_pos - 1
                acc_bits = acc_bits - bits_per_digit
                dest[out_pos] = ord(S_DIGITS_0048A060[cursor & (radix - 1)])
                cursor = _sar32(cursor, bits_per_digit)
                digit_count = digit_count - 1
            if goto_tail:
                pass  # continue to LAB_00463e13 tail below
            elif cursor != 0:
                goto_stars = True
                break
        if goto_stars:
            break
        # LAB_00463e13 tail of outer do-while
        iVar2 = src_len - 1
        more = src_len != 0
        src_len = iVar2
        if not more:
            break
    if not goto_stars:
        # if (acc_bits != 0) { trailing partial digit }
        if acc_bits != 0:
            if out_pos < 1:
                if cursor != 0:
                    goto_stars = True
            elif cursor != 0:
                out_pos = out_pos - 1
                dest[out_pos] = ord(S_DIGITS_0048A060[cursor & (radix - 1)])
    scan_pos = None
    if not goto_stars:
        # do { if (src_len < 0) { scan_pos = &dest[out_pos];
        #          goto joined_r0x00463e7b; }
        #      src_len = src_len + -1; bVar1 = *src++; } while (bVar1 == 0);
        while True:
            if src_len < 0:
                scan_pos = out_pos
                break
            src_len = src_len - 1
            bVar1 = src[p1]
            p1 += 1
            if bVar1 != 0:
                goto_stars = True  # falls into joined_r0x00463e4b (star fill)
                break
    if goto_stars:
        # joined_r0x00463e4b: fill buffer with '*' (0x2a), return 2
        if 0 < out_len:
            n = out_len
            while (n >> 2) != 0:  # dword fill 0x2a2a2a2a
                dest[out_len - n] = 0x2A
                dest[out_len - n + 1] = 0x2A
                dest[out_len - n + 2] = 0x2A
                dest[out_len - n + 3] = 0x2A
                n -= 4
            for _ in range(out_len & 3):
                dest[out_len - n] = 0x2A
                n -= 1
        return 2
    # joined_r0x00463e7b: scan forward skipping '0' / ' ' while room remains
    while True:
        if out_len <= out_pos:
            # LAB_00463eb9
            min_width = min_width + (out_pos - out_len)
            while True:
                if min_width < 1:
                    if 0 < out_pos:
                        n = out_pos
                        while (n >> 2) != 0:  # dword fill 0x20202020
                            dest[out_pos - n] = 0x20
                            dest[out_pos - n + 1] = 0x20
                            dest[out_pos - n + 2] = 0x20
                            dest[out_pos - n + 3] = 0x20
                            n -= 4
                        for _ in range(out_pos & 3):
                            dest[out_pos - n] = 0x20
                            n -= 1
                    return 0
                min_width = min_width - 1
                if out_pos < 1:
                    break
                out_pos = out_pos - 1
                dest[out_pos] = 0x30  # '0'
            return 0
        if dest[scan_pos] == 0x30:           # '0'
            dest[scan_pos] = 0x20            # ' '
        elif dest[scan_pos] != 0x20:         # ' '
            continue  # goto LAB_00463eb9 (loop re-entry at the out_len<=out_pos branch)
        out_pos = out_pos + 1
        scan_pos = scan_pos + 1
        # goto joined_r0x00463e7b


FUN_00463d10 = format_based_byte_field_alt
