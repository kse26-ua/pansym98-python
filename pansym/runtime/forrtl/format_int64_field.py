"""format_int64_field (FUN_00461f60) — FORRTL signed 64-bit (I/J-format
style) field formatter (Pansym98.exe).

Native address range: 0x461f60 .. 0x4620ec (exclusive end), 396 addresses,
41 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_00461f60(int param_1, int param_2,
                   uint param_3, int param_4, uint param_5,
                   undefined4 *param_6)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH ECX ([EBP-4] = is_negative flag);
                  PUSH EBX/ESI/EDI
Globals touched:  none (leaf apart from the __aulldiv helper)
Calls:            0x470030 (__aulldiv, 64-bit unsigned divide by 10)
Caller:           0x459a20 (output_edit_dispatch; tag 0x0B / item types
                  0x0B/0x11, the signed 64-bit I-edit)

Translation notes:
- Signed 64-bit (I/J-format style) field formatter.  Value =
  CONCAT44(value_hi, value_lo), width = field_width, digits/minimum =
  min_digits, flags = flag_word, destination = dest.
- Guard chain (asm order): field_width == 0 -> 0; (int)field_width < 0 or
  min_digits < 0 -> 6; (int)flag_word < 0 or 0x10 < (int)flag_word -> 4.
- Negative magnitude via NEG/ADC on the register pair; the -2^63 corner
  (negated == original, CMP ECX,EAX / CMP EDX,ESI both equal) keeps
  magnitude_lo = 0 / magnitude_hi = 0x80000000 (magnitude 2^63 as an
  unsigned pair).
- Digit loop divides the UNSIGNED 64-bit magnitude by 10 via __aulldiv;
  the digit byte is computed with the native low-byte idiom
  (IMUL DL: (q_lo & 0xff) * 10, then SUB/ADD on BL) — modelled
  byte-exactly, which equals (remainder_lo) + '0' in the low byte.
- Overflow ('*' fill of field_width bytes, return 2) when the digit buffer
  is exhausted with (0 < min_digits) || (last_quotient != 0) || is_negative;
  sign '-' for is_negative, '+' for (flag_word & 0x10), both written
  downward from buf[base + cursor - 1]; then space fill from buf[base].
- dest modelled as a (buf, off) pair (house convention of the
  FUN_00461e20/FUN_00461cc0 edit-helper family).  Pointer adds are plain
  Python adds like the sibling translations; the native u32 wrap of
  (off + index) is only observable in the exact-fit-plus-flag corner
  (cursor == 0 with flag_word & 0x10), documented, not special-cased.


Moved from the flat ``port_sync/FUN_00461f60.py`` to
``pansym/runtime/forrtl/format_int64_field.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00461f60.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# this helper computes digits arithmetically (no table)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _fill(buf, off: int, n: int, dword_val: int, byte_val: int) -> int:
    """Mirror of the STOSD.REP(dword) + STOSB.REP(byte) fill idiom."""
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
    return off


def format_int64_field(value_lo: int, value_hi: int, field_width: int,
                       min_digits: int, flag_word: int, dest) -> int:
    """Mirror of 0x461f60..0x4620eb (see docstring).

    value_lo/value_hi: low/high dwords of the signed 64-bit value;
    field_width: field width; min_digits: minimum digit count;
    flag_word: flags (0x10 = force '+'); dest: (buf, off) destination pair.
    Returns 0 (ok), 2 (overflow), 4 or 6 (argument error).
    """
    buf, base = dest
    # 0x461f69-0x461f7b: XOR EBX,EBX; MOV [EBP-4],EBX (is_negative = false);
    #                   CMP EDI(field_width),EBX; JZ -> return 0
    is_negative = False
    if field_width == 0:
        return 0
    # 0x461f7c-0x461f88: (int)field_width < 0 -> 6; min_digits < 0 -> 6
    if _i32(field_width) < 0 or min_digits < 0:
        return 6
    # 0x461f8d-0x461f9c: (int)flag_word < 0 -> 4; 0x10 < (int)flag_word -> 4
    if _i32(flag_word) < 0 or _i32(flag_word) > 0x10:
        return 4
    # 0x461f9f-0x461fb8: value == 0 -> suppress sign/plus when min_digits == 0
    if (value_lo | value_hi) == 0:
        if min_digits == 0:
            flag_word = 0                     # native MOV [EBP+0x18],EBX
        magnitude_lo = value_lo               # LAB_00461fb8
        magnitude_hi = value_hi
    else:
        # 0x462052-0x462063: signed 64-bit value > 0 -> LAB_00461fb8
        # (JG on high dword; high == 0 && JNC on low dword, i.e. low dword
        # below 0x80000000 unsigned -> positive; a low dword with the high
        # bit set falls into the negate block)
        if _i32(value_hi) > 0 or (value_hi == 0
                                  and (value_lo & 0xFFFFFFFF) < 0x80000000):
            magnitude_lo = value_lo           # LAB_00461fb8
            magnitude_hi = value_hi
        else:
            # 0x461ffe-0x462029: NEG/ADC magnitude, is_negative = true
            magnitude_lo = (-value_lo) & 0xFFFFFFFF
            magnitude_hi = (-(value_hi + (1 if value_lo != 0 else 0))) \
                & 0xFFFFFFFF
            is_negative = True                # native MOV [EBP-4],1
            if value_lo == magnitude_lo and value_hi == magnitude_hi:
                magnitude_lo = 0              # the -2^63 corner
                magnitude_hi = 0x80000000
    cursor = field_width & 0xFFFFFFFF         # 0x461fba: MOV EDI,[EBP+0x10]
    magnitude = ((magnitude_hi & 0xFFFFFFFF) << 32) | (magnitude_lo & 0xFFFFFFFF)
    last_quotient = magnitude                 # CONCAT44(magnitude_hi, magnitude_lo)
    # 0x461fc5-0x462016: digit generation do-while (__aulldiv by 10)
    if magnitude_lo != 0 or magnitude_hi != 0:
        while True:
            last_quotient = magnitude
            if cursor == 0:                   # TEST EDI,EDI; JZ -> exit
                break
            last_quotient = magnitude // 10   # CALL 0x470030 __aulldiv
            cursor = (cursor - 1) & 0xFFFFFFFF  # DEC EDI
            min_digits = (min_digits - 1) & 0xFFFFFFFF  # native [EBP+0x14]--
            # digit byte: AL=(q_lo&0xff)*10 (IMUL DL); BL=lo-AL+0x30
            _al = ((last_quotient & 0xFF) * 10) & 0xFF
            _bl = (((magnitude & 0xFF) - _al) & 0xFF)
            _bl = (_bl + 0x30) & 0xFF
            buf[base + cursor] = _bl          # MOV [EDI+EAX],BL
            magnitude = last_quotient         # MOV EBX,ECX (quotient)
            if last_quotient == 0:            # OR EDX,ESI; JNZ loop
                break
    # 0x462016-0x462027: '0' zero-fill while loop
    while True:
        more_zeros = 0 < _i32(min_digits)
        min_digits = (min_digits - 1) & 0xFFFFFFFF
        if not (more_zeros and 0 < _i32(cursor)):
            break
        buf[base + cursor - 1] = 0x30         # MOV byte [EDI+EDX],0x30
        cursor = (cursor - 1) & 0xFFFFFFFF
    goto_space = False
    if cursor == 0:
        # 0x462016-0x462046: overflow check (min_digits > 0 ||
        # last_quotient != 0 || is_negative)
        if 0 < _i32(min_digits) or last_quotient != 0 or is_negative:
            if 0 < _i32(field_width):
                _fill(buf, base, field_width, 0x2A2A2A2A, 0x2A)
            return 2                          # 0x462046: MOV EAX,2
        # else fall through to the '+' test with cursor == 0 (exact fit)
    elif is_negative:
        # 0x462029-0x462045: '-' sign, then straight to the space fill
        cursor = (cursor - 1) & 0xFFFFFFFF
        buf[base + cursor] = 0x2D             # MOV byte [EDI+EAX],0x2d
        goto_space = True                     # JMP 0x4620af
    if not goto_space:
        # 0x462046-0x462051: '+' flag (native TEST byte [EBP+0x18],0x10)
        if (flag_word & 0x10) != 0:
            cursor = (cursor - 1) & 0xFFFFFFFF
            # cursor == 0 in the exact-fit corner wraps to buf[base-1]
            # natively (u32 pointer add); kept as the plain add here.
            buf[base + cursor] = 0x2B         # MOV byte [EDI+ECX],0x2b
    # LAB_004620af (0x4620af-0x4620cb): space fill
    if 0 < _i32(cursor):
        _fill(buf, base, cursor, 0x20202020, 0x20)
    return 0                                  # 0x4620cb: XOR EAX,EAX


FUN_00461f60 = format_int64_field
