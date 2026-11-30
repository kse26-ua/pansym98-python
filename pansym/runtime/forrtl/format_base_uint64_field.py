"""format_base_uint64_field (FUN_004620f0) — FORRTL unsigned 64-bit
base-formatted (O/Z/B-format style) field formatter (Pansym98.exe).

Native address range: 0x4620f0 .. 0x462264 (exclusive end), 372 addresses,
39 basic blocks (Ghidra 12.2).
Native signature:  undefined4 FUN_004620f0(int param_1, int param_2,
                   uint param_3, int param_4, int param_5,
                   undefined4 *param_6)   [cdecl]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI (no locals)
Globals touched:  s_0123456789ABCDEF at 0x48a038 (16 ASCII digits + NUL,
                  read verbatim from the PE image; a second copy of the
                  shared digit table s_hex_digit_table at 0x48a024)
Calls:            0x46f6e0 (__aullshr, 64-bit unsigned shift right),
                  0x470030 (__aulldiv, 64-bit unsigned divide)
Caller:           0x459a20 (output_edit_dispatch; tag 0x0C / item type
                  0x0C, the unsigned 64-bit O/Z/B-edit)

Translation notes:
- Unsigned 64-bit base-formatted (O/Z/B-format style) field formatter.
  Value = CONCAT44(value_hi, value_lo), width = field_width, radix = radix,
  digits/minimum = min_digits, destination = dest.
- Guard chain (asm order): field_width == 0 -> 0; (int)field_width < 0 or
  min_digits < 0 -> 6; radix < 2 or 0x10 < radix -> 5.
- Radix dispatch (SUB 2 / SUB 6 / SUB 8 chain): 2 -> shift 1, 8 -> shift 3,
  0x10 -> shift 4; the [EBP+0x14] slot is pre-decremented to radix-1 and
  used as the AND mask (native DEC EAX before the loop body).
- Shift path: digit = value & mask, value = __aullshr(value, shift).
  DIV path (any other radix 3..15): digit index = value_lo - q_lo * radix
  (native 32-bit IMUL/SUB wrap arithmetic; equals value % radix).
- Then zero padding '0', overflow -> '*' fill of field_width bytes
  (return 2), else space fill of the remaining cursor bytes (return 0).
  No sign handling (unsigned formatter).
- dest modelled as a (buf, off) pair (house convention of the
  FUN_00461e20/FUN_00461cc0 edit-helper family).


Moved from the flat ``port_sync/FUN_004620f0.py`` to
``pansym/runtime/forrtl/format_base_uint64_field.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004620f0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_DIGITS = b"0123456789ABCDEF"  # 0x48a038, s_0123456789ABCDEF (PE image bytes)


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


def format_base_uint64_field(value_lo: int, value_hi: int, field_width: int,
                             radix: int, min_digits: int, dest) -> int:
    """Mirror of 0x4620f0..0x462263 (see docstring).

    value_lo/value_hi: low/high dwords of the unsigned 64-bit value;
    field_width: field width; radix: radix (2..16); min_digits: minimum
    digit count; dest: (buf, off) destination pair.
    Returns 0 (ok), 2 (overflow), 5 or 6 (argument error).
    """
    buf, base = dest
    value = ((value_hi & 0xFFFFFFFF) << 32) | (value_lo & 0xFFFFFFFF)
    # 0x4620fa-0x462102: TEST ESI(field_width),ESI; JZ -> return 0
    if field_width == 0:
        return 0
    # 0x462104-0x46210f: (int)field_width < 0 -> 6; min_digits < 0 -> 6
    if _i32(field_width) < 0 or min_digits < 0:
        return 6
    # 0x462114-0x46211f: radix < 2 -> 5; 0x10 < radix -> 5
    if radix < 2 or radix > 0x10:
        return 5
    cursor = field_width & 0xFFFFFFFF         # 0x462121: MOV ESI,[EBP+0x10]
    # 0x462123-0x462148: radix dispatch (ECX = radix - 2 / - 6 / - 8)
    if radix in (2, 8, 0x10):
        shift = {2: 1, 8: 3, 0x10: 4}[radix]
        # 0x46214e-0x46215b: DEC EAX -> [EBP+0x14] = radix-1 (the AND mask)
        radix = (radix - 1) & 0xFFFFFFFF
        if value_lo != 0 or value_hi != 0:
            # 0x462160-0x46218b: shift-mask digit loop
            while True:
                if cursor == 0:               # TEST ESI,ESI; JZ -> exit
                    break
                cursor = (cursor - 1) & 0xFFFFFFFF   # DEC ESI
                buf[base + cursor] = _DIGITS[value & radix]
                value = (value >> shift) & 0xFFFFFFFFFFFFFFFF  # __aullshr
                min_digits = (min_digits - 1) & 0xFFFFFFFF     # [EBP+0x18]--
                if value != 0:                # OR EAX,EDX; JNZ loop
                    continue
                break
    elif value_lo != 0 or value_hi != 0:
        # 0x462192-0x4621e2: unsigned DIV digit loop ([EBP+0x14] = full radix)
        while True:
            value_lo_pre = value & 0xFFFFFFFF  # (int)value: low dword pre-divide
            if cursor == 0:               # TEST ESI,ESI; JZ -> exit
                break
            value = value // radix        # CALL 0x470030 __aulldiv
            cursor = (cursor - 1) & 0xFFFFFFFF
            # native: IMUL EDX = q_lo * radix (32-bit wrap); SUB from value_lo
            _edx = ((value & 0xFFFFFFFF) * radix) & 0xFFFFFFFF
            _idx = (value_lo_pre - _edx) & 0xFFFFFFFF
            buf[base + cursor] = _DIGITS[_idx]
            min_digits = (min_digits - 1) & 0xFFFFFFFF
            if value != 0:                 # OR EAX,EDI; JNZ loop
                continue
            break
    # 0x4621e7-0x4621f8: '0' zero-fill while loop
    while True:
        more_zeros = 0 < _i32(min_digits)
        min_digits = (min_digits - 1) & 0xFFFFFFFF
        if not (more_zeros and 0 < _i32(cursor)):
            break
        buf[base + cursor - 1] = 0x30     # MOV byte [ESI+ECX],0x30
        cursor = (cursor - 1) & 0xFFFFFFFF
    # 0x4621fc-0x462223: overflow -> '*' fill of field_width bytes, return 2
    if cursor == 0 and (0 < _i32(min_digits) or value != 0):
        if 0 < _i32(field_width):
            _fill(buf, base, field_width, 0x2A2A2A2A, 0x2A)
        return 2                          # 0x462223: MOV EAX,2
    # 0x462227-0x62249: space fill of the remaining cursor bytes
    if 0 < _i32(cursor):
        _fill(buf, base, cursor, 0x20202020, 0x20)
    return 0                              # 0x62249: XOR EAX,EAX


FUN_004620f0 = format_base_uint64_field
