"""format_logical_field (FUN_00461a00) — FORRTL logical (L-format) field
formatter (Pansym98.exe).

Native address range: 0x461a00 .. 0x461b54 (exclusive end), 340 addresses,
28 basic blocks (Ghidra 12.2, body range 0x461a00-0x461b54).
Native signature:  undefined4 FUN_00461a00(uint param_1, int param_2,
                   uint param_3, undefined4 *param_4, undefined4 param_5,
                   byte param_6)   [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; PUSH EBX/ESI/EDI; ... POP EDI/ESI/EBX;
                  POP EBP; RET
Caller:           0x459a20
Calls:            none (leaf)

What it does (literal):
  Logical (L-format) field formatter.  Width = field_width, flags =
  flag_word, destination buffer = dest, value = value, flag byte =
  flag_byte.  Returns 6 if field_width < 0, 4 if (int)flag_word < 0,
  else 0.
  - flags == 0: right-justified "1" (value odd) / "0" (even) — spaces
    fill field_width-1 leading bytes when width > 1.
  - flags & 0x4000000: "T" / "F"; 'F' when (value & 1) == 0 AND
    (flag_byte & 1) == 0 OR value == 0, else 'T'.
  - flags & 0x2000000: "TRUE" (value != 0) / "FALSE" (value == 0),
    right-justified in width.
  Space filling uses the STOSD 0x20202020 + STOSB 0x20 idiom (dword
  chunks then byte chunks).

Translation notes:
- dest is the destination buffer, modelled as a (buf, off) pair into a
  caller-provided bytearray (house convention).
- Character constants kept as hex per the asm (0x31 '1', 0x30 '0', 0x46 'F',
  0x54 'T', 0x52 'R', 0x55 'U', 0x45 'E', 0x41 'A', 0x4c 'L', 0x53 'S').


Moved from the flat ``port_sync/FUN_00461a00.py`` to
``pansym/runtime/forrtl/format_logical_field.py`` (deep-refactor step 14,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00461a00.py``
is now a module-alias transition shim resolving to this
module object."""


def _fill(buf, off: int, n: int, dword_val: int, byte_val: int) -> int:
    """Mirror of the STOSD.REP(0x20202020-style dword) + STOSB.REP idiom."""
    full = n >> 2
    for _ in range(full):
        buf[off] = dword_val & 0xFF
        buf[off + 1] = (dword_val >> 8) & 0xFF
        buf[off + 2] = (dword_val >> 16) & 0xFF
        buf[off + 3] = (dword_val >> 24) & 0xFF
        off += 4
    for _ in range(n & 3):
        buf[off] = byte_val & 0xFF
        off += 1
    return off


def format_logical_field(value: int, field_width: int, flag_word: int,
                         dest, param_5, flag_byte: int) -> int:
    """Mirror of 0x461a00..0x461b53.

    value: int (u32) — value (odd/even selects the emitted character).
    field_width: int — field width in bytes.
    flag_word: int (u32) — flag word (0x4000000 / 0x2000000 arms).
    dest: (buf, off) — destination buffer (native ``undefined4 *``).
    param_5: native undefined4 (unused by this function).
    flag_byte: int (u8) — auxiliary flag byte (bit 0 tested in the
               0x4000000 arm).
    Returns: 0, 4, or 6 per the guard chain.
    """
    buf, base = dest
    fill_start = 0
    # 0x461a0a-0x461a1c: TEST field_width; JZ 0x461b4d; JGE 0x461a1f; return 6
    if field_width != 0:
        if field_width < 0:
            return 6
        # 0x461a1f-0x461a27: TEST (int)flag_word; JGE 0x461a30; return 4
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
            if ((value & 1) == 0) and (((flag_byte & 1) == 0)
                                       or (value == 0)):
                buf[fill_start + base] = 0x46  # 'F'
                return 0
            buf[fill_start + base] = 0x54  # 'T'
            return 0
        if (flag_word & 0x2000000) != 0:
            # ---- flags & 0x2000000: emit "TRUE"/"FALSE" ----
            if value != 0:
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


def _s32(x: int) -> int:
    """Reinterpret u32 as signed int32."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x


FUN_00461a00 = format_logical_field
