"""parse_based_byte_stream (FUN_004646c0) — FORRTL input-edit ASCII integer
literal -> big-endian bit/byte stream parser (Pansym98.exe).

Native range: 0x004646c0..0x00464899.
Native signature (Ghidra):
    undefined4 FUN_004646c0(int param_1, uint param_2, uint param_3, int param_4,
                            uint param_5, undefined4 *param_6)
Callers: 0x0045a4d0 (input_edit_dispatch)
Callees: -
Globals touched:
    0x0046489c: jump table (switch dispatch, dwords)
    0x004648bc: byte table (switch class per char), used via
                JMP dword ptr [EBX*4 + 0x46489c] with
                BL = byte ptr [ECX + 0x4648bc]
UNRESOLVED: none

Parses an ASCII integer literal (radix param_4, blanks/separators controlled
by flag bits param_5) from param_1[0..param_2) RIGHT TO LEFT into a big
endian bit/byte stream at param_6 (length param_3 bytes), after zeroing
param_6. Return codes: 0 ok, 3 bad character, 4 bad flags, 5 bad radix,
6 bad length, 8 overflow.
param_1 / param_6 are modelled as byte sequences; chars read SIGNED (MOVSX).


Moved from the flat ``port_sync/FUN_004646c0.py`` to
``pansym/runtime/forrtl/parse_based_byte_stream.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004646c0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _sbyte(b: int) -> int:
    """Interpret a byte as a signed char (MOVSX)."""
    return b - 0x100 if b & 0x80 else b


def _sar32(x: int, n: int) -> int:
    """Arithmetic shift right on a 32-bit signed value (SAR)."""
    x &= 0xFFFFFFFF
    if x & 0x80000000:
        x -= 0x100000000
    return (x >> n) & 0xFFFFFFFF  # keep uint32 representation


def parse_based_byte_stream(buf, length: int, out_len: int, radix: int,
                            flags: int, out) -> int:
    """Mirror of 0x4646c0..0x464899 (see docstring).

    buf: input byte sequence; length: field length; out_len: size of the
    output byte stream; radix: 2 / 8 / 16; flags: edit flag word;
    out: mutable byte sequence (big-endian bit stream, zeroed first).
    """
    uVar5 = length
    # zero out[0..out_len): STOSD.REP (dwords) + STOSB.REP (remainder)
    for i in range(out_len):
        out[i] = 0
    bit_count = 0  # iVar6: bit accumulator count
    if length == 0:
        return 0
    if length < 0:
        return 6
    if (flags < 0) or (0x53 < flags):
        return 4
    # bits-per-digit: stored back into the native param_2 slot
    if radix == 2:
        bits_per_digit = 1
    elif radix == 8:
        bits_per_digit = 3
    else:
        if radix != 0x10:
            return 5
        bits_per_digit = 4
    buf_end = out_len         # puVar4: end offset of out buffer
    out_off = 0               # current write offset into out
    if uVar5 < 0:             # (int)uVar5 < 0
        return 0
    if 0x7FFFFFFF < uVar5:
        goto_73 = True
    else:
        goto_73 = False
    # leading blank skip (LAB_00464765 / LAB_00464773 do-while)
    while True:
        if not goto_73:
            if _sbyte(buf[bit_count]) == 0x20:  # ' '
                bit_count = bit_count + 1
                if bit_count <= uVar5:
                    continue  # goto LAB_00464765
        goto_73 = False
        # LAB_00464773
        if _sbyte(buf[bit_count]) != 0x09:  # '\t'
            if uVar5 < bit_count:
                return 0
            if (uVar5 - 1) < 0:
                goto_6b = True
                break
            acc = 0
            bit_count = 0
            iVar7 = uVar5 - 1
            goto_6b = False
            break
        if (flags & 1) == 0:
            return 3
        bit_count = bit_count + 1
        if uVar5 < bit_count:
            return 0
    if goto_6b:
        # LAB_0046486b: zero-fill remainder and return 0
        if out_off < buf_end:
            for i in range(out_off, buf_end):
                out[i] = 0
        return 0
    # main right-to-left digit loop
    while True:  # LAB_004647b1
        iVar8 = iVar7 - 1
        c = _sbyte(buf[iVar7])
        if c == 0x09:  # '\t'
            if (flags & 1) == 0:
                return 3
            goto_34 = True
        elif c == 0x0A:  # '\n'
            goto_34 = False  # break from switch: digit path with c='\n'
        elif c == 0x20:  # ' '
            if (flags & 0x40) != 0:
                c = 0x30  # ' ' -> digit value 0
                goto_34 = False
            else:
                if (flags & 2) == 0:
                    return 3
                goto_34 = True
        elif ord('0') <= c <= ord('9'):
            c = c - 0x30
            goto_34 = False
        elif ord('A') <= c <= ord('F'):
            c = c - 0x37
            goto_34 = False
        elif c == 0x5F:  # '_'
            if (flags & 0x10) == 0:
                return 3
            goto_34 = True
        elif ord('a') <= c <= ord('f'):
            c = c - 0x57
            goto_34 = False
        else:  # default
            return 3
        if not goto_34:
            if radix <= c:
                return 3
            shift = bit_count & 0xFF
            bit_count = bit_count + bits_per_digit
            acc = (acc | ((c & 0xFFFFFFFF) << (shift & 0x1F))) & 0xFFFFFFFF
            if 7 < bit_count:
                if out_off < buf_end:
                    out[out_off] = acc & 0xFF  # *(char *)out = (char)acc
                    out_off = out_off + 1
                elif acc != 0:
                    return 8
                acc = _sar32(acc, 8)
                bit_count = bit_count - 8
        # LAB_00464834:
        iVar7 = iVar8
        if iVar8 < 0:
            if acc != 0:
                if buf_end <= out_off:
                    return 8
                out[out_off] = acc & 0xFF
                out_off = out_off + 1
            # LAB_0046486b
            if out_off < buf_end:
                for i in range(out_off, buf_end):
                    out[i] = 0
            return 0
        # goto LAB_004647b1


FUN_004646c0 = parse_based_byte_stream
