"""input_edit_to_logical64 (FUN_00464520) — FORRTL input-edit LOGICAL literal
parser, 64-bit result slot (Pansym98.exe).

Native range: 0x00464520..0x0046464d.
Native signature (Ghidra):
    undefined4 FUN_00464520(int param_1, int param_2, uint param_3,
                            undefined4 *param_4)
Callers: 0x0045a4d0 (input_edit_dispatch)
Callees: -
Globals touched:
    0x00464650: jump table (switch dispatch, dwords)
    0x00464664: byte table (switch class per char), used via
                JMP dword ptr [EBX*4 + 0x464650] with
                BL = byte ptr [ECX + 0x464664]
UNRESOLVED: none

Same logical-literal parse as input_edit_to_logical32 (0x4643b0), but
*param_4 is a 64-bit slot (two dwords): true = 0xffffffffffffffff,
false = 0.
Return codes: 0 ok, 1 bad literal, 4 bad flag, 6 bad length.
param_1 is modelled as a byte sequence; chars are read SIGNED (MOVSX).


Moved from the flat ``port_sync/FUN_00464520.py`` to
``pansym/runtime/forrtl/input_edit_to_logical64.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00464520.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _sbyte(b: int) -> int:
    """Interpret a byte as a signed char (MOVSX)."""
    return b - 0x100 if b & 0x80 else b


def input_edit_to_logical64(buf, length: int, flags: int, out64: list) -> int:
    """Mirror of 0x464520..0x46464d (see docstring).

    buf: byte sequence; length: field length; flags: edit flag word;
    out64: 2-element mutable slot (low, high dword) for the 64-bit result.
    """
    out64[0] = 0
    out64[1] = 0
    if length != 0:
        if length < 0:
            return 6
        if flags < 0:  # (int)param_3 < 0
            return 4
        if flags == 0:
            i = 0
            if 0 < length:
                while True:
                    c = _sbyte(buf[i])
                    if c != 0x20:  # ' '
                        if c == 0x30:  # '0'
                            out64[0] = 1
                            out64[1] = 0
                            return 0
                        out64[0] = 0
                        out64[1] = 0
                        if c == 0x31:  # '1'
                            return 0
                        return 1
                    i = i + 1
                    if not (i < length):
                        break
            # switchD_004645ca_default (all blanks / no digits):
            out64[0] = 0
            out64[1] = 0
            return 1
        if (flags & 0x6000000) != 0:
            i = 0
            if 0 < length:
                while True:  # LAB_004645b6 switch loop
                    c = _sbyte(buf[i])
                    if c == 0x20:  # ' ' -> switchD_004645ca_caseD_20
                        i = i + 1
                        if length <= i:
                            break  # goto LAB_004645d8
                        continue  # goto LAB_004645b6
                    elif c == 0x2E:  # '.'
                        if i == length + -1:
                            out64[0] = 0
                            out64[1] = 0
                            return 1
                        c1 = _sbyte(buf[i + 1])
                        if (c1 == 0x54) or (c1 == 0x74):  # 'T' 't'
                            out64[0] = 0xFFFFFFFF
                            out64[1] = 0xFFFFFFFF
                            return 0
                        if (c1 == 0x46) or (c1 == 0x66):  # 'F' 'f'
                            out64[0] = 0
                            out64[1] = 0
                            return 0
                        # falls into the big break-case list
                        out64[0] = 0
                        out64[1] = 0
                        return 1
                    elif c == 0x54 or c == 0x74:  # 'T' 't'
                        out64[0] = 0xFFFFFFFF
                        out64[1] = 0xFFFFFFFF
                        return 0
                    elif c == 0x46 or c == 0x66:  # 'F' 'f'
                        out64[0] = 0
                        out64[1] = 0
                        return 0
                    else:
                        # default and all other listed cases: break ->
                        # goto switchD_004645ca_default
                        out64[0] = 0
                        out64[1] = 0
                        return 1
            # LAB_004645d8:
            out64[0] = 0
            out64[1] = 0
    return 0


FUN_00464520 = input_edit_to_logical64
