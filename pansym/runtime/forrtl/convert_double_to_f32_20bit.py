"""convert_double_to_f32_20bit (FUN_004656f0) — FORRTL double -> 32-bit
packed conversion, 20-bit mantissa field (Pansym98.exe).

Native range: 0x004656f0..0x00465abf.
Native signature (Ghidra):
    int FUN_004656f0(uint *param_1, uint param_2, uint *param_3)
Callers: - (none listed in export header)
Callees: -
Globals touched (all constant image data):
    0x0047bbd4: 0x00008000  | 0x0047bbd8: 0x00000000
    0x0047bbe4: 0x00000000  | 0x0047bbe8: 0x00000000
    0x0047bbf4: 0xffff7fff  | 0x0047bbf8: 0xffffffff
    0x0047bc04: 0xffffffff  | 0x0047bc08: 0xffffffff
UNRESOLVED:
    (1) Pseudocode line "local_20[0] = uVar5 << 0xb | uVar9 >> 0x15" omits the
        ASM instruction "OR EDX,0xfff00000" (0x00465848) that sets the hidden
        mantissa bit 31 of local_20[0]. The bit is behaviourally dead (all
        later uses mask bits 8..30 only), but the ASM is followed literally.
    (2) Pseudocode says "if (param_1 == 0) local_20[0] = 0" after the carry
        loop, but the ASM loads EDX = 0x80000000 (hidden-bit pattern) for the
        packing when the carry propagated into the exponent word
        (0x0046599a). ASM is followed; the pseudocode rendering appears to be
        a Ghidra decompiler artifact.

Sibling of convert_double_to_f32_23bit (0x465300) with a wider mantissa
field (round/sticky bits 0x400/0x800 instead of 0x80/0x100, thresholds
0x7ffffc01 / 0x800003ff, packing shifts >> 0xb / *0x100000 / << 0x15). Same
layout conventions: local_20[0] = mantissa-high, mant_lo = mantissa-low,
local_20[2..3] = guard dwords, local_20[4] = flags, local_24 = exponent;
the carry loop may walk to index -1, which aliases the exponent slot.


Moved from the flat ``port_sync/FUN_004656f0.py`` to
``pansym/runtime/forrtl/convert_double_to_f32_20bit.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004656f0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


# Constant result pairs from the image (0x0047bbd4..0x0047bc08):
_DAT_0047BBD4 = 0x00008000
_DAT_0047BBD8 = 0x00000000
_DAT_0047BBE4 = 0x00000000
_DAT_0047BBE8 = 0x00000000
_DAT_0047BBF4 = 0xFFFF7FFF
_DAT_0047BBF8 = 0xFFFFFFFF
_DAT_0047BC04 = 0xFFFFFFFF
_DAT_0047BC08 = 0xFFFFFFFF


def convert_double_to_f32_20bit(param_1, param_2: int, param_3: list) -> int:
    """Mirror of 0x4656f0..0x465abf (see docstring)."""
    # switch(param_2 & 0xffffff9f) via jump table 0x465ac0 / byte table 0x465acc
    p2m = param_2 & 0xFFFFFF9F
    if p2m == 0:
        pass  # break: flags word, OR 0x10 applied below
    elif p2m in (1, 2, 4, 8, 0x10):
        pass  # size-code cases: jump straight to caseD_1, OR NOT applied
    else:
        return 3
    if p2m == 0:
        param_2 = param_2 | 0x10  # OR EBX,0x10
    # switchD_00465711_caseD_1:
    mant_lo = _u32(param_1[0])  # low dword of input
    frac_hi = _u32(param_1[1])  # high dword of input
    if (param_2 & 0x20) != 0:
        # byte-swap both dwords
        t8 = frac_hi >> 0x18
        t24 = _u32(frac_hi << 0x18)
        t16 = frac_hi & 0xFF00
        t_hi16 = frac_hi >> 0x10
        frac_hi = _u32(_u32(mant_lo << 0x18) | (mant_lo >> 0x18) |
                       _u32((mant_lo & 0xFF00) << 8) |
                       _u32((mant_lo >> 0x10 & 0xFF) << 8))
        mant_lo = _u32(t8 | t24 | _u32(t16 << 8) | _u32((t_hi16 & 0xFF) << 8))
    local_20 = [0] * 6
    local_20[4] = frac_hi >> 0x1F            # sign flag
    local_24 = (frac_hi >> 0x14) & 0x7FF     # biased exponent
    if local_24 == 0:
        frac_test = frac_hi & 0x7FFFFFFF
        if frac_test == 0:
            if mant_lo == 0:
                local_20[4] = (frac_hi >> 0x1F) | 2   # zero
                local_20[0] = 0
            else:
                iVar7 = 0x14
                local_20[0] = mant_lo
                if (mant_lo & 0x80000000) == 0:
                    while True:
                        mant_lo = _u32(mant_lo << 1)
                        iVar7 = iVar7 + 1
                        if (mant_lo & 0x80000000) != 0:
                            break
                    local_20[0] = mant_lo
                local_24 = 0x7FFFFC02 - iVar7
                mant_lo = 0
                local_20[2] = 0
                local_20[3] = 0
        else:
            iVar7 = 0
            while (frac_hi & 0x80000) == 0:
                iVar7 = iVar7 + 1
                frac_test = _u32(frac_test << 1)
                frac_hi = frac_test
            local_24 = 0x7FFFFC02 - iVar7
            bVar1 = (iVar7 + 0xC) & 0xFF
            local_20[0] = mant_lo >> ((0x20 - bVar1) & 0x1F)
            mant_lo = _u32(mant_lo << (bVar1 & 0x1F))
            local_20[0] = _u32(_u32(frac_test << 0xC) | local_20[0])
            local_20[2] = 0
            local_20[3] = 0
    elif local_24 == 0x7FF:
        local_20[0] = frac_hi & 0xFFFFF
        sign_byte = (frac_hi >> 0x1F) & 0xFF
        if mant_lo == 0 and local_20[0] == 0:
            local_20[4] = sign_byte | 4          # infinity
        else:
            local_20[4] = sign_byte | 8          # NaN
    else:
        local_24 = local_24 + 0x7FFFFC02
        # ASM: OR EDX,0xfff00000 before SHL 0xb (sets hidden bit 31; dead bit,
        # omitted by Ghidra pseudocode -- see UNRESOLVED note 1)
        local_20[0] = _u32(_u32(frac_hi | 0xFFF00000) << 0xB) | (mant_lo >> 0x15)
        mant_lo = _u32(mant_lo << 0xB)
        local_20[2] = 0
        local_20[3] = 0
    if (local_20[4] & 0xE) != 0:
        if (local_20[4] & 2) != 0:
            param_3[0] = _DAT_0047BBE4
            param_3[1] = _DAT_0047BBE8
            return 1
        if (local_20[4] & 4) != 0:
            param_3[0] = _DAT_0047BBD4
            param_3[1] = _DAT_0047BBD8
            # return (-(uint)((local_20[4] & 1) != 0) & 0xfffffffd) + 10
            return ((-1 if (local_20[4] & 1) != 0 else 0) & 0xFFFFFFFD) + 10
        if (local_20[4] & 8) == 0:
            return 1
        param_3[0] = _DAT_0047BBD4
        param_3[1] = _DAT_0047BBD8
        return 6
    if (param_2 & 2) == 0:
        depth = 2  # native reuses the param_1 register slot as a counter
        if (param_2 & 0x10) == 0:
            if ((mant_lo & 0x400) != 0) or ((param_2 & 1) == 0):
                sticky_field = mant_lo & 0x3FF
                if sticky_field == 0:
                    sticky_field = _u32(local_20[2] | local_20[3])
                if (param_2 & 1) != 0:
                    if sticky_field == 0:
                        round_bit = mant_lo & 0x800
                        goto_964 = True
                        goto_968 = False
                    else:
                        goto_964 = False
                        goto_968 = True
                else:
                    goto_964 = False
                    goto_968 = False
                    goto_95c = False
                    if (param_2 & 4) == 0:
                        if (local_20[4] & 1) != 0:
                            goto_95c = True
                    elif (local_20[4] & 1) == 0:
                        goto_95c = True
                    if goto_95c:
                        round_bit = _u32((mant_lo & 0x400) | sticky_field)
                        goto_964 = True
            else:
                goto_964 = False
                goto_968 = False
        else:
            round_bit = mant_lo & 0x400
            goto_964 = True
            goto_968 = False
        if goto_964:
            goto_968 = goto_968 or (round_bit != 0)  # LAB_00465964
        if goto_968:
            # LAB_00465968: round up (mant_lo = mantissa-low) with carry
            mant_lo = _u32((mant_lo & 0xFFFFF800) + 0x800)
            if mant_lo == 0:
                # carry: increment mantissa-high, then exponent (index -1)
                idx = 1                  # &local_20[1]
                prev_slot = local_24     # word at local_20[-1] (exponent)
                while True:
                    cur = local_20[idx - 1] if idx - 1 >= 0 else prev_slot
                    idx = idx - 1
                    depth = depth - 1
                    newval = _u32(cur + 1)
                    if idx >= 0:
                        local_20[idx] = newval
                    else:
                        prev_slot = newval
                    if newval != 0:  # while (cur + 1 == 0)
                        break
                local_24 = prev_slot  # write-back of the aliased exponent slot
                if depth == 0:
                    # ASM: EDX = 0x80000000 (hidden-bit pattern); pseudocode
                    # rendering says local_20[0] = 0 -- see UNRESOLVED note 2
                    local_20[0] = 0x80000000
    if local_24 < 0x7FFFFC01:
        param_3[0] = _DAT_0047BBE4
        param_3[1] = _DAT_0047BBE8
        if (param_2 & 0x40) != 0:
            return 0xB
    else:
        if 0x800003FF < local_24:
            if (param_2 & 2) == 0:
                if ((param_2 & 4) == 0) or ((local_20[4] & 1) == 0):
                    if (param_2 & 8) == 0:
                        if (local_20[4] & 1) == 0:
                            param_3[0] = _DAT_0047BBD4
                            param_3[1] = _DAT_0047BBD8
                            return 9
                        param_3[0] = _DAT_0047BBD4
                        param_3[1] = _DAT_0047BBD8
                        return 9
                    elif (local_20[4] & 1) == 0:
                        param_3[0] = _DAT_0047BBF4
                        param_3[1] = _DAT_0047BBF8
                        return 9
                    param_3[0] = _DAT_0047BBD4
                    param_3[1] = _DAT_0047BBD8
                    return 9
            elif (local_20[4] & 1) == 0:
                param_3[0] = _DAT_0047BBF4
                param_3[1] = _DAT_0047BBF8
                return 9
            param_3[0] = _DAT_0047BC04
            param_3[1] = _DAT_0047BC08
            return 9
        param_3[0] = _u32(
            ((local_20[0] >> 0xB & 0xFFFFF) |
             _u32(_u32(local_24 + 0x80000400) * 0x100000) |
             _u32(local_20[4] << 0x1F)) >> 0x10 |
            _u32((local_20[0] >> 0xB) << 0x10))
        param_3[1] = _u32(
            ((mant_lo >> 0xB) | _u32(local_20[0] << 0x15)) >> 0x10 |
            _u32((mant_lo >> 0xB) << 0x10))
    return 1


FUN_004656f0 = convert_double_to_f32_20bit
