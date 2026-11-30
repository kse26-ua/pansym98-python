"""convert_double_to_ext64 (FUN_00464930) — FORRTL double -> 64-bit extended
significand pack converter (Pansym98.exe).

Native range: 0x00464930..0x00464d97.
Native signature (Ghidra):
    undefined4 FUN_00464930(uint *param_1, uint param_2, uint *param_3)
Callers: - (none listed in export header)
Callees: -
Globals touched (all constant image data):
    0x0047bd10: 0x00000060  | 0x0047bd14: 0x00000000
    0x0047bd18: 0x00000000  | 0x0047bd1c: 0x00000000
    0x0047bd20: 0x00000080  | 0x0047bd24: 0x00000000
    0x0047bd28: 0xffffff5f  | 0x0047bd2c: 0xffffffff
    0x0047bd30: 0xffffffdf  | 0x0047bd34: 0xffffffff
    0x0047bd38: 0x00000060  | 0x0047bd3c: 0x00000000
    0x0047bd40: 0x000000e0  | 0x0047bd44: 0x00000000
UNRESOLVED: none (constant values read directly from the binary image).

Unpacks the IEEE-754 double whose two dwords are at *param_1 (param_1[0]
low, param_1[1] high), converts per flag word param_2, and writes a packed
64-bit result to param_3[0..1]. Return codes: 0/1/3/6/7/9/10/0xb.
All arithmetic below is uint32; values wrap mod 2**32 exactly as the native
dwords do. local_20 is modelled as a 6-element list; the native carry loop
walks one dword BELOW local_20[0], which aliases the local_24 (exponent)
slot in the Ghidra stack layout -- this is modelled explicitly.


Moved from the flat ``port_sync/FUN_00464930.py`` to
``pansym/runtime/forrtl/convert_double_to_ext64.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00464930.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


# Constant result pairs from the image (0x0047bd10..0x0047bd44):
CONST_RESULT_60_00 = 0x00000060  # 0x0047bd10 (+0x14 = 0x00000000)
CONST_RESULT_00_00 = 0x00000000  # 0x0047bd18 (+0x1c = 0x00000000)
CONST_RESULT_80_00 = 0x00000080  # 0x0047bd20 (+0x24 = 0x00000000)
CONST_RESULT_5FFF_F = 0xFFFFFF5F  # 0x0047bd28 (+0x2c = 0xffffffff)
CONST_RESULT_DFFF_F = 0xFFFFFFDF  # 0x0047bd30 (+0x34 = 0xffffffff)
CONST_RESULT_60_00_B = 0x00000060  # 0x0047bd38 (+0x3c = 0x00000000)
CONST_RESULT_E0_00 = 0x000000E0  # 0x0047bd40 (+0x44 = 0x00000000)

# aliases preserving the per-site identity of each image constant
_DAT_0047BD10 = CONST_RESULT_60_00
_DAT_0047BD14 = 0x00000000
_DAT_0047BD18 = CONST_RESULT_00_00
_DAT_0047BD1C = 0x00000000
_DAT_0047BD20 = CONST_RESULT_80_00
_DAT_0047BD24 = 0x00000000
_DAT_0047BD28 = CONST_RESULT_5FFF_F
_DAT_0047BD2C = 0xFFFFFFFF
_DAT_0047BD30 = CONST_RESULT_DFFF_F
_DAT_0047BD34 = 0xFFFFFFFF
_DAT_0047BD38 = CONST_RESULT_60_00_B
_DAT_0047BD3C = 0x00000000
_DAT_0047BD40 = CONST_RESULT_E0_00
_DAT_0047BD44 = 0x00000000


def convert_double_to_ext64(param_1, param_2: int, param_3: list) -> int:
    """Mirror of 0x464930..0x464d97 (see docstring).

    param_1: 2-dword IEEE-754 double (low, high); param_2: flag word;
    param_3: 2-element mutable result slot.
    """
    # switch(param_2 & 0xffffff9f) via jump table at 0x464d98 / byte table 0x464da4
    p2m = param_2 & 0xFFFFFF9F
    if p2m == 0:
        pass  # break: flags word, OR 0x1 applied below
    elif p2m in (1, 2, 4, 8, 0x10):
        pass  # size-code cases: jump straight to caseD_1, OR 0x1 NOT applied
    else:
        return 3
    if p2m == 0:
        param_2 = param_2 | 1  # OR EDX,0x1
    # switchD_00464951_caseD_1:
    mant_lo = _u32(param_1[0])     # low dword of input (uVar6 slot)
    local_20 = [0] * 6
    local_20[0] = _u32(param_1[1])  # high dword of input
    if (param_2 & 0x20) != 0:
        # byte-swap both dwords (BSWAP-style reconstruction)
        t8 = local_20[0] >> 0x18
        t24 = _u32(local_20[0] << 0x18)
        t16 = local_20[0] & 0xFF00
        t_hi16 = local_20[0] >> 0x10
        local_20[0] = _u32(
            (mant_lo >> 0x18) | _u32(mant_lo << 0x18) |
            _u32((mant_lo & 0xFF00) << 8) |
            _u32((mant_lo >> 0x10 & 0xFF) << 8))
        mant_lo = _u32(t8 | t24 | _u32(t16 << 8) |
                       _u32((t_hi16 & 0xFF) << 8))
    local_20[4] = local_20[0] >> 0x1F            # sign flag
    local_24 = (local_20[0] >> 0x14) & 0x7FF     # biased exponent
    if local_24 == 0:
        frac_hi = local_20[0] & 0x7FFFFFFF
        if frac_hi == 0:
            if mant_lo == 0:
                local_20[4] = local_20[4] | 2    # zero
                local_20[0] = 0
            else:
                iVar8 = 0x14
                local_20[0] = mant_lo
                if (mant_lo & 0x80000000) == 0:
                    while True:
                        mant_lo = _u32(mant_lo << 1)
                        iVar8 = iVar8 + 1
                        if (mant_lo & 0x80000000) != 0:
                            break
                    local_20[0] = mant_lo
                local_20[2] = 0
                local_24 = 0x7FFFFC02 - iVar8
                mant_lo = 0
                local_20[3] = 0
        else:
            iVar8 = 0
            frac_hi = local_20[0] & 0x7FFFFFFF
            while (frac_hi & 0x80000) == 0:
                iVar8 = iVar8 + 1
                frac_hi = _u32(frac_hi << 1)
                local_20[0] = frac_hi
            local_24 = 0x7FFFFC02 - iVar8
            bVar1 = (iVar8 + 0xC) & 0xFF
            local_20[0] = _u32(mant_lo >> ((0x20 - bVar1) & 0x1F))
            mant_lo = _u32(mant_lo << (bVar1 & 0x1F))
            local_20[0] = _u32(_u32(frac_hi << 0xC) | local_20[0])
            local_20[2] = 0
            local_20[3] = 0
    elif local_24 == 0x7FF:
        local_20[0] = local_20[0] & 0xFFFFF
        if mant_lo == 0 and local_20[0] == 0:
            local_20[4] = local_20[4] | 4        # infinity
        else:
            local_20[4] = local_20[4] | 8        # NaN
    else:
        local_24 = local_24 + 0x7FFFFC02
        local_20[0] = _u32(_u32(local_20[0] | 0xFFF00000) << 0xB) | (mant_lo >> 0x15)
        mant_lo = _u32(mant_lo << 0xB)
        local_20[2] = 0
        local_20[3] = 0
    if (local_20[4] & 0xE) != 0:
        if (local_20[4] & 2) != 0:
            if (local_20[4] & 1) == 0:
                param_3[0] = _DAT_0047BD18
                param_3[1] = _DAT_0047BD1C
                return 1
            param_3[0] = _DAT_0047BD20
            param_3[1] = _DAT_0047BD24
            return 1
        if (local_20[4] & 4) == 0:
            if (local_20[4] & 8) == 0:
                return 1
            param_3[0] = _DAT_0047BD10
            param_3[1] = _DAT_0047BD14
            return 6
        if (local_20[4] & 1) == 0:
            param_3[0] = _DAT_0047BD38
            param_3[1] = _DAT_0047BD3C
            return 10
        param_3[0] = _DAT_0047BD40
        param_3[1] = _DAT_0047BD44
        return 7
    if param_2 & 2 == 0:
        local_8 = 2
        if param_2 & 0x10 == 0:
            if ((mant_lo & 0x8000) != 0) or ((param_2 & 1) == 0):
                sticky_field = mant_lo & 0x7FFF  # native reuses the param_1 register slot
                if sticky_field == 0:
                    sticky_field = _u32(local_20[2] | local_20[3])
                if (param_2 & 1) != 0:
                    if sticky_field == 0:
                        round_bit = mant_lo & 0x10000
                        goto_bf1 = True
                        goto_bf5 = False
                    else:
                        goto_bf1 = False
                        goto_bf5 = True
                else:
                    goto_bf1 = False
                    goto_bf5 = False
                    goto_be9 = False
                    if (param_2 & 4) == 0:
                        if (local_20[4] & 1) != 0:
                            goto_be9 = True
                    elif (local_20[4] & 1) == 0:
                        goto_be9 = True
                    if goto_be9:
                        round_bit = _u32((mant_lo & 0x8000) | sticky_field)
                        goto_bf1 = True
            else:
                goto_bf1 = False
                goto_bf5 = False
        else:
            round_bit = mant_lo & 0x8000
            goto_bf1 = True
            goto_bf5 = False
        if goto_bf1:
            if round_bit != 0 or goto_bf5:
                # LAB_00464bf5:
                mant_lo = _u32((mant_lo & 0xFFFF0000) + 0x10000)
                if mant_lo == 0:
                    # carry propagate: walk one dword BELOW local_20[0],
                    # which aliases the local_24 slot in memory
                    idx = 1                  # index into local_20, starting at [1]
                    prev_slot = local_24     # memory word at local_20[-1]
                    while True:
                        cur = local_20[idx - 1] if idx - 1 >= 0 else prev_slot
                        idx = idx - 1
                        local_8 = local_8 - 1
                        newval = _u32(cur + 1)
                        if idx >= 0:
                            local_20[idx] = newval
                        else:
                            prev_slot = newval
                        if newval != 0:  # while (cur + 1 == 0)
                            break
                    local_24 = prev_slot  # write-back of the aliased slot
                    if local_8 == 0:
                        local_20[0] = 0x80000000
    if local_24 < 0x7FFFE000:
        if (local_20[4] & 1) == 0:
            param_3[0] = _DAT_0047BD18
            mant_lo = _DAT_0047BD1C
        else:
            param_3[0] = _DAT_0047BD20
            mant_lo = _DAT_0047BD24
        param_3[1] = mant_lo
        if (param_2 & 0x40) != 0:
            return 0xB
    else:
        if 0x80001FFF < local_24:
            if (param_2 & 2) == 0:
                if ((param_2 & 4) == 0) or ((local_20[4] & 1) == 0):
                    if ((param_2 & 8) == 0) or ((local_20[4] & 1) != 0):
                        param_3[0] = _DAT_0047BD10
                        param_3[1] = _DAT_0047BD14
                        return 9
                    # goto LAB_00464cd9
                    param_3[0] = _DAT_0047BD28
                    param_3[1] = _DAT_0047BD2C
                    return 9
                param_3[0] = _DAT_0047BD30
                param_3[1] = _DAT_0047BD34
                return 9
            elif (local_20[4] & 1) == 0:
                param_3[0] = _DAT_0047BD28
                param_3[1] = _DAT_0047BD2C
                return 9
            param_3[0] = _DAT_0047BD30
            param_3[1] = _DAT_0047BD34
            return 9
        exp_field = _u32((local_24 + 0x80004000) * 0x10000)
        param_3[0] = _u32(
            ((exp_field | _u32(local_20[4] << 0x1F)) >> 0x18) |
            _u32((local_20[0] >> 0x10) << 0x18) |
            _u32((local_20[0] >> 0x10 & 0xFF00) << 8) |
            _u32(((exp_field & 0xFF0000) >> 0x10) << 8))
        param_3[1] = _u32(
            ((local_20[0] & 0xFFFF) >> 8) |
            _u32((mant_lo >> 0x10) << 0x18) |
            _u32((mant_lo >> 0x10 & 0xFF00) << 8) |
            _u32((local_20[0] & 0xFF) << 8))
    return 1


FUN_00464930 = convert_double_to_ext64
