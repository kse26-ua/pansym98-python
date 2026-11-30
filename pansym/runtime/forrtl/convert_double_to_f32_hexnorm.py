"""convert_double_to_f32_hexnorm (FUN_00464dc0) — FORRTL double -> 32-bit
hex-normalized (base-16 exponent) pack converter (Pansym98.exe).

Native range: 0x00464dc0..0x004652dd.
Native signature (Ghidra):
    undefined4 FUN_00464dc0(uint *param_1, uint param_2, uint *param_3)
Callers: - (none listed in export header)
Callees: -
Globals touched (all constant image data):
    0x0047bcd8: 0x000000ff  | 0x0047bcdc: 0x00000000
    0x0047bce0: 0x00000000  | 0x0047bce4: 0x00000000
    0x0047bce8: 0x00000080  | 0x0047bcec: 0x00000000
    0x0047bcf0: 0xffffff7f  | 0x0047bcf4: 0xffffffff
    0x0047bcf8: 0xffffffff  | 0x0047bcfc: 0xffffffff
    0x0047bd00: 0xffffff7f  | 0x0047bd04: 0xffffffff
    0x0047bd08: 0xffffffff  | 0x0047bd0c: 0xffffffff
UNRESOLVED: none (constant values read directly from the binary image).

Sibling of convert_double_to_ext64 (0x464930): unpacks the IEEE-754 double
at *param_1 and packs a 32-bit-float-style result into param_3[0..1] per
flag word param_2, with directed/round-to-nearest rounding controlled by
flag bits. local_28 is modelled as a 6-element list; the native carry loop
may walk one dword BELOW local_28[0], which aliases the local_28[0]-
adjacent stack slot (the exponent word local_28[0] itself sits at
local_28 base - 1 dword in the Ghidra layout) -- modelled explicitly via
prev_slot, as in 0x464930.


Moved from the flat ``port_sync/FUN_00464dc0.py`` to
``pansym/runtime/forrtl/convert_double_to_f32_hexnorm.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00464dc0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _sar32(x: int, n: int) -> int:
    """Arithmetic shift right on a 32-bit signed value (SAR)."""
    x &= 0xFFFFFFFF
    if x & 0x80000000:
        x -= 0x100000000
    return (x >> n) & 0xFFFFFFFF


# Constant result pairs from the image (0x0047bcd8..0x0047bd0c):
_DAT_0047BCD8 = 0x000000FF
_DAT_0047BCDC = 0x00000000
_DAT_0047BCE0 = 0x00000000
_DAT_0047BCE4 = 0x00000000
_DAT_0047BCE8 = 0x00000080
_DAT_0047BCEC = 0x00000000
_DAT_0047BCF0 = 0xFFFFFF7F
_DAT_0047BCF4 = 0xFFFFFFFF
_DAT_0047BCF8 = 0xFFFFFFFF
_DAT_0047BCFC = 0xFFFFFFFF
_DAT_0047BD00 = 0xFFFFFF7F
_DAT_0047BD04 = 0xFFFFFFFF
_DAT_0047BD08 = 0xFFFFFFFF
_DAT_0047BD0C = 0xFFFFFFFF


def convert_double_to_f32_hexnorm(param_1, param_2: int, param_3: list) -> int:
    """Mirror of 0x464dc0..0x4652dd (see docstring)."""
    # switch(param_2 & 0xffffff9f) via jump table 0x4652e0 / byte table 0x4652ec
    p2m = param_2 & 0xFFFFFF9F
    if p2m == 0:
        pass  # break: flags word, OR 0x1 applied below
    elif p2m in (1, 2, 4, 8, 0x10):
        pass  # size-code cases: jump straight to caseD_1, OR 0x1 NOT applied
    else:
        return 3
    if p2m == 0:
        param_2 = param_2 | 1  # OR AL,0x1
    # switchD_00464de2_caseD_1:
    local_28 = [0] * 6
    local_28[2] = _u32(param_1[0])   # low dword of input
    frac_hi = _u32(param_1[1])       # high dword of input (uVar9 slot)
    if (param_2 & 0x20) != 0:
        # byte-swap both dwords
        uVar10 = _u32((frac_hi >> 0x18) | _u32(frac_hi << 0x18) |
                      _u32((frac_hi & 0xFF00) << 8) |
                      _u32((frac_hi >> 0x10 & 0xFF) << 8))
        t8 = local_28[2] >> 0x18
        t24 = _u32(local_28[2] << 0x18)
        t16 = local_28[2] & 0xFF00
        t_hi16 = local_28[2] >> 0x10
        local_28[2] = uVar10
        frac_hi = _u32(t8 | t24 | _u32(t16 << 8) | _u32((t_hi16 & 0xFF) << 8))
    local_28[5] = frac_hi >> 0x1F          # sign flag
    local_28[0] = (frac_hi >> 0x14) & 0x7FF  # biased exponent
    iVar3 = 0
    if local_28[0] == 0:
        local_28[1] = frac_hi & 0x7FFFFFFF
        if local_28[1] == 0:
            if local_28[2] != 0:
                iVar3 = 0x14
                local_28[1] = local_28[2]
                if (local_28[2] & 0x80000000) == 0:
                    while True:
                        local_28[2] = _u32(local_28[2] << 1)
                        iVar3 = iVar3 + 1
                        if (local_28[2] & 0x80000000) != 0:
                            break
                    local_28[1] = local_28[2]
                local_28[0] = 0x7FFFFC02 - iVar3
                frac_hi = 0
                local_28[1] = local_28[2]
                # goto LAB_00464f3e:
                local_28[2] = frac_hi
                local_28[3] = 0
                local_28[4] = 0
            else:
                local_28[5] = local_28[5] | 2      # zero
        else:
            while (frac_hi & 0x80000) == 0:
                iVar3 = iVar3 + 1
                local_28[1] = _u32(local_28[1] << 1)
                frac_hi = local_28[1]
            bVar7 = (iVar3 + 0xC) & 0xFF
            local_28[0] = 0x7FFFFC02 - iVar3
            local_28[1] = _u32(_u32(local_28[1] << 0xC) |
                               (local_28[2] >> ((0x20 - bVar7) & 0x1F)))
            local_28[3] = 0
            local_28[4] = 0
            local_28[2] = _u32(local_28[2] << (bVar7 & 0x1F))
    elif local_28[0] == 0x7FF:
        local_28[1] = frac_hi & 0xFFFFF
        if local_28[2] == 0 and (frac_hi & 0xFFFFF) == 0:
            local_28[5] = local_28[5] | 4        # infinity
        else:
            local_28[5] = local_28[5] | 8        # NaN
    else:
        local_28[0] = local_28[0] + 0x7FFFFC02
        local_28[1] = _u32(_u32(frac_hi | 0xFFF00000) << 0xB) | (local_28[2] >> 0x15)
        frac_hi = _u32(local_28[2] << 0xB)
        # LAB_00464f3e:
        local_28[2] = frac_hi
        local_28[3] = 0
        local_28[4] = 0
    if (local_28[5] & 0xE) != 0:
        if (local_28[5] & 2) != 0:
            if (local_28[5] & 1) == 0:
                param_3[0] = _DAT_0047BCE0
                param_3[1] = _DAT_0047BCE4
                return 1
            param_3[0] = _DAT_0047BCE8
            param_3[1] = _DAT_0047BCEC
            return 1
        if (local_28[5] & 4) == 0:
            if (local_28[5] & 8) == 0:
                return 1
            param_3[0] = _DAT_0047BCD8
            param_3[1] = _DAT_0047BCDC
            return 6
        if (local_28[5] & 1) == 0:
            param_3[0] = _DAT_0047BD00
            param_3[1] = _DAT_0047BD04
            return 1
        param_3[0] = _DAT_0047BD08
        param_3[1] = _DAT_0047BD0C
        return 1
    if (local_28[0] & 3) == 0:
        iVar3 = 0x38
    else:
        iVar3 = (local_28[0] & 3) + 0x34
    local_10 = param_2 & 2
    if local_10 != 0:
        goto_128 = True
    else:
        goto_128 = False
        round_mask = _u32(1 << ((0x1F - (iVar3 & 0x1F)) & 0x1F))
        iVar4 = (iVar3 >> 5) + 1
        if (param_2 & 0x10) == 0:
            local_c = local_28[iVar4]
            round_bit = local_c & round_mask
            if (round_bit == 0) and ((param_2 & 1) != 0):
                goto_128 = True
            else:
                below_mask = (round_mask - 1) & local_c
                if below_mask == 0:
                    if iVar4 == 1:
                        below_mask = local_28[2] | local_28[3]  # LAB_0046508f
                        below_mask = below_mask | local_28[4]
                    elif iVar4 == 2:
                        below_mask = 0
                        below_mask = below_mask | local_28[3]  # goto LAB_0046508f
                        below_mask = below_mask | local_28[4]
                    elif iVar4 == 3:
                        below_mask = 0
                        below_mask = below_mask | local_28[4]
                    else:
                        pass  # goto LAB_00465095 with below_mask == 0
                # LAB_00465095:
                goto_e3 = False
                if (param_2 & 1) != 0:
                    if below_mask == 0:
                        if (round_mask & 0x7FFFFFFF) == 0:
                            local_c = 0
                            if iVar4 != 1:
                                local_c = local_28[iVar3 >> 5] & 1
                        else:
                            local_c = _u32(round_mask * 2) & local_c
                        goto_e3 = (local_c != 0)  # LAB_004650df
                    else:
                        goto_e3 = True  # goto LAB_004650e3
                else:
                    goto_da = False
                    if (param_2 & 4) == 0:
                        if (local_28[5] & 1) != 0:
                            goto_da = True
                    elif (local_28[5] & 1) == 0:
                        goto_da = True
                    if goto_da:
                        local_c = round_bit | below_mask  # LAB_004650da
                        goto_e3 = (local_c != 0)  # LAB_004650df
                if goto_e3:
                    # LAB_004650e3: round up with carry propagation
                    idx = iVar4
                    carry_val = _u32(round_mask * 2 +
                                     (_u32(~_u32(round_mask * 2 - 1)) & local_28[iVar4]))
                    local_28[idx] = carry_val
                    while carry_val == 0:
                        idx = idx - 1
                        iVar4 = iVar4 - 1
                        carry_val = _u32(local_28[idx] + 1)
                        local_28[idx] = carry_val
                    if iVar4 == 0:
                        local_28[1] = 0x80000000
        else:
            # (param_2 & 0x10) != 0
            local_c = local_28[iVar4] & round_mask
            # LAB_004650df:
            if local_c != 0:
                idx = iVar4
                carry_val = _u32(round_mask * 2 +
                                 (_u32(~_u32(round_mask * 2 - 1)) & local_28[iVar4]))
                local_28[idx] = carry_val
                while carry_val == 0:
                    idx = idx - 1
                    iVar4 = iVar4 - 1
                    carry_val = _u32(local_28[idx] + 1)
                    local_28[idx] = carry_val
                if iVar4 == 0:
                    local_28[1] = 0x80000000
    # LAB_00465128:
    if local_28[0] < 0x7FFFFF01:
        if (local_28[5] & 1) == 0:
            param_3[0] = _DAT_0047BCE0
            frac_hi = _DAT_0047BCE4
        else:
            param_3[0] = _DAT_0047BCE8
            frac_hi = _DAT_0047BCEC
        param_3[1] = frac_hi
        if (param_2 & 0x40) != 0:
            return 0xB
    else:
        if 0x800000FC < local_28[0]:
            if local_10 == 0:
                if ((param_2 & 4) == 0) or ((local_28[5] & 1) == 0):
                    if (param_2 & 8) == 0:
                        if (local_28[5] & 1) == 0:
                            param_3[0] = _DAT_0047BD00
                            param_3[1] = _DAT_0047BD04
                            return 9
                    elif (local_28[5] & 1) == 0:
                        param_3[0] = _DAT_0047BCF0
                        param_3[1] = _DAT_0047BCF4
                        return 9
                    param_3[0] = _DAT_0047BD08
                    param_3[1] = _DAT_0047BD0C
                    return 9
            elif (local_28[5] & 1) == 0:
                param_3[0] = _DAT_0047BCF0
                param_3[1] = _DAT_0047BCF4
                return 9
            param_3[0] = _DAT_0047BCF8
            param_3[1] = _DAT_0047BCFC
            return 9
        t = _u32(local_28[0] + 0x80000000)
        t_signed = t - 0x100000000 if t & 0x80000000 else t
        iVar3 = _sar32(t + ((t_signed >> 0x1F) & 3), 2)
        iVar4 = iVar3 + 0x40
        if (local_28[0] & 3) == 0:
            bVar7 = 8
        else:
            if 0x80000000 < local_28[0]:  # unsigned compare
                iVar4 = iVar3 + 0x41
            bVar7 = (0xC - ((local_28[0] & 3) & 0xFF)) & 0xFF
        mant_out_hi = local_28[1] >> (bVar7 & 0x1F)
        mant_out_lo = _u32((local_28[2] >> (bVar7 & 0x1F)) |
                           _u32(local_28[1] << ((0x20 - bVar7) & 0x1F)))
        param_3[0] = _u32(
            ((mant_out_hi | _u32(iVar4 << 0x18) | _u32(local_28[5] << 0x1F)) >> 0x18) |
            _u32(mant_out_hi << 0x18) |
            _u32((mant_out_hi & 0xFF00) << 8) |
            _u32(((mant_out_hi & 0xFF0000) >> 0x10) << 8))
        param_3[1] = _u32(
            (mant_out_lo >> 0x18) |
            _u32(mant_out_lo << 0x18) |
            _u32((mant_out_lo & 0xFF00) << 8) |
            _u32((mant_out_lo >> 0x10 & 0xFF) << 8))
    return 1


FUN_00464dc0 = convert_double_to_f32_hexnorm
