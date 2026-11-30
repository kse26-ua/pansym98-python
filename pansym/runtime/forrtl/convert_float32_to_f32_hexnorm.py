"""convert_float32_to_f32_hexnorm (FUN_00465ae0) - FORRTL float32 -> 32-bit
hex-normalized (base-16) packed conversion, single dword in/out (Pansym98.exe).

Native range: 0x00465ae0..0x00465ef3.
Native signature (Ghidra):
    int FUN_00465ae0(uint *param_1, uint param_2, uint *param_3)
Callers: - (none listed in export header)
Callees: -
Globals touched (constant result table 0x0047bcbc..0x0047bcd4):
    0x0047bcbc: 0x000000ff   0x0047bcc0: 0x00000000
    0x0047bcc4: 0x00000080   0x0047bcc8: 0xffffff7f
    0x0047bccc: 0xffffffff   0x0047bcd0: 0xffffff7f
    0x0047bcd4: 0xffffffff
UNRESOLVED: none

Sibling of convert_double_to_f32_hexnorm (0x464dc0) but the input is a single
dword (float32) at *param_1 and the output is a single dword at *param_3 (only
param_3[0] is ever written). exp_word = exponent, mant_word = mantissa word,
guard0/guard1/guard2 = guard dwords, flags = flags. The round-up carry loop
walks one dword below mant_word, which aliases the exponent slot exp_word
(Ghidra stack layout); if it ever walked further it would read undefined
stack -- modelled with a zero-filled default.


Moved from the flat ``port_sync/FUN_00465ae0.py`` to
``pansym/runtime/forrtl/convert_float32_to_f32_hexnorm.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00465ae0.py``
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


# Constant result table from the image (0x0047bcbc..0x0047bcd4):
_DAT_0047BCBC = 0x000000FF
_DAT_0047BCC0 = 0x00000000
_DAT_0047BCC4 = 0x00000080
_DAT_0047BCC8 = 0xFFFFFF7F
_DAT_0047BCCC = 0xFFFFFFFF
_DAT_0047BCD0 = 0xFFFFFF7F
_DAT_0047BCD4 = 0xFFFFFFFF


def convert_float32_to_f32_hexnorm(param_1: list, param_2: int, param_3: list) -> int:
    """Mirror of 0x465ae0..0x465ef3 (see docstring)."""
    # switch(param_2 & 0xffffff9f) via jump table 0x465ef4 / byte table 0x465f00
    p2m = param_2 & 0xFFFFFF9F
    if p2m == 0:
        pass  # break: flags word, OR 0x1 applied below
    elif p2m in (1, 2, 4, 8, 0x10):
        pass  # size-code cases: jump straight to caseD_1, OR NOT applied
    else:
        return 3
    if p2m == 0:
        param_2 = param_2 | 1  # OR ECX,0x1
    # switchD_00465b01_caseD_1:
    dword = _u32(param_1[0])
    if (param_2 & 0x20) != 0:
        # byte-swap the input dword
        dword = _u32((dword >> 0x18) | _u32(dword << 0x18) |
                     _u32((dword & 0xFF00) << 8) |
                     _u32((dword >> 0x10 & 0xFF) << 8))
    flags = dword >> 0x1F
    exp_word = (dword >> 0x17) & 0xFF
    guard0 = 0
    guard1 = 0
    guard2 = 0
    if exp_word == 0:
        mant_word = dword & 0x7FFFFFFF
        if mant_word == 0:
            flags = flags | 2
        else:
            iVar2 = 0
            while (dword & 0x400000) == 0:
                iVar2 = iVar2 + 1
                mant_word = _u32(mant_word << 1)
                dword = mant_word
            guard0 = 0
            exp_word = 0x7FFFFF82 - iVar2
            guard1 = 0
            mant_word = _u32(mant_word << 9)
            guard2 = 0
    elif exp_word == 0xFF:
        mant_word = dword & 0x7FFFFF
        if (dword & 0x7FFFFF) == 0:
            flags = flags | 4
        else:
            flags = flags | 8
    else:
        exp_word = exp_word + 0x7FFFFF82
        mant_word = _u32(_u32(dword | 0xFF800000) << 8)
        guard0 = 0
        guard1 = 0
        guard2 = 0
    if (flags & 0xE) != 0:
        if (flags & 2) != 0:
            if (flags & 1) == 0:
                param_3[0] = _DAT_0047BCC0
                return 1
            param_3[0] = _DAT_0047BCC4
            return 1
        if (flags & 4) == 0:
            if (flags & 8) == 0:
                return 1
            param_3[0] = _DAT_0047BCBC
            return 6
        if (flags & 1) == 0:
            param_3[0] = _DAT_0047BCD0
            return 1
        param_3[0] = _DAT_0047BCD4
        return 1
    cVar6 = ((exp_word & 3) + 0x14) & 0xFF
    if (exp_word & 3) == 0:
        cVar6 = 0x18
    trunc_mode = param_2 & 2
    if trunc_mode != 0:
        goto_7f = True
    else:
        goto_7f = False
        iVar2 = 1
        dword = _u32(1 << ((0x1F - cVar6) & 0x1F))
        if (param_2 & 0x10) != 0:
            round_test = mant_word & dword
            goto_3c = True
        else:
            kept_bits = mant_word
            round_test = mant_word & dword
            if (round_test == 0) and ((param_2 & 1) != 0):
                goto_7f = True
                goto_3c = False
            else:
                below_bits = (dword - 1) & mant_word
                if below_bits == 0:
                    below_bits = _u32(guard0 | guard1 | guard2)
                goto_3c = False
                if (param_2 & 1) == 0:
                    if (param_2 & 4) == 0:
                        if (flags & 1) == 0:
                            goto_7f = True
                    elif (flags & 1) != 0:
                        goto_7f = True
                    if not goto_7f:
                        round_test = _u32(round_test | below_bits)
                        goto_3c = True
                elif below_bits == 0:
                    if (dword & 0x7FFFFFFF) == 0:
                        round_test = 0
                    else:
                        round_test = _u32(dword * 2) & mant_word
                    goto_3c = True
        if goto_3c and not goto_7f:
            # LAB_00465d3c:
            if round_test == 0:
                goto_7f = True
        if not goto_7f:
            # round up with carry propagation (puVar3 = &mant_word)
            # memory model: index 0 = mant_word, index -1 = exp_word (exponent),
            # deeper negatives read undefined stack (modelled as 0)
            mem = {0: mant_word, -1: exp_word}
            puVar3 = 0
            mem[0] = _u32(dword * 2 +
                          (_u32(~_u32(dword * 2 - 1)) & mant_word))
            dword = mem[0]
            while dword == 0:
                puVar3 = puVar3 - 1
                iVar2 = iVar2 - 1
                dword = _u32(mem.get(puVar3, 0) + 1)
                mem[puVar3] = dword
            mant_word = mem[0]
            exp_word = mem.get(-1, exp_word)
            if iVar2 == 0:
                mant_word = 0x80000000
    # LAB_00465d7f:
    if exp_word < 0x7FFFFF01:
        if (flags & 1) == 0:
            param_3[0] = _DAT_0047BCC0
        else:
            param_3[0] = _DAT_0047BCC4
        if (param_2 & 0x40) != 0:
            return 0xB
    else:
        if 0x800000FC < exp_word:
            if trunc_mode != 0:
                if (flags & 1) == 0:
                    param_3[0] = _DAT_0047BCC8
                    return 9
                param_3[0] = _DAT_0047BCCC
                return 9
            if ((param_2 & 4) != 0) and ((flags & 1) != 0):
                param_3[0] = _DAT_0047BCCC
                return 9
            if (param_2 & 8) == 0:
                if (flags & 1) == 0:
                    param_3[0] = _DAT_0047BCD0
                    return 9
            elif (flags & 1) == 0:
                param_3[0] = _DAT_0047BCC8
                return 9
            param_3[0] = _DAT_0047BCD4
            return 9
        t = _u32(exp_word + 0x80000000)
        t_signed = t - 0x100000000 if t & 0x80000000 else t
        iVar2 = _sar32(t + ((t_signed >> 0x1F) & 3), 2)
        iVar4 = iVar2 + 0x40
        if (exp_word & 3) == 0:
            bVar7 = 8
        else:
            if 0x80000000 < exp_word:  # unsigned compare
                iVar4 = iVar2 + 0x41
            bVar7 = (0xC - ((exp_word & 3) & 0xFF)) & 0xFF
        mant_word = mant_word >> (bVar7 & 0x1F)
        # the combined word is stored back into the mant_word stack slot
        # (asm 0x00465e86); the byte extractions below read that slot
        combined = _u32(mant_word | _u32(iVar4 << 0x18) | _u32(flags << 0x1F))
        param_3[0] = _u32(
            (combined >> 0x18) |
            _u32(combined << 0x18) |
            _u32((combined & 0xFF00) << 8) |
            _u32(((combined & 0xFF0000) >> 0x10) << 8))
    return 1


FUN_00465ae0 = convert_float32_to_f32_hexnorm
