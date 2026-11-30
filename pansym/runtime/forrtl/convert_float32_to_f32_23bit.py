"""convert_float32_to_f32_23bit (FUN_00465f20) - FORRTL float32 -> float32
repack with rounding/exception handling, single dword in/out (Pansym98.exe).

Native range: 0x00465f20..0x0046621d.
Native signature (Ghidra):
    int FUN_00465f20(uint *param_1, uint param_2, uint *param_3)
Callers: - (none listed in export header)
Callees: -
Globals touched (constant result dwords):
    0x0047bbd4: 0x00008000   0x0047bbe4: 0x00000000
    0x0047bbf4: 0xffff7fff   0x0047bc04: 0xffffffff
UNRESOLVED:
    (1) Pseudocode says "if (iVar5 == 0) uVar4 = 0" after the carry loop, but
        the ASM loads ECX = 0x80000000 (hidden-bit pattern) for the packing
        when the carry propagated (0x00466109). The two are behaviourally
        equivalent for the packed output (both contribute 0 to every used
        mantissa bit); ASM is followed, as in convert_double_to_f32_23bit
        (0x465300) note 2.

float32 -> float32 repack with rounding/exception handling per flag word
param_2 (OR 0x10 applied for flags-word input). Input single dword at
*param_1, output single dword at *param_3. words[0] = exponent,
mant_word = mantissa word, words[2..4] = guard dwords, words[5] = flags.
The round-up carry loop starts at &words[0] and first increments the
EXPONENT word; deeper walks read undefined stack (modelled as 0).


Moved from the flat ``port_sync/FUN_00465f20.py`` to
``pansym/runtime/forrtl/convert_float32_to_f32_23bit.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00465f20.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


# Constant result dwords from the image:
_DAT_0047BBD4 = 0x00008000
_DAT_0047BBE4 = 0x00000000
_DAT_0047BBF4 = 0xFFFF7FFF
_DAT_0047BC04 = 0xFFFFFFFF


def convert_float32_to_f32_23bit(param_1: list, param_2: int, param_3: list) -> int:
    """Mirror of 0x465f20..0x46621d (see docstring)."""
    # switch(param_2 & 0xffffff9f) via jump table 0x466220 / byte table 0x46622c
    p2m = param_2 & 0xFFFFFF9F
    if p2m == 0:
        pass  # break: flags word, OR 0x10 applied below
    elif p2m in (1, 2, 4, 8, 0x10):
        pass  # size-code cases: jump straight to caseD_1, OR NOT applied
    else:
        return 3
    if p2m == 0:
        param_2 = param_2 | 0x10  # OR EBX,0x10
    # switchD_00465f41_caseD_1:
    if (param_2 & 0x20) == 0:
        dword = _u32(param_1[0])
    else:
        dword = _u32(param_1[0])
        dword = _u32((dword >> 0x18) | _u32(dword << 0x18) |
                     _u32((dword & 0xFF00) << 8) |
                     _u32((dword >> 0x10 & 0xFF) << 8))
    words = [0] * 7
    words[5] = dword >> 0x1F
    words[0] = (dword >> 0x17) & 0xFF
    if words[0] == 0:
        mant_word = dword & 0x7FFFFFFF
        if mant_word == 0:
            words[5] = (dword >> 0x1F) | 2
            mant_word = 0
        else:
            iVar5 = 0
            while (dword & 0x400000) == 0:
                iVar5 = iVar5 + 1
                mant_word = _u32(mant_word << 1)
                dword = mant_word
            words[2] = 0
            words[0] = 0x7FFFFF82 - iVar5
            words[3] = 0
            words[4] = 0
            mant_word = _u32(mant_word << 9)
    elif words[0] == 0xFF:
        mant_word = dword & 0x7FFFFF
        sign_byte = (dword >> 0x1F) & 0xFF
        if mant_word == 0:
            words[5] = sign_byte | 4
        else:
            words[5] = sign_byte | 8
    else:
        words[0] = words[0] + 0x7FFFFF82
        mant_word = _u32(_u32(dword | 0xFF800000) << 8)
        words[2] = 0
        words[3] = 0
        words[4] = 0
    if (words[5] & 0xE) != 0:
        if (words[5] & 2) != 0:
            param_3[0] = _DAT_0047BBE4
            return 1
        if (words[5] & 4) != 0:
            param_3[0] = _DAT_0047BBD4
            # return (-(uint)((words[5] & 1) != 0) & 0xfffffffd) + 10
            return ((-1 if (words[5] & 1) != 0 else 0) & 0xFFFFFFFD) + 10
        if (words[5] & 8) == 0:
            return 1
        param_3[0] = _DAT_0047BBD4
        return 6
    goto_11b = False
    if (param_2 & 2) != 0:
        goto_11b = True
    else:
        if (param_2 & 0x10) != 0:
            test_bits = mant_word & 0x80
            goto_d8 = True
        else:
            goto_d8 = False
            if ((mant_word & 0x80) == 0) and ((param_2 & 1) != 0):
                goto_11b = True
            else:
                test_bits = mant_word & 0x7F
                if test_bits == 0:
                    test_bits = _u32(words[3] | words[2] | words[4])
                if (param_2 & 1) == 0:
                    if (param_2 & 4) == 0:
                        if (words[5] & 1) == 0:
                            goto_11b = True
                    elif (words[5] & 1) != 0:
                        goto_11b = True
                    if not goto_11b:
                        test_bits = _u32((mant_word & 0x80) | test_bits)
                        goto_d8 = True
                elif test_bits == 0:
                    test_bits = mant_word & 0x100
                    goto_d8 = True
        if goto_d8 and not goto_11b:
            # LAB_004660d8:
            if test_bits == 0:
                goto_11b = True
        if not goto_11b:
            # round up (mant_word = mantissa) with carry into the exponent word
            mant_word = _u32((mant_word & 0xFFFFFF00) + 0x100)
            if mant_word == 0:
                iVar5 = 1
                # puVar2 = words + 1: first walked word is words[0]
                # (exponent); deeper negatives read undefined stack (modelled 0)
                mem = {i: words[i] for i in range(7)}
                puVar2 = 1
                while True:
                    dword = mem.get(puVar2 - 1, 0)
                    puVar2 = puVar2 - 1
                    iVar5 = iVar5 + -1
                    newval = _u32(dword + 1)
                    mem[puVar2] = newval
                    if newval != 0:  # while (dword + 1 == 0)
                        break
                for i in range(7):
                    words[i] = mem[i]
                if iVar5 == 0:
                    # ASM: ECX = 0x80000000 (see UNRESOLVED note 1)
                    mant_word = 0x80000000
    # LAB_0046611b:
    if words[0] < 0x7FFFFF81:
        param_3[0] = _DAT_0047BBE4
        if (param_2 & 0x40) != 0:
            return 0xB
    else:
        if 0x8000007F < words[0]:
            if (param_2 & 2) != 0:
                if (words[5] & 1) == 0:
                    param_3[0] = _DAT_0047BBF4
                    return 9
                param_3[0] = _DAT_0047BC04
                return 9
            if ((param_2 & 4) != 0) and ((words[5] & 1) != 0):
                param_3[0] = _DAT_0047BC04
                return 9
            if ((param_2 & 8) == 0) or ((words[5] & 1) != 0):
                param_3[0] = _DAT_0047BBD4
                return 9
            param_3[0] = _DAT_0047BBF4
            return 9
        param_3[0] = _u32(
            ((mant_word >> 8 & 0x7FFFFF) |
             _u32(_u32(words[0] + 0x80000080) * 0x800000) |
             _u32(words[5] << 0x1F)) >> 0x10 |
            _u32((mant_word >> 8) << 0x10))
    return 1


FUN_00465f20 = convert_float32_to_f32_23bit
