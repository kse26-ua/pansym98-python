"""convert_compact32_hexexp_to_float32 (FUN_00467610) - FORRTL compact 32-bit
real (base-16 exponent byte) -> float32 conversion (Pansym98.exe).

Native range: 0x00467610..0x00467aa9.
Native signature (Ghidra):
    int FUN_00467610(uint *param_1, uint param_2, uint *param_3)
Callers: - (none listed in export header)
Callees: -
Globals touched (single dwords, read directly from the binary):
    0x0047bc14: 0x7fbfffff   0x0047bc18: 0xffffbf7f
    0x0047bc1c: 0x00000000   0x0047bc20: 0x00000000
    0x0047bc24: 0x80000000   0x0047bc28: 0x00000080
    0x0047bc2c: 0x7f7fffff   0x0047bc30: 0xffff7f7f
    0x0047bc34: 0xff7fffff   0x0047bc38: 0xffff7fff
    0x0047bc3c: 0x7f800000   0x0047bc40: 0x0000807f
    0x0047bc44: 0xff800000   0x0047bc48: 0x000080ff
UNRESOLVED: none

Sibling of the compact-real converter family producing a SINGLE dword
(float32-style) result at *param_3. Input is the low dword only of *param_1
(exponent byte at bits 0..6, sign at bit 7, mantissa in bits 8..31).
words[0] = exponent, words[1] = mantissa word, words[2..4] = guard
dwords, words[5] = flags. Same rounding-carry modelling as the earlier
siblings (walks below index 0 read undefined stack, modelled as 0).


Moved from the flat ``port_sync/FUN_00467610.py`` to
``pansym/runtime/forrtl/convert_compact32_hexexp_to_float32.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00467610.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


# Constant result dwords from the image (0x0047bc14..0x0047bc48):
_DAT_0047BC14 = 0x7FBFFFFF  # 0x0047bc14
_DAT_0047BC18 = 0xFFFFBF7F  # 0x0047bc18
_DAT_0047BC1C = 0x00000000  # 0x0047bc1c
_DAT_0047BC20 = 0x00000000  # 0x0047bc20
_DAT_0047BC24 = 0x80000000  # 0x0047bc24
_DAT_0047BC28 = 0x00000080  # 0x0047bc28
_DAT_0047BC2C = 0x7F7FFFFF  # 0x0047bc2c
_DAT_0047BC30 = 0xFFFF7F7F  # 0x0047bc30
_DAT_0047BC34 = 0xFF7FFFFF  # 0x0047bc34
_DAT_0047BC38 = 0xFFFF7FFF  # 0x0047bc38
_DAT_0047BC3C = 0x7F800000  # 0x0047bc3c
_DAT_0047BC40 = 0x0000807F  # 0x0047bc40
_DAT_0047BC44 = 0xFF800000  # 0x0047bc44
_DAT_0047BC48 = 0x000080FF  # 0x0047bc48


def convert_compact32_hexexp_to_float32(param_1: list, param_2: int, param_3: list) -> int:
    """Mirror of 0x467610..0x467aa9 (see docstring)."""
    # switch(param_2 & 0xffffff9f) via jump table 0x467aac / byte table 0x467ab8
    p2m = param_2 & 0xFFFFFF9F
    if p2m == 0:
        pass  # break: flags word, OR 0x1 applied below
    elif p2m in (1, 2, 4, 8, 0x10):
        pass  # size-code cases: jump straight to caseD_1, OR NOT applied
    else:
        return 3
    if p2m == 0:
        param_2 = param_2 | 1  # OR ECX,0x1
    # switchD_00467631_caseD_1:
    words = [0] * 6
    words[0] = _u32(param_1[0])
    hi_field = _u32((words[0] & 0xFF00) << 8)
    words[5] = (words[0] & 0xFF) >> 7
    words[1] = _u32((words[0] >> 0x18) | _u32((words[0] & 0x7F) << 0x18) |
                    hi_field |
                    _u32((words[0] >> 0x10 & 0xFF) << 8))
    if words[1] == 0:
        words[5] = words[5] | 2
    else:
        words[0] = (words[0] & 0x7F) * 4 + 0x7FFFFF00
        norm_count = 0
        goto_6db = False
        if (hi_field & 0x800000) == 0:
            while True:
                norm_count = norm_count + 1
                if 3 < norm_count:
                    words[5] = words[5] | 8
                    goto_6db = True
                    break
                words[1] = _u32(words[1] << 1)
                if (words[1] & 0x800000) != 0:
                    break
            if not goto_6db:
                if 3 < norm_count:  # dead per loop guard, kept literal
                    words[5] = words[5] | 8
                    goto_6db = True
        if not goto_6db:
            words[2] = 0
            words[0] = words[0] - norm_count
            words[1] = _u32(words[1] << 8)
            words[3] = 0
            words[4] = 0
    # LAB_004676db:
    if (words[5] & 0xE) != 0:
        if (words[5] & 2) == 0:
            if (words[5] & 8) == 0:
                return 1
            result_dword = _DAT_0047BC18
            if (param_2 & 0x20) == 0:
                result_dword = _DAT_0047BC14
            param_3[0] = result_dword
            return 6
        if (words[5] & 1) == 0:
            result_dword = _DAT_0047BC20
            if (param_2 & 0x20) == 0:
                result_dword = _DAT_0047BC1C
            param_3[0] = result_dword
            return 1
        result_dword = _DAT_0047BC28
        if (param_2 & 0x20) == 0:
            result_dword = _DAT_0047BC24
        # LAB_004676ff: *param_3 = result_dword; return 1
        param_3[0] = result_dword
        return 1
    # (flags & 0xE) == 0 path; the LAB_004676ff tail is unreachable here
    # because every special-value branch above returns directly.
    t = _u32(words[0] + 0x80000095)  # LEA EDX,[EDI + 0x80000095]
    drop_count = t - 0x100000000 if t & 0x80000000 else t  # signed compare
    if drop_count < 0:
        drop_count = 0
    elif 0x18 < drop_count:
        drop_count = 0x18
    trunc_mode = param_2 & 2
    if (param_2 & 2) == 0:
        word_idx = (drop_count >> 5) + 1
        round_mask = _u32(1 << ((0x1F - (drop_count & 0x1F)) & 0x1F))
        if (param_2 & 0x10) == 0:
            kept_bits = words[word_idx]
            round_bit = kept_bits & round_mask
            if (round_bit != 0) or ((param_2 & 1) == 0):
                # exact sticky-bit walk (asm 0x00467837 .. 0x00467840)
                below_bits = (round_mask - 1) & kept_bits
                if below_bits == 0:
                    goto_840 = False
                    if (word_idx == 1) or (word_idx == 2):
                        # asm enters the OR-chain at OR ECX,[words[3]] when
                        # word_idx == 2 (ECX == sticky == 0 there); the
                        # pseudocode's "(words[2] = 0, word_idx == 2)"
                        # comma-store is a Ghidra artifact -- no such
                        # store exists in the ASM, and words[2] is
                        # already 0 at this point.
                        walk = (0 if word_idx == 2 else words[2]) | words[3]
                    else:
                        walk = 0
                        if word_idx != 3:
                            goto_840 = True
                    if not goto_840:
                        below_bits = walk | words[4]
                # LAB_00467840:
                goto_88e = False
                goto_897 = False
                if (param_2 & 1) != 0:
                    if below_bits == 0:
                        if (round_mask & 0x7FFFFFFF) == 0:
                            kept_bits = 0
                            if word_idx != 1:
                                kept_bits = words[drop_count >> 5] & 1
                        else:
                            kept_bits = _u32(round_mask * 2) & kept_bits
                        goto_88e = True
                    else:
                        goto_897 = True
                else:
                    goto_884 = False
                    if (param_2 & 4) == 0:
                        if (words[5] & 1) != 0:
                            goto_884 = True
                    elif (words[5] & 1) == 0:
                        goto_884 = True
                    if goto_884:
                        kept_bits = _u32(round_bit | below_bits)  # LAB_00467884
                        goto_88e = True
                if goto_88e:
                    if kept_bits != 0:
                        goto_897 = True  # LAB_0046788e
                if goto_897:
                    # LAB_00467897: round up with carry propagation
                    mem = {i: words[i] for i in range(6)}
                    puVar2 = word_idx
                    mem[word_idx] = _u32(round_mask * 2 +
                                         (_u32(~_u32(round_mask * 2 - 1)) & words[word_idx]))
                    round_mask = mem[word_idx]
                    while round_mask == 0:
                        puVar2 = puVar2 - 1
                        word_idx = word_idx - 1
                        round_mask = _u32(mem.get(puVar2, 0) + 1)  # deeper: undefined stack = 0
                        mem[puVar2] = round_mask
                    for i in range(6):
                        words[i] = mem[i]
                    if word_idx == 0:
                        words[1] = 0x80000000
        else:
            kept_bits = words[word_idx] & round_mask
            # LAB_0046788e:
            if kept_bits != 0:
                mem = {i: words[i] for i in range(6)}
                puVar2 = word_idx
                mem[word_idx] = _u32(round_mask * 2 +
                                     (_u32(~_u32(round_mask * 2 - 1)) & words[word_idx]))
                round_mask = mem[word_idx]
                while round_mask == 0:
                    puVar2 = puVar2 - 1
                    word_idx = word_idx - 1
                    round_mask = _u32(mem.get(puVar2, 0) + 1)
                    mem[puVar2] = round_mask
                for i in range(6):
                    words[i] = mem[i]
                if word_idx == 0:
                    words[1] = 0x80000000
    if words[0] < 0x7FFFFF83:
        if words[0] < 0x7FFFFF6C:
            if (words[5] & 1) == 0:
                result_dword = _DAT_0047BC20
                if (param_2 & 0x20) == 0:
                    result_dword = _DAT_0047BC1C
            else:
                result_dword = _DAT_0047BC28
                if (param_2 & 0x20) == 0:
                    result_dword = _DAT_0047BC24
            param_3[0] = result_dword
            if (param_2 & 0x40) == 0:
                return 1
            return 0xB
        out_dword = _u32((words[1] >> ((0x8B - (words[0] & 0xFF)) & 0x1F)) |
                         _u32(words[5] << 0x1F))
    else:
        if 0x80000080 < words[0]:
            if trunc_mode != 0:
                if (words[5] & 1) == 0:
                    result_dword = _DAT_0047BC30
                    if (param_2 & 0x20) == 0:
                        result_dword = _DAT_0047BC2C
                    param_3[0] = result_dword
                    return 9
                result_dword = _DAT_0047BC38
                if (param_2 & 0x20) == 0:
                    result_dword = _DAT_0047BC34
                param_3[0] = result_dword
                return 9
            if ((param_2 & 4) != 0) and ((words[5] & 1) != 0):
                result_dword = _DAT_0047BC38
                if (param_2 & 0x20) == 0:
                    param_3[0] = _DAT_0047BC34
                    return 9
                param_3[0] = result_dword
                return 9
            if (param_2 & 8) == 0:
                if (words[5] & 1) == 0:
                    result_dword = _DAT_0047BC40
                    if (param_2 & 0x20) == 0:
                        result_dword = _DAT_0047BC3C
                    param_3[0] = result_dword
                    return 9
            elif (words[5] & 1) == 0:
                result_dword = _DAT_0047BC30
                if (param_2 & 0x20) == 0:
                    result_dword = _DAT_0047BC2C
                param_3[0] = result_dword
                return 9
            result_dword = _DAT_0047BC48
            if (param_2 & 0x20) == 0:
                result_dword = _DAT_0047BC44
            param_3[0] = result_dword
            return 9
        out_dword = _u32((words[1] >> 8 & 0x7FFFFF) |
                         _u32(_u32(words[0] + 0x8000007E) * 0x800000) |
                         _u32(words[5] << 0x1F))
    if (param_2 & 0x20) != 0:
        param_3[0] = _u32((out_dword >> 0x18) | _u32(out_dword << 0x18) |
                          _u32((out_dword & 0xFF00) << 8) |
                          _u32((out_dword >> 0x10 & 0xFF) << 8))
        return 1
    # LAB_004676ff:
    param_3[0] = out_dword
    return 1


FUN_00467610 = convert_compact32_hexexp_to_float32
