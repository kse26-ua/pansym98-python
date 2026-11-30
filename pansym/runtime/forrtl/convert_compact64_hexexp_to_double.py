"""convert_compact64_hexexp_to_double (FUN_00466740) - FORRTL compact 64-bit
real (base-16 exponent rebias) -> IEEE double conversion (Pansym98.exe).

Native range: 0x00466740..0x00466c4a.
Native signature (Ghidra):
    int FUN_00466740(uint *param_1, uint param_2, uint *param_3)
Callers: - (none listed in export header)
Callees: -
Globals touched: same 8-byte constant pairs as convert_mbf64_to_double
(0x466240), values read directly from the binary:
    0x0047bc4c: (0xffffffff, 0x7ff7ffff)   0x0047bc54: (0xfffff77f, 0xffffffff)
    0x0047bc5c: (0x00000000, 0x00000000)   0x0047bc64: (0x00000000, 0x00000000)
    0x0047bc6c: (0x00000000, 0x80000000)   0x0047bc74: (0x00000080, 0x00000000)
    0x0047bc7c: (0xffffffff, 0x7fefffff)   0x0047bc84: (0xffffef7f, 0xffffffff)
    0x0047bc8c: (0xffffffff, 0xffefffff)   0x0047bc94: (0xffffefff, 0xffffffff)
    0x0047bc9c: (0x00000000, 0x7ff00000)   0x0047bca4: (0x0000f07f, 0x00000000)
    0x0047bcac: (0x00000000, 0xfff00000)   0x0047bcb4: (0x0000f0ff, 0x00000000)
UNRESOLVED: none

Sibling of convert_mbf64_to_double (0x466240) with a different
unpack/normalize (exponent * 4 rebias, up-to-3-bit denormalize shift, hidden
bit = bit 23 of words[1]). The rounding, subnormal, packing and overflow
paths are structurally identical to convert_mbf64_to_double; same modelling
conventions apply (carry loop may walk below index 0 -> modelled as 0).


Moved from the flat ``port_sync/FUN_00466740.py`` to
``pansym/runtime/forrtl/convert_compact64_hexexp_to_double.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00466740.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


# Constant 8-byte result pairs from the image (0x0047bc4c..0x0047bcb4):
_DAT_0047BC4C = (0xFFFFFFFF, 0x7FF7FFFF)  # 0x0047bc4c
_DAT_0047BC54 = (0xFFFFF77F, 0xFFFFFFFF)  # 0x0047bc54
_DAT_0047BC5C = (0x00000000, 0x00000000)  # 0x0047bc5c
_DAT_0047BC64 = (0x00000000, 0x00000000)  # 0x0047bc64
_DAT_0047BC6C = (0x00000000, 0x80000000)  # 0x0047bc6c
_DAT_0047BC74 = (0x00000080, 0x00000000)  # 0x0047bc74
_DAT_0047BC7C = (0xFFFFFFFF, 0x7FEFFFFF)  # 0x0047bc7c
_DAT_0047BC84 = (0xFFFFEF7F, 0xFFFFFFFF)  # 0x0047bc84
_DAT_0047BC8C = (0xFFFFFFFF, 0xFFEFFFFF)  # 0x0047bc8c
_DAT_0047BC94 = (0xFFFFEFFF, 0xFFFFFFFF)  # 0x0047bc94
_DAT_0047BC9C = (0x00000000, 0x7FF00000)  # 0x0047bc9c
_DAT_0047BCA4 = (0x0000F07F, 0x00000000)  # 0x0047bca4
_DAT_0047BCAC = (0x00000000, 0xFFF00000)  # 0x0047bcac
_DAT_0047BCB4 = (0x0000F0FF, 0x00000000)  # 0x0047bcb4


def convert_compact64_hexexp_to_double(param_1: list, param_2: int, param_3: list) -> int:
    """Mirror of 0x466740..0x466c4a (see docstring)."""
    # switch(param_2 & 0xffffff9f) via jump table 0x466c4c / byte table 0x466c58
    p2m = param_2 & 0xFFFFFF9F
    if p2m == 0:
        pass  # break: flags word, OR 0x1 applied below
    elif p2m in (1, 2, 4, 8, 0x10):
        pass  # size-code cases: jump straight to caseD_1, OR NOT applied
    else:
        return 3
    if p2m == 0:
        param_2 = param_2 | 1  # OR ECX,0x1
    # switchD_00466761_caseD_1:
    words = [0] * 6
    words[0] = _u32(param_1[0])
    in_hi = _u32(param_1[1])
    words[2] = _u32((in_hi >> 0x18) | _u32(in_hi << 0x18) |
                    _u32((in_hi & 0xFF00) << 8) |
                    _u32((in_hi >> 0x10 & 0xFF) << 8))
    mid_bits = _u32((words[0] & 0xFF00) << 8)
    words[5] = (words[0] & 0xFF) >> 7
    words[1] = _u32((words[0] >> 0x18) | _u32((words[0] & 0x7F) << 0x18) |
                    mid_bits |
                    _u32((words[0] >> 0x10 & 0xFF) << 8))
    if (words[1] == 0) and (words[2] == 0):
        words[5] = words[5] | 2
    else:
        norm_count = 0
        words[0] = (words[0] & 0x7F) * 4 + 0x7FFFFF00
        if (mid_bits & 0x800000) == 0:
            while True:
                norm_count = norm_count + 1
                if 3 < norm_count:
                    words[5] = words[5] | 8
                    goto_84c = True
                    break
                words[1] = _u32(words[1] << 1)
                if (words[1] & 0x800000) != 0:
                    goto_84c = False
                    break
            if not goto_84c:
                if 3 < norm_count:  # dead per loop guard, kept literal
                    words[5] = words[5] | 8
                    goto_84c = True
        else:
            goto_84c = False
        if not goto_84c:
            bVar3 = (norm_count + 8) & 0xFF
            words[0] = words[0] - norm_count
            words[1] = _u32(_u32(words[1] << 8) |
                            (words[2] >> ((0x20 - bVar3) & 0x1F)))
            words[3] = 0
            words[4] = 0
            words[2] = _u32(words[2] << (bVar3 & 0x1F))
    # LAB_0046684c:
    if (words[5] & 0xE) != 0:
        if (words[5] & 2) != 0:
            if (words[5] & 1) == 0:
                result_pair = _DAT_0047BC64
                if (param_2 & 0x20) == 0:
                    result_pair = _DAT_0047BC5C
                param_3[0] = result_pair[0]
                param_3[1] = result_pair[1]
                return 1
            result_pair = _DAT_0047BC74
            if (param_2 & 0x20) == 0:
                result_pair = _DAT_0047BC6C
            param_3[0] = result_pair[0]
            param_3[1] = result_pair[1]
            return 1
        if (words[5] & 8) == 0:
            return 1
        result_pair = _DAT_0047BC54
        if (param_2 & 0x20) == 0:
            result_pair = _DAT_0047BC4C
        param_3[0] = result_pair[0]
        param_3[1] = result_pair[1]
        return 6
    t = _u32(words[0] + 0x80000432)  # LEA EDI,[ESI + 0x80000432]
    drop_count = t - 0x100000000 if t & 0x80000000 else t  # signed TEST/JGE
    if drop_count < 0:
        drop_count = 0
    elif 0x35 < drop_count:
        drop_count = 0x35
    trunc_mode = param_2 & 2
    if trunc_mode != 0:
        goto_a75 = True
    else:
        goto_a75 = False
        word_idx = (drop_count >> 5) + 1
        round_mask = _u32(1 << ((0x1F - (drop_count & 0x1F)) & 0x1F))
        kept_bits = words[word_idx]
        if (param_2 & 0x10) == 0:
            round_bit = kept_bits & round_mask
            if (round_bit == 0) and ((param_2 & 1) != 0):
                goto_a75 = True
            else:
                below_bits = (round_mask - 1) & kept_bits
                if below_bits == 0:
                    if word_idx == 1:
                        walk = words[2]
                        walk = walk | words[3]  # LAB_004669bf
                        below_bits = walk | words[4]
                    elif word_idx == 2:
                        walk = 0
                        walk = walk | words[3]  # goto LAB_004669bf
                        below_bits = walk | words[4]
                    elif word_idx == 3:
                        walk = 0
                        below_bits = walk | words[4]
                    else:
                        pass  # goto LAB_004669c5 with below_bits == 0
                # LAB_004669c5:
                goto_26 = False
                goto_2a = False
                if (param_2 & 1) != 0:
                    round_bit = below_bits
                    if below_bits == 0:
                        if (round_mask & 0x7FFFFFFF) == 0:
                            kept_bits = 0
                            if word_idx != 1:
                                kept_bits = words[drop_count >> 5] & 1
                        else:
                            kept_bits = _u32(round_mask * 2) & kept_bits
                        goto_26 = True
                    else:
                        goto_2a = True
                else:
                    if (param_2 & 4) == 0:
                        if (words[5] & 1) != 0:
                            kept_bits = _u32(round_bit | below_bits)
                            goto_26 = True
                    elif (words[5] & 1) == 0:
                        kept_bits = _u32(round_bit | below_bits)
                        goto_26 = True
                if goto_26:
                    if kept_bits != 0:
                        goto_2a = True  # LAB_00466a26
                if goto_2a:
                    # LAB_00466a2a: round up with carry propagation
                    mem = {i: words[i] for i in range(6)}
                    puVar2 = word_idx
                    mem[word_idx] = _u32(round_mask * 2 +
                                         (_u32(~_u32(round_mask * 2 - 1)) & words[word_idx]))
                    walk = mem[word_idx]
                    while walk == 0:
                        puVar2 = puVar2 - 1
                        word_idx = word_idx - 1
                        walk = _u32(mem.get(puVar2, 0) + 1)  # deeper: undefined stack = 0
                        mem[puVar2] = walk
                    for i in range(6):
                        words[i] = mem[i]
                    if word_idx == 0:
                        words[1] = 0x80000000
        else:
            kept_bits = kept_bits & round_mask
            # LAB_00466a26:
            if kept_bits != 0:
                mem = {i: words[i] for i in range(6)}
                puVar2 = word_idx
                mem[word_idx] = _u32(round_mask * 2 +
                                     (_u32(~_u32(round_mask * 2 - 1)) & words[word_idx]))
                walk = mem[word_idx]
                while walk == 0:
                    puVar2 = puVar2 - 1
                    word_idx = word_idx - 1
                    walk = _u32(mem.get(puVar2, 0) + 1)
                    mem[puVar2] = walk
                for i in range(6):
                    words[i] = mem[i]
                if word_idx == 0:
                    words[1] = 0x80000000
    # LAB_00466a75:
    if words[0] < 0x7FFFFC03:
        if words[0] < 0x7FFFFBCF:
            if (words[5] & 1) == 0:
                result_pair = _DAT_0047BC64
                if (param_2 & 0x20) == 0:
                    result_pair = _DAT_0047BC5C
            else:
                result_pair = _DAT_0047BC74
                if (param_2 & 0x20) == 0:
                    result_pair = _DAT_0047BC6C
            param_3[0] = result_pair[0]
            param_3[1] = result_pair[1]
            if (param_2 & 0x40) == 0:
                return 1
            return 0xB
        sub_shift = -words[0] + 0x7FFFFC0E
        if sub_shift < 0x20:
            bVar3 = sub_shift & 0xFF
            words[2] = _u32((words[2] >> (bVar3 & 0x1F)) |
                            _u32(words[1] << ((0x20 - bVar3) & 0x1F)))
            words[1] = _u32((words[1] >> (bVar3 & 0x1F)) |
                            _u32(words[5] << 0x1F))
        else:
            words[2] = words[1] >> ((-words[0] - 0x12) & 0x1F)
            words[1] = _u32(words[5] << 0x1F)
        # LAB_00466bd4:
        if (param_2 & 0x20) == 0:
            param_3[0] = words[2]
            param_3[1] = words[1]
            return 1
        param_3[0] = _u32((words[1] >> 0x18) | _u32(words[1] << 0x18) |
                          _u32((words[1] & 0xFF00) << 8) |
                          _u32((words[1] >> 0x10 & 0xFF) << 8))
        param_3[1] = _u32((words[2] >> 0x18) | _u32(words[2] << 0x18) |
                          _u32((words[2] & 0xFF00) << 8) |
                          _u32((words[2] >> 0x10 & 0xFF) << 8))
        return 1
    if words[0] < 0x80000401:
        words[2] = _u32((words[2] >> 0xB) | _u32(words[1] << 0x15))
        words[1] = _u32((words[1] >> 0xB & 0xFFFFF) |
                        _u32(_u32(words[0] + 0x800003FE) * 0x100000) |
                        _u32(words[5] << 0x1F))
        # LAB_00466bd4:
        if (param_2 & 0x20) == 0:
            param_3[0] = words[2]
            param_3[1] = words[1]
            return 1
        param_3[0] = _u32((words[1] >> 0x18) | _u32(words[1] << 0x18) |
                          _u32((words[1] & 0xFF00) << 8) |
                          _u32((words[1] >> 0x10 & 0xFF) << 8))
        param_3[1] = _u32((words[2] >> 0x18) | _u32(words[2] << 0x18) |
                          _u32((words[2] & 0xFF00) << 8) |
                          _u32((words[2] >> 0x10 & 0xFF) << 8))
        return 1
    if trunc_mode == 0:
        if ((param_2 & 4) == 0) or ((words[5] & 1) == 0):
            if (param_2 & 8) == 0:
                if (words[5] & 1) == 0:
                    result_pair = _DAT_0047BCA4
                    if (param_2 & 0x20) == 0:
                        result_pair = _DAT_0047BC9C
                    param_3[0] = result_pair[0]
                    param_3[1] = result_pair[1]
                    return 9
            elif (words[5] & 1) == 0:
                result_pair = _DAT_0047BC84
                if (param_2 & 0x20) == 0:
                    result_pair = _DAT_0047BC7C
                param_3[0] = result_pair[0]
                param_3[1] = result_pair[1]
                return 9
            result_pair = _DAT_0047BCB4
            if (param_2 & 0x20) == 0:
                result_pair = _DAT_0047BCAC
            param_3[0] = result_pair[0]
            param_3[1] = result_pair[1]
            return 9
    elif (words[5] & 1) == 0:
        result_pair = _DAT_0047BC84
        if (param_2 & 0x20) == 0:
            result_pair = _DAT_0047BC7C
        param_3[0] = result_pair[0]
        param_3[1] = result_pair[1]
        return 9
    result_pair = _DAT_0047BC94
    if (param_2 & 0x20) == 0:
        result_pair = _DAT_0047BC8C
    param_3[0] = result_pair[0]
    param_3[1] = result_pair[1]
    return 9


FUN_00466740 = convert_compact64_hexexp_to_double
