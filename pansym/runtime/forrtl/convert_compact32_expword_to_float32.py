"""convert_compact32_expword_to_float32 (FUN_00467ad0) - FORRTL compact 32-bit
real (8-bit exponent word layout) -> float32 conversion (Pansym98.exe).

Native range: 0x00467ad0..0x00467f26.
Native signature (Ghidra):
    int FUN_00467ad0(uint *param_1, uint param_2, uint *param_3)
Callers: - (none listed in export header)
Callees: -
Globals touched: same single dwords as convert_compact32_hexexp_to_float32
(0x467610, 0x0047bc14..0x0047bc48).
UNRESOLVED:
    (1) Pseudocode line "if ((iVar6 == 0) || (local_24[2] = 0, iVar6 == 1))"
        contains a comma-store of 0 to local_24[2] that does NOT exist in
        the ASM (0x00467caa..0x00467cb0); local_24[2] is already 0 there and
        the iVar6 == 1 path enters the OR-chain with ECX == sticky == 0, i.e.
        below_bits = words[3]. Modelled per ASM; result is equivalent.

Single-dword-output sibling: 16-bit exponent word at bits 7..14 (rebias
+ 0x7fffff80, no denormalize), sign bit 15, mantissa rotate << 8.
words[0] = exponent, words[1] = mantissa word, words[2..4] = guard
dwords, words[5] = flags, words[6] = param_2 & 2. Note drop_count is
clamped to [0, 0x18] so the word index iVar7 = (drop_count >> 5) + 1
is always 1 and iVar6 = drop_count >> 5 is always 0 at runtime -- the
iVar6/iVar7 branches are kept literal anyway.


Moved from the flat ``port_sync/FUN_00467ad0.py`` to
``pansym/runtime/forrtl/convert_compact32_expword_to_float32.py`` (deep-refactor step 29d,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00467ad0.py``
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


def convert_compact32_expword_to_float32(param_1: list, param_2: int, param_3: list) -> int:
    """Mirror of 0x467ad0..0x467f26 (see docstring)."""
    # switch(param_2 & 0xffffff9f) via jump table 0x467f28 / byte table 0x467f34
    p2m = param_2 & 0xFFFFFF9F
    if p2m == 0:
        pass  # break: flags word, OR 0x1 applied below
    elif p2m in (1, 2, 4, 8, 0x10):
        pass  # size-code cases: jump straight to caseD_1, OR NOT applied
    else:
        return 3
    if p2m == 0:
        param_2 = param_2 | 1  # OR EBX,0x1
    # switchD_00467af1_caseD_1:
    words = [0] * 7
    words[1] = _u32(param_1[0])
    words[5] = (words[1] >> 0xF) & 1
    words[0] = (words[1] >> 7) & 0xFF
    if words[0] == 0:
        if words[5] == 0:
            words[5] = 2
        else:
            words[5] = words[5] | 8
    else:
        words[0] = words[0] + 0x7FFFFF80
        words[1] = _u32(_u32((words[1] >> 0x10) | _u32(words[1] << 0x10) |
                             0xFF800000) << 8)
        words[2] = 0
        words[3] = 0
        words[4] = 0
    if (words[5] & 0xE) != 0:
        if (words[5] & 2) != 0:
            if (words[5] & 1) == 0:
                result_dword = _DAT_0047BC20
                if (param_2 & 0x20) == 0:
                    result_dword = _DAT_0047BC1C
                param_3[0] = result_dword
                return 1
            result_dword = _DAT_0047BC28
            if (param_2 & 0x20) == 0:
                result_dword = _DAT_0047BC24
            param_3[0] = result_dword
            return 1
        if (words[5] & 8) == 0:
            return 1
        result_dword = _DAT_0047BC18
        if (param_2 & 0x20) == 0:
            result_dword = _DAT_0047BC14
        param_3[0] = result_dword
        return 6
    t = _u32(words[0] + 0x80000095)  # LEA EAX,[ECX + 0x80000095]
    drop_count = t - 0x100000000 if t & 0x80000000 else t  # signed compare
    if drop_count < 0:
        drop_count = 0
    elif 0x18 < drop_count:
        drop_count = 0x18
    words[6] = param_2 & 2
    if (param_2 & 2) == 0:
        word_group = drop_count >> 5
        word_idx = word_group + 1
        round_mask = _u32(1 << ((0x1F - (drop_count & 0x1F)) & 0x1F))
        kept_bits = words[word_idx]
        if (param_2 & 0x10) == 0:
            if ((kept_bits & round_mask) != 0) or ((param_2 & 1) == 0):
                below_bits = (round_mask - 1) & kept_bits
                if below_bits == 0:
                    goto_cb3 = False
                    if (word_group == 0) or (word_group == 1):
                        # word_group == 1 enters the OR-chain with ECX == 0
                        # (sticky): below_bits = words[3]; see UNRESOLVED note 1
                        walk = (words[2] if word_group == 0 else 0) | words[3]
                    else:
                        walk = 0
                        if word_group != 2:
                            goto_cb3 = True
                    if not goto_cb3:
                        below_bits = walk | words[4]
                # LAB_00467cb3:
                goto_cf5 = False
                goto_cf9 = False
                if (param_2 & 1) != 0:
                    if below_bits == 0:
                        if (round_mask & 0x7FFFFFFF) == 0:
                            kept_bits = 0
                            if word_idx != 1:
                                kept_bits = words[word_group] & 1
                        else:
                            kept_bits = _u32(round_mask * 2) & kept_bits
                        goto_cf5 = True
                    else:
                        goto_cf9 = True
                else:
                    goto_cf0 = False
                    if (param_2 & 4) == 0:
                        if (words[5] & 1) != 0:
                            goto_cf0 = True
                    elif (words[5] & 1) == 0:
                        goto_cf0 = True
                    if goto_cf0:
                        kept_bits = _u32((kept_bits & round_mask) | below_bits)  # LAB_00467cf0
                        goto_cf5 = True
                if goto_cf5:
                    if kept_bits != 0:
                        goto_cf9 = True  # LAB_00467cf5
                if goto_cf9:
                    # LAB_00467cf9: round up with carry propagation
                    mem = {i: words[i] for i in range(7)}
                    puVar2 = word_idx
                    mem[word_idx] = _u32(round_mask * 2 +
                                         (_u32(~_u32(round_mask * 2 - 1)) & words[word_idx]))
                    round_mask = mem[word_idx]
                    while round_mask == 0:
                        puVar2 = puVar2 - 1
                        word_idx = word_idx - 1
                        round_mask = _u32(mem.get(puVar2, 0) + 1)  # deeper: undefined stack = 0
                        mem[puVar2] = round_mask
                    for i in range(7):
                        words[i] = mem[i]
                    if word_idx == 0:
                        words[1] = 0x80000000
        else:
            kept_bits = kept_bits & round_mask
            # LAB_00467cf5:
            if kept_bits != 0:
                mem = {i: words[i] for i in range(7)}
                puVar2 = word_idx
                mem[word_idx] = _u32(round_mask * 2 +
                                     (_u32(~_u32(round_mask * 2 - 1)) & words[word_idx]))
                round_mask = mem[word_idx]
                while round_mask == 0:
                    puVar2 = puVar2 - 1
                    word_idx = word_idx - 1
                    round_mask = _u32(mem.get(puVar2, 0) + 1)
                    mem[puVar2] = round_mask
                for i in range(7):
                    words[i] = mem[i]
                if word_idx == 0:
                    words[1] = 0x80000000
    if words[0] < 0x7FFFFF83:
        if words[0] < 0x7FFFFF6C:
            if (words[5] & 1) == 0:
                result_dword = _DAT_0047BC20
                if (param_2 & 0x20) == 0:
                    result_dword = _DAT_0047BC1C
                param_3[0] = result_dword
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
            if words[6] != 0:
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
    if (param_2 & 0x20) == 0:
        param_3[0] = out_dword
        return 1
    param_3[0] = _u32((out_dword >> 0x18) | _u32(out_dword << 0x18) |
                      _u32((out_dword & 0xFF00) << 8) |
                      _u32((out_dword >> 0x10 & 0xFF) << 8))
    return 1


FUN_00467ad0 = convert_compact32_expword_to_float32
