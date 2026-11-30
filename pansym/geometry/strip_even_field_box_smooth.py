"""strip_even_field_box_smooth (FUN_0044360d) — strip copy-out, box smooth
of the six even fields, copy-back, and restore: a (window+1)-wide
smoothing pass over the 12-field strip rows.

Native: 0x44360d .. 0x443caf (exclusive end), 1698 addresses, 24 basic
blocks (Ghidra 12.2).  Caller: 0x440def (emit_grid_interpolate).
Callees: - (leaf; pure data movement + x87 FADD/FMUL).

Translation notes (preserved from the raw):
- Three global regions, all double (binary64) cells, all with row slide
  +1 element per iteration:
    F24EA9E0 @ 0x24ea9e0: ONE array; 12 family bases at elem offsets
      SRC12 = {0,600,1200,...,6600} (12 families exactly 600 elem apart,
      per iteration-11 F24EA9D8 emit-region model; 0x24ea9e0 = elem 1 of
      the 0x24ea9d8 base).
    F2506BD8 @ 0x2506bd8 and F2507E98 @ 0x2507e98: strip layout, 12
      fields at elem offsets DST12 = {1,601,1201,...,6601} (byte
      offsets {8,0x12c8,0x2588,...,0xce48}, stride 0x2588 = 601 doubles);
      slide +1/row.
- Section 1 (0x44364b loop): copy row_count rows F24EA9E0 -> F2506BD8,
  field-for-field (all 12 fields).  iVar1 counts rows copied.
- Guard: IDIV EAX=iVar1 by *param_2; skip everything iff quotient == 1
  (asm CMP EAX,1; JZ 0x443ca5).  iVar1 := quotient - 1 (DEC EAX).
- Section 2 (0x43721 outer, counter iVar8=iVar1): box smooth, 6 EVEN
  fields only, elem offsets S6 = {1,1201,2401,3601,4801,6001}
  (fields {0,2,4,6,8,10}; native store order {0,4,8,2,6,10} is just
  scheduling).  dst = F2507E98 row iVar3, src = F2506BD8 row
  iVar3+iVar2; per field: dst = (dst + src) * C_47AB38.  iVar3
  accumulates across outer iterations (never reset inside section 2;
  EBX preserved around the outer loop).  Inner loop unrolled by 4
  (ADD EDX/EBP,0x20; SUB EDI,4; JG) with a 1-at-a-time scalar tail;
  modelled as group-of-4 while >3 remain then single rows — verified
  identical for all iVar2 (4->0 exits via JLE at 0x4398b, never
  re-enters).
- Section 3 (0x43bf2 outer, counter EDI=iVar1): copy back the same 6
  even fields F2507E98 row (iVar3-iVar2) -> F2506BD8 row iVar3, with
  iVar3 RESET to iVar2 before the loop (EAX = iVar2 at 0x43a4e entry).
  Same 4x-unroll + scalar tail structure.
- Section 4 (0x43c0d loop): copy all 12 fields F2506BD8 row r ->
  F24EA9E0 row r, field-for-field (store order permuted natively;
  offsets verified pairwise against the pseudo).
- _DAT_0047ab38 = smoothing weight.  UNRESOLVED: iteration-10 note
  flags conflicting prior bankings for 0x47ab38 (0.5 vs 0.001f).
- x87 modelled as binary64; FADD/FMUL/FSTP map to read-add-mul-write.
"""
# Moved from the flat port_sync/FUN_0044360d.py (deep-refactor step 23).
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

C_47AB38 = 0.0               # double @ 0x47ab38 (UNRESOLVED runtime value;
                             # conflicting prior bankings 0.5 vs 0.001f)

SRC12 = [600 * j for j in range(12)]            # F24EA9E0 family elem offsets
DST12 = [1 + 600 * j for j in range(12)]        # strip field elem offsets
S6 = [1 + 600 * f for f in (0, 2, 4, 6, 8, 10)]  # smoothed (even) fields


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[idx] = float(v)


F24EA9E0 = _SF64Arr(0x24EA9E0)   # @ 0x24ea9e0 (12 families, stride 600) (arena-backed: shared native array)
F2506BD8 = _SF64Arr(0x2506BD8)   # @ 0x2506bd8 (12 fields, stride 601) (arena-backed: shared native array)
F2507E98 = _SF64Arr(0x2507E98)   # @ 0x2507e98 (12 fields, stride 601) (arena-backed: shared native array)


def _c_div(a: int, b: int) -> int:
    """x86 IDIV semantics: truncation toward zero (b != 0 assumed native)."""
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return q


def strip_even_field_box_smooth(row_count_cell, window_cell) -> None:
    """Mirror of 0x44360d..0x443cae (cdecl).

    Copies row_count rows of the 12-family emit region into the strip,
    box-smooths the six even fields over a window of *window_cell rows
    (dst = (dst + src) * C_47AB38), copies the smoothed fields back, and
    restores the emit region.  Everything is skipped iff
    _c_div(rows_copied, window) == 1.
    """
    rows_remaining = row_count_cell[0]         # iVar6
    rows_copied = 0                            # iVar1
    if 0 < rows_remaining:
        # section 1: copy rows_remaining rows F24EA9E0 -> F2506BD8 (12 fields)
        dst_slide = 0      # puVar7, elem cursor F2506BD8 (slide +1/row)
        src_slide = 0      # puVar10, elem cursor F24EA9E0 (slide +1/row)
        rows_left = rows_remaining             # iVar2
        while True:
            rows_copied = rows_copied + 1
            for j in range(12):
                F2506BD8[dst_slide + DST12[j]] = F24EA9E0[src_slide + SRC12[j]]
            dst_slide = dst_slide + 1
            src_slide = src_slide + 1
            rows_left = rows_left + -1
            if rows_left <= 0:
                break
    window = window_cell[0]                    # iVar2
    if _c_div(rows_copied, window) != 1:
        smooth_passes = _c_div(rows_copied, window) + -1   # iVar1
        if 0 < smooth_passes:
            # section 2 (0x43721): box smooth 6 even fields,
            # F2506BD8 row (row_pos+window) -> F2507E98 row row_pos
            passes_left = smooth_passes        # iVar8
            row_pos = 0                        # iVar3 (accumulates across passes)
            while True:
                if 0 < window:
                    dst = row_pos              # puVar7 base elem (F2507E98)
                    src = row_pos + window     # pdVar4/pdVar5 base (F2506BD8)
                    window_left = window       # iVar11
                    while window_left > 0:
                        if 3 < window_left:
                            # unrolled-by-4 group (ADD EDX/EBP,0x20; SUB 4)
                            for r in range(4):
                                for f in S6:
                                    F2507E98[dst + r + f] = (
                                        F2507E98[dst + r + f]
                                        + F2506BD8[src + r + f]
                                    ) * C_47AB38
                            row_pos = row_pos + 4
                            window_left = window_left + -4
                            dst = dst + 4
                            src = src + 4
                            continue
                        # scalar tail (single row)
                        for f in S6:
                            F2507E98[dst + f] = (
                                F2507E98[dst + f] + F2506BD8[src + f]
                            ) * C_47AB38
                        row_pos = row_pos + 1
                        window_left = window_left + -1
                        dst = dst + 1
                        src = src + 1
                passes_left = passes_left + -1
                if passes_left <= 0:
                    break
        if 0 < smooth_passes:
            # section 3 (0x43bf2): copy back 6 even fields,
            # F2507E98 row (row_pos-window) -> F2506BD8 row row_pos;
            # row_pos reset to window before the loop
            row_pos = window                   # iVar3
            window_left = window               # iVar8
            while True:
                if 0 < window:
                    dst = row_pos              # puVar7 base elem (F2506BD8)
                    src = row_pos - window     # puVar9 base elem (F2507E98)
                    while window_left > 0:
                        if 3 < window_left:
                            # unrolled-by-4 group
                            for r in range(4):
                                for f in S6:
                                    F2506BD8[dst + r + f] = F2507E98[src + r + f]
                            row_pos = row_pos + 4
                            window_left = window_left + -4
                            dst = dst + 4
                            src = src + 4
                            continue
                        # scalar tail
                        for f in S6:
                            F2506BD8[dst + f] = F2507E98[src + f]
                        row_pos = row_pos + 1
                        window_left = window_left + -1
                        dst = dst + 1
                        src = src + 1
                smooth_passes = smooth_passes + -1
                if smooth_passes <= 0:
                    break
                window_left = window           # reloaded per outer iteration
        if 0 < rows_remaining:
            # section 4 (0x43c0d): copy rows_remaining rows F2506BD8 -> F24EA9E0
            src_slide = 0      # puVar10, elem cursor F24EA9E0
            dst_slide = 0      # puVar7, elem cursor F2506BD8
            while True:
                rows_remaining = rows_remaining + -1
                for j in range(12):
                    F24EA9E0[src_slide + SRC12[j]] = F2506BD8[dst_slide + DST12[j]]
                src_slide = src_slide + 1
                dst_slide = dst_slide + 1
                if rows_remaining <= 0:
                    break
    return


FUN_0044360d = strip_even_field_box_smooth  # legacy alias
