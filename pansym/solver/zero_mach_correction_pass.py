"""zero_mach_correction_pass (FUN_004152ea) — readable translation of Pansym98.exe code at 0x4152ea.

Native address range: 0x4152ea .. 0x4157a7 (exclusive end), 1213 addresses,
27 basic blocks (Ghidra 12.2, body range 0x4152ea-0x4157a7).
Native signature:  void FUN_004152ea(void)   [no arguments]
Frame:             standard EBP frame; int pair locals local_3c/local_38,
                   local_44/local_40, local_4c/local_48 (each an 8-byte
                   undefined4 pair read as one double by FUN_0040598f);
                   local_c (double accumulator).
Globals touched:   correction_residual_total @ 0x2673530 (double running
                   total, written), zero_lo_dword / zero_hi_dword @ 0x47a730
                   / 0x47a734 (int32 dwords — the low/high halves of the
                   verified 0.0 double; CONCAT44 source),
                   group_count @ 0x26c5da0 (int32 outer count),
                   row_scale_factors @ 0x2607fe8 (double array, walked +1),
                   element_records @ 0x265382c (int32 array, walked +1;
                   elements [6] and [-3] read), panel_state_values @
                   0x2608078 (double array, walked +1; elements [-0xf],
                   [-0xc], [-3], [3]), relaxation_factor_1 @ 0x2673510 /
                   freestream_magnitude @ 0x2673508 / flow_reference_length
                   @ 0x2673500 (doubles), state_scale_divisor @ 0x26c5d40
                   (double), influence_out_a / influence_out_b /
                   influence_out_c @ 0x4b32b8 / 0x4b32b0 / 0x4b32a8 (double
                   outputs of FUN_0040598f), array regions (byte-offset
                   walks): panel_work_array @ 0x4af028 (pdVar10, +1 per
                   step), panel_mu_fill @ 0xd82fd0 (pdVar16, +1 per step),
                   element_frame region @ 0x25f3cd0 (puVar14, DWORD
                   granularity: dword reads at [0],[1],[0x720],[0x721],
                   [0xe40],[0xe41]; double reads via casts at dword offsets
                   0x1560/0x23a0/0x1c80/0x2ac0/0x31e0/0x3900/0x4740 -> double
                   elems 0xAB0/0x11D0/0xE40/0x1560/0x18F0/0x1C80/0x23A0),
                   dot_src_array @ 0x4b0ca8 (pdVar9), dot_weight_array @
                   0x2603d50 (pdVar12), dot_dst_array @ 0xd7f3a0 (pdVar15
                   copy destination), row_carry_array @ 0xd7f860 (local_2c
                   store); constants _DAT_0047a690 (1e-4, verified),
                   _DAT_0047a808 (1e-5 @ 0x47a808, verified),
                   _DAT_0047a6a8 (1.0, verified), geom_scale_constant @
                   0x47a758, DAT_0047a800 ({1,0} int-pair block @ 0x47a800,
                   verified).
Calls:             FUN_0040598f (0x40598f) — seven arguments.
Caller:            outer_iteration_driver 0x406104 (from index.json).

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 modelling: float10 (80-bit) values/ops modelled as Python floats
  (binary64); 80-bit vs binary64 last-ulp differences possible (global note).
- INIT = (double)CONCAT44(zero_hi_dword, zero_lo_dword) is built via struct
  bit reinterpretation from the two int32 dwords (both verified 0 => 0.0).
- FUN_0040598f is called with three 8-byte locals as _U4X2 pairs
  (param_1 = (local_3c, local_38), param_2 = (local_44, local_40),
  param_3 = (local_4c, local_48)) and param_7 = the ADDRESS 0x47a800 as an
  int (the existing FUN_0040598f translation types param_7 as int; the
  native passes a pointer — flagged UNRESOLVED at the callee).
- The element_frame region is accessed at BOTH dword and double granularity
  in the native code; modelled as two sparse arrays element_frame_dwords
  (dword index) and element_frame_doubles (double index) over the same base
  address 0x25f3cd0. Cross-granular aliasing (a dword write read back as
  halves of a double) is NOT modelled (UNRESOLVED, same per-array
  convention as FUN_0040d657.py).
- The middle-loop pointer pdVar10 is a raw byte offset advanced by 0x40
  per middle step (local_2c = pdVar10 + 0x40, pseudo line 70/118).
- The two compares routing into the dot-product block (pseudo lines
  121/124) are plain double less-than tests; translated literally.


Moved from the flat ``port_sync/FUN_004152ea.py`` to
``pansym/solver/zero_mach_correction_pass.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004152ea.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.influence.influence_column_average import FUN_0040598f as influence_column_average, _U4X2  # native 0x40598f
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One double slot; models an 8-byte global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    """Sparse int32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = float(v)


# Globals at their native addresses.
correction_residual_total = _SF64(0x2673530)   # @ 0x2673530 running total (arena-backed: shared native cell)
zero_lo_dword = _I32()      # @ 0x47a730 low dword of the 0.0 double (verified 0)
zero_hi_dword = _I32()      # @ 0x47a734 high dword of the 0.0 double (verified 0)
group_count = _SI32(0x26C5DA0)        # @ 0x26c5da0 outer count (arena-backed: shared 0x26c5d block)
row_scale_factors = _SF64Arr(0x2607FE8)   # @ 0x2607fe8 (arena-backed: shared native array)
element_records = _SI32Arr(0x265382C)       # @ 0x265382c (arena-backed: shared native array)
panel_state_values = _SF64Arr(0x2608078)  # @ 0x2608078 (arena-backed: shared native array)
relaxation_factor_1 = _SF64(0x2673510)      # @ 0x2673510 (arena-backed: shared native cell)
freestream_magnitude = _SF64(0x2673508)     # @ 0x2673508 (arena-backed: shared native cell)
flow_reference_length = _SF64(0x2673500)    # @ 0x2673500 (arena-backed: shared native cell)
state_scale_divisor = _SF64(0x26C5D40)      # @ 0x26c5d40 (arena-backed: shared 0x26c5d block)
influence_out_a = _SF64(0x4B32B8)    # @ 0x4b32b8 FUN_0040598f output (arena-backed: shared native cell)
influence_out_b = _SF64(0x4B32B0)    # @ 0x4b32b0 (arena-backed: shared native cell)
influence_out_c = _SF64(0x4B32A8)    # @ 0x4b32a8 (arena-backed: shared native cell)
panel_work_array = _SF64Arr(0x4AF028)     # @ 0x4af028 (arena-backed: shared native array)
panel_mu_fill = _SF64Arr(0xD82FD0)           # @ 0xd82fd0 (arena-backed: shared native array)
element_frame_dwords = _SI32Arr(0x25F3CD0)    # @ 0x25f3cd0 (dword granularity) (arena-backed: shared native array)
element_frame_doubles = _SF64Arr(0x25F3CD0)  # @ 0x25f3cd0 (double granularity) (arena-backed: shared native array)
dot_src_array = _SF64Arr(0x4B0CA8)           # @ 0x4b0ca8 (arena-backed: shared native array)
dot_weight_array = _SF64Arr(0x2603D50)     # @ 0x2603d50 (arena-backed: shared native array)
dot_dst_array = _SF64Arr(0xD7F3A0)           # @ 0xd7f3a0 (arena-backed: shared native array)
row_carry_array = _SF64Arr(0xD7F860)       # @ 0xd7f860 (arena-backed: shared native array)
geom_scale_constant = _F64()    # @ 0x47a758

_EPS4 = 0.0001             # _DAT_0047a690 (verified)
_EPS5 = 1e-05              # _DAT_0047a808 (verified)
_ONE = 1.0                 # _DAT_0047a6a8 (verified)


def _init_double():
    """(double)CONCAT44(zero_hi_dword, zero_lo_dword) — struct bit merge."""
    return struct.unpack('<d', struct.pack(
        '<II', zero_lo_dword.value & 0xFFFFFFFF,
        zero_hi_dword.value & 0xFFFFFFFF))[0]


def zero_mach_correction_pass() -> None:
    """Mirror of 0x4152ea..0x4157a4 (void(void))."""
    # ---- 0x4152f8+: initialisers ----
    correction_residual_total.value = _init_double()
    local_c = _init_double()
    local_10 = group_count.value
    if 0 < group_count.value:
        local_14 = 0                  # idx into row_scale_factors
        local_18 = 0x130              # byte offset (+= 0x130 per outer)
        local_1c = 0                  # idx into element_records
        local_20 = 0x980              # byte offset (+= 0x980 per outer)
        local_24 = 0                  # idx into panel_state_values
        while True:  # outer loop (0x415322+)
            panel_state_values.set(local_24, _init_double())
            local_28 = element_records.get(local_1c)
            panel_state_values.set(local_24 + 3, _init_double())
            if 0 < local_28:
                pdVar10 = local_20    # byte offset carried through middle
                while True:  # middle loop
                    local_2c = _i32(pdVar10 + 0x40)
                    local_30 = _i32(element_records.get(local_1c + 6) - 1)
                    if 0 < local_30:
                        pdVar16 = (pdVar10 + 0xd82fd0) // 8
                        pu_d = pdVar10 // 4           # element_frame_dwords element
                        pu_f = pdVar10 // 8           # element_frame_doubles element
                        pdVar10 = (pdVar10 + 0x4af028) // 8
                        while True:  # inner loop (0x415382+)
                            local_3c = element_frame_dwords.get(pu_d)
                            local_44 = element_frame_dwords.get(pu_d + 0x720)
                            local_4c = element_frame_dwords.get(pu_d + 0xe40)
                            local_38 = element_frame_dwords.get(pu_d + 1)
                            local_40 = element_frame_dwords.get(pu_d + 0x721)
                            local_48 = element_frame_dwords.get(pu_d + 0xe41)
                            influence_column_average(
                                _U4X2(local_3c, local_38),
                                _U4X2(local_44, local_40),
                                _U4X2(local_4c, local_48),
                                influence_out_a, influence_out_b, influence_out_c,
                                0x47a800)
                            fVar18 = (influence_out_c.value
                                      * element_frame_doubles.get(pu_f + 0x11d0)
                                      + influence_out_a.value
                                      * element_frame_doubles.get(pu_f + 0xab0)
                                      + influence_out_b.value
                                      * element_frame_doubles.get(pu_f + 0xe40))
                            in_ST1 = (influence_out_c.value
                                      * element_frame_doubles.get(pu_f + 0x1c80)
                                      + influence_out_a.value
                                      * element_frame_doubles.get(pu_f + 0x1560)
                                      + influence_out_b.value
                                      * element_frame_doubles.get(pu_f + 0x18f0))
                            if element_records.get(local_1c - 3) != 0:
                                local_c = (abs(panel_mu_fill.get(pdVar16))
                                           + local_c)
                                fVar17 = (-(relaxation_factor_1.value * fVar18
                                            * panel_state_values.get(local_24 - 3))
                                          + (_ONE - relaxation_factor_1.value)
                                          * panel_mu_fill.get(pdVar16))
                                panel_work_array.set(pdVar10, fVar17)
                                correction_residual_total.value = (
                                    abs(fVar17 - panel_work_array.get(pdVar10))
                                    + correction_residual_total.value)
                                in_ST2 = in_ST1 * panel_state_values.get(
                                    local_24 - 3)
                                in_ST3 = ((_ONE - relaxation_factor_1.value)
                                          * panel_mu_fill.get(pdVar16 - 0x786))
                                panel_work_array.set(
                                    pdVar10 + 0x390,
                                    relaxation_factor_1.value * in_ST2 + in_ST3)
                            pdVar16 = _i32(pdVar16 + 1)
                            panel_state_values.set(
                                local_24,
                                (fVar18 - panel_work_array.get(pdVar10)
                                 * geom_scale_constant.value)
                                * element_frame_doubles.get(pu_f + 0x23a0)
                                + panel_state_values.get(local_24))
                            in_ST0 = fVar18 * panel_work_array.get(pdVar10)
                            local_30 = _i32(local_30 - 1)
                            panel_state_values.set(
                                local_24 + 3,
                                (in_ST1 * panel_work_array.get(pdVar10 + 0x390)
                                 + in_ST0)
                                * element_frame_doubles.get(pu_f + 0x23a0)
                                + panel_state_values.get(local_24 + 3))
                            pu_d = _i32(pu_d + 2)
                            pdVar10 = _i32(pdVar10 + 1)
                            if not (0 < local_30):
                                break
                    local_28 = _i32(local_28 - 1)
                    pdVar10 = local_2c
                    if not (0 < local_28):
                        break
            if row_scale_factors.get(local_14) < _EPS5:
                row_scale_factors.set(local_14, _ONE)
            if freestream_magnitude.value < _EPS5:
                # ---- dot-product block LAB_004155fc ----
                local_28 = element_records.get(local_1c)
                if 0 < local_28:
                    iVar8 = _i32(element_records.get(local_1c + 6) - 1)
                    lc2 = (local_18 + 0xd7f860) // 8
                    local_34 = 1 if iVar8 < 4 else 0
                    iVar7 = local_20
                    while True:
                        in_ST0 = _init_double()
                        if 0 < iVar8:
                            pdVar10 = (iVar7 + 0x4b0ca8) // 8
                            pdVar9 = pdVar10
                            pdVar12 = (iVar7 + 0x2603d50) // 8
                            pdVar11 = pdVar12
                            iVar13 = iVar8
                            pdVar16 = (iVar7 + 0xd7f3a0) // 8
                            pdVar15 = pdVar16
                            if local_34 == 0:
                                while 3 < iVar13:
                                    dVar1 = dot_src_array.get(pdVar9)
                                    iVar13 = _i32(iVar13 - 4)
                                    pdVar10 = _i32(pdVar9 + 4)
                                    dot_dst_array.set(pdVar15, dVar1)
                                    pdVar16 = _i32(pdVar15 + 4)
                                    pdVar12 = _i32(pdVar11 + 4)
                                    dot_dst_array.set(pdVar15 + 0x786,
                                                    dot_src_array.get(
                                                        pdVar9 - 0x390))
                                    dVar2 = dot_weight_array.get(pdVar11)
                                    dVar3 = dot_src_array.get(pdVar9 + 1)
                                    dot_dst_array.set(pdVar15 + 1, dVar3)
                                    dot_dst_array.set(pdVar15 + 0x787,
                                                    dot_src_array.get(
                                                        pdVar9 - 0x38f))
                                    dVar4 = dot_weight_array.get(pdVar11 + 1)
                                    dVar5 = dot_src_array.get(pdVar9 + 2)
                                    dot_dst_array.set(pdVar15 + 2, dVar5)
                                    dot_dst_array.set(pdVar15 + 0x788,
                                                    dot_src_array.get(
                                                        pdVar9 - 0x38e))
                                    dVar6 = dot_weight_array.get(pdVar11 + 2)
                                    in_ST1 = dot_src_array.get(pdVar9 + 3)
                                    dot_dst_array.set(pdVar15 + 3, in_ST1)
                                    dot_dst_array.set(pdVar15 + 0x789,
                                                    dot_src_array.get(
                                                        pdVar9 - 0x38d))
                                    in_ST0 = (in_ST1
                                              * dot_weight_array.get(pdVar11 + 3)
                                              + dVar5 * dVar6
                                              + dVar3 * dVar4
                                              + dVar1 * dVar2 + in_ST0)
                                    pdVar9 = pdVar10
                                    pdVar11 = pdVar12
                                    pdVar15 = pdVar16
                            while 0 < iVar13:
                                in_ST1 = dot_src_array.get(pdVar10)
                                iVar13 = _i32(iVar13 - 1)
                                dot_dst_array.set(pdVar16,
                                                dot_src_array.get(pdVar10))
                                dot_dst_array.set(pdVar16 + 0x786,
                                                dot_src_array.get(
                                                    pdVar10 - 0x390))
                                in_ST0 = (in_ST1
                                          * dot_weight_array.get(pdVar12)
                                          + in_ST0)
                                pdVar10 = _i32(pdVar10 + 1)
                                pdVar12 = _i32(pdVar12 + 1)
                                pdVar16 = _i32(pdVar16 + 1)
                        row_carry_array.set(lc2, in_ST0)
                        lc2 = _i32(lc2 + 1)
                        local_28 = _i32(local_28 - 1)
                        iVar7 = _i32(iVar7 + 0x40)
                        if not (0 < local_28):
                            break
            else:
                # ---- scale block (0x4156a0+) ----
                panel_state_values.set(
                    local_24,
                    panel_state_values.get(local_24)
                    / (freestream_magnitude.value * row_scale_factors.get(local_14)))
                iVar7 = element_records.get(local_1c - 3)
                in_ST0 = (
                    (panel_state_values.get(local_24 - 0xf)
                     * panel_state_values.get(local_24 - 0xc)
                     * panel_state_values.get(local_24 - 0xc))
                    / (flow_reference_length.value * freestream_magnitude.value
                       * freestream_magnitude.value) - _ONE
                ) * row_scale_factors.get(local_14 - 3)
                panel_state_values.set(
                    local_24 + 3,
                    ((panel_state_values.get(local_24 + 3)
                      / (freestream_magnitude.value * geom_scale_constant.value
                         * freestream_magnitude.value))
                     + in_ST0) / state_scale_divisor.value)
                if iVar7 != 0:
                    pass  # native: goto LAB_004155fc (dot-product block)
                    # The goto re-enters the block above; modelled by
                    # falling into the same code — see _lab_004155fc below.
                    _lab_004155fc(local_1c, local_18, local_20)
            local_18 = _i32(local_18 + 0x130)
            local_14 = _i32(local_14 + 1)
            local_1c = _i32(local_1c + 1)
            local_20 = _i32(local_20 + 0x980)
            local_24 = _i32(local_24 + 1)
            local_10 = _i32(local_10 - 1)
            if not (0 < local_10):
                break

    # ---- 0x415798+: final normalisation ----
    if _EPS4 < abs(local_c):
        correction_residual_total.value = correction_residual_total.value / local_c
    return


def _lab_004155fc(local_1c, local_18, local_20):
    """The LAB_004155fc dot-product block, factored so the scale-block
    goto (pseudo line 201) can re-enter it. Body is the literal
    transcription of pseudo lines 126-189."""
    local_28 = element_records.get(local_1c)
    if 0 < local_28:
        iVar8 = _i32(element_records.get(local_1c + 6) - 1)
        lc2 = (local_18 + 0xd7f860) // 8
        local_34 = 1 if iVar8 < 4 else 0
        iVar7 = local_20
        while True:
            in_ST0 = _init_double()
            if 0 < iVar8:
                pdVar10 = (iVar7 + 0x4b0ca8) // 8
                pdVar12 = (iVar7 + 0x2603d50) // 8
                iVar13 = iVar8
                pdVar16 = (iVar7 + 0xd7f3a0) // 8
                if local_34 == 0:
                    pdVar9 = pdVar10
                    pdVar11 = pdVar12
                    pdVar15 = pdVar16
                    while 3 < iVar13:
                        dVar1 = dot_src_array.get(pdVar9)
                        iVar13 = _i32(iVar13 - 4)
                        pdVar10 = _i32(pdVar9 + 4)
                        dot_dst_array.set(pdVar15, dVar1)
                        pdVar16 = _i32(pdVar15 + 4)
                        pdVar12 = _i32(pdVar11 + 4)
                        dot_dst_array.set(pdVar15 + 0x786,
                                        dot_src_array.get(pdVar9 - 0x390))
                        dVar2 = dot_weight_array.get(pdVar11)
                        dVar3 = dot_src_array.get(pdVar9 + 1)
                        dot_dst_array.set(pdVar15 + 1, dVar3)
                        dot_dst_array.set(pdVar15 + 0x787,
                                        dot_src_array.get(pdVar9 - 0x38f))
                        dVar4 = dot_weight_array.get(pdVar11 + 1)
                        dVar5 = dot_src_array.get(pdVar9 + 2)
                        dot_dst_array.set(pdVar15 + 2, dVar5)
                        dot_dst_array.set(pdVar15 + 0x788,
                                        dot_src_array.get(pdVar9 - 0x38e))
                        dVar6 = dot_weight_array.get(pdVar11 + 2)
                        in_ST1 = dot_src_array.get(pdVar9 + 3)
                        dot_dst_array.set(pdVar15 + 3, in_ST1)
                        dot_dst_array.set(pdVar15 + 0x789,
                                        dot_src_array.get(pdVar9 - 0x38d))
                        in_ST0 = (in_ST1
                                  * dot_weight_array.get(pdVar11 + 3)
                                  + dVar5 * dVar6
                                  + dVar3 * dVar4
                                  + dVar1 * dVar2 + in_ST0)
                        pdVar9 = pdVar10
                        pdVar11 = pdVar12
                        pdVar15 = pdVar16
                while 0 < iVar13:
                    in_ST1 = dot_src_array.get(pdVar10)
                    iVar13 = _i32(iVar13 - 1)
                    dot_dst_array.set(pdVar16, dot_src_array.get(pdVar10))
                    dot_dst_array.set(pdVar16 + 0x786,
                                    dot_src_array.get(pdVar10 - 0x390))
                    in_ST0 = (in_ST1
                              * dot_weight_array.get(pdVar12) + in_ST0)
                    pdVar10 = _i32(pdVar10 + 1)
                    pdVar12 = _i32(pdVar12 + 1)
                    pdVar16 = _i32(pdVar16 + 1)
            row_carry_array.set(lc2, in_ST0)
            lc2 = _i32(lc2 + 1)
            local_28 = _i32(local_28 - 1)
            iVar7 = _i32(iVar7 + 0x40)
            if not (0 < local_28):
                break


# Native-name alias (registry keeps FUN_004152ea canonical for address lookups).
FUN_004152ea = zero_mach_correction_pass
