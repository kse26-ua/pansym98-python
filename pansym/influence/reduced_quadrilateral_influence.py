"""reduced_quadrilateral_influence (FUN_00412b5e) — readable translation of Pansym98.exe code at 0x412b5e.

Native address range: 0x412b5e .. 0x4137c3 (exclusive end), 3173 addresses,
37 basic blocks (Ghidra 12.2, body range 0x412b5e-0x4137c3).
Native signature:  void FUN_00412b5e(void)   [no arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x10c; PUSH EBX/ESI/EDI;
                   double spills EBP-0x8 .. EBP-0x88 (named per Ghidra at
                   first use). Epilogue via the mid-function return paths.
Globals touched:   eval_point_c @ 0x24e2d50 / eval_point_b @ 0x24e2d48
                   (doubles, read AND written), eval_point_a @ 0x24e2d40,
                   quad_corners[0..11] @ 0x24e2ce0..0x24e2d38 (four corner
                   coordinate groups of three components each; element k sits
                   at 0x24e2ce0 + 8k), mirror_config_b / mirror_config_a @
                   0x24e2dec / 0x24e2de8, sign_flip_flag @ 0x24e2de4,
                   scratch_init_flag @ 0x24e2de0, center_correction_count @
                   0x24e2df0 (int32 control), influence_acc_x @ 0x24e2db8 /
                   influence_acc_y @ 0x24e2dc0 / influence_acc_z @ 0x24e2dc8
                   (double results, accumulated), mirror_plane_offset @
                   0x2673538, mirror_pass_selector_a / mirror_pass_selector_b
                   @ 0x26c5dc0 / 0x26c5dc4 (int32 flags),
                   quad_scratch[0..19] @ 0x48ef88..0x48f020 (derived quad
                   constants, initialised once when scratch_init_flag < 2;
                   element k at 0x48ef88 + 8k), scratch_init_flag then set
                   to 2;
                   constants geom_scale_constant @ 0x47a758,
                   _DAT_0047a7c8 (0.25 @ 0x47a7c8, verified),
                   _DAT_0047a7c0 (0.1591549 @ 0x47a7c0, verified),
                   _DAT_0047a7b0 (0.0397887 @ 0x47a7b0, verified),
                   _DAT_0047a6a8 (1.0, verified), _DAT_0047a6b0 (2.0,
                   verified), _DAT_0047a730 (0.0, verified).
Calls:             FUN_0044c058 (0x44c058) — x87-stack sole argument.
Callers:           0x406af4 (apply_gunpack_transform), 0x416e41
                   (influence_engine) (from index.json).

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 modelling: float10 (80-bit) values/ops modelled as Python floats
  (binary64); 80-bit vs binary64 last-ulp differences possible (global note).
- FUN_0044c058 call arguments: the pseudo leaves them implicit in ST0; the
  asm memory chains show every call consumes a 3-term sum of squares
  (FUN_00412b5e.asm.txt lines 88-99, 193-208, 220-233, 245-258, 400-461).
  The FIRST call's argument is exactly the value just stored into
  quad_scratch[3] (3 squares, asm lines 88-99) — passed explicitly. All
  other calls pass the matching dVar triple squares as shown by the Ghidra
  ffree materialisations plus the third square term visible only in the asm
  (each materialisation shows two terms; the asm adds the third).
- The iVar30 doubling loop (pseudo lines 107-110): fVar33 is the C cast
  (double)(int)(0x100 / (longlong)(iVar30*iVar30)) — x86 IDIV integer
  division (asm lines 157-162: MOV 0x100; IMUL; CDQ; IDIV) before FILD;
  the break condition "fVar33 < fVar32 != (fVar33 == fVar32)" decodes
  (FCOMP/FNSTSW/AND AH,0x41/JNP, asm lines 163-167) to an ordered
  less-than-or-equal test — translated literally as printed.
- The four-pass symmetry structure (bVar24/bVar19/bVar20/bVar11 with the
  bVar25..bVar27 latched flags and the eval_point_c/eval_point_b
  sign/mirror updates) matches the asm flag tests at the tail; translated
  literally including the conditional return.
- quad_corners / quad_scratch are indexed so that index k is the native
  element at base + 8k; each use keeps the raw DAT name in a comment.


Moved from the flat ``port_sync/FUN_00412b5e.py`` to
``pansym/influence/reduced_quadrilateral_influence.py`` (deep-refactor step 24,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00412b5e.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import sqrt_wait_stub as x87_sqrt  # native 0x44c058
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
# Globals at their native addresses (constants verified from binary bytes).
eval_point_c = _SF64(0x24E2D50)       # @ 0x24e2d50 (in/out) (arena-backed: shared native cell)
eval_point_b = _SF64(0x24E2D48)       # @ 0x24e2d48 (in/out) (arena-backed: shared native cell)
eval_point_a = _SF64(0x24E2D40)       # @ 0x24e2d40 (arena-backed: shared native cell)

# Quad corner coordinates, element k at 0x24e2ce0 + 8k:
#   [0..3]  = 0x24e2ce0..  corner group 0 (raw DAT_024e2ce0/ce8/cf0/cf8)
#   [4..7]  = 0x24e2d00..  corner group 1 (raw DAT_024e2d00/08/10/18)
#   [8..11] = 0x24e2d20..  corner group 2 (raw DAT_024e2d20/28/30/38)
quad_corners = [_F64() for _ in range(12)]

scratch_init_flag = _SI32(0x24E2DE0)          # @ 0x24e2de0 (arena-backed: shared native cell)
sign_flip_flag = _SI32(0x24E2DE4)             # @ 0x24e2de4 (arena-backed: shared native cell)
mirror_config_a = _SI32(0x24E2DE8)            # @ 0x24e2de8 (arena-backed: shared native cell)
mirror_config_b = _SI32(0x24E2DEC)            # @ 0x24e2dec (arena-backed: shared native cell)
center_correction_count = _SI32(0x24E2DF0)    # @ 0x24e2df0 (arena-backed: shared native cell)
influence_acc_x = _SF64(0x24E2DB8)            # @ 0x24e2db8 result accumulator (arena-backed: shared native cell)
influence_acc_y = _SF64(0x24E2DC0)            # @ 0x24e2dc0 (arena-backed: shared native cell)
influence_acc_z = _SF64(0x24E2DC8)            # @ 0x24e2dc8 (arena-backed: shared native cell)
mirror_plane_offset = _SF64(0x2673538)        # @ 0x2673538 (arena-backed: shared native cell)
mirror_pass_selector_a = _SI32(0x26C5DC0)     # @ 0x26c5dc0 (arena-backed: shared 0x26c5d block)
mirror_pass_selector_b = _SI32(0x26C5DC4)     # @ 0x26c5dc4 (arena-backed: shared 0x26c5d block)

# Derived quad constants, element k at 0x48ef88 + 8k (raw names in
# comments; set up once by the scratch_init_flag < 2 block):
#   [0] 0x48ef88 = edge2_len * _INV8PI                    (DAT_0048ef88)
#   [1] 0x48ef90 = edge2_len * _INV2PI                    (DAT_0048ef90)
#   [2] 0x48ef98 = x87_sqrt(edge2_ssq)  "edge2_len"       (DAT_0048ef98)
#   [3] 0x48efa0 = c2^2 + a2^2 + b2^2   "edge2_ssq"       (DAT_0048efa0)
#   [4] 0x48efa8 = c3^2 + a3^2 + b3^2   "edge3_ssq"       (DAT_0048efa8)
#   [5] 0x48efb0 = mean(corner group 1) "center_1"        (DAT_0048efb0)
#   [6] 0x48efb8 = mean(corner group 2) "center_2"        (DAT_0048efb8)
#   [7] 0x48efc0 = mean(corner group 0) "center_0"        (DAT_0048efc0)
#   [8] 0x48efc8 = edge_c2 + edge_c3      "c_sum"         (DAT_0048efc8)
#   [9] 0x48efd0 = edge_b2 + edge_b3      "b_sum"         (DAT_0048efd0)
#  [10] 0x48efd8 = edge_a2 + edge_a3      "a_sum"         (DAT_0048efd8)
#  [11] 0x48efe0 = corner_c3 - corner_c1  "edge_c3"      (DAT_0048efe0)
#  [12] 0x48efe8 = corner_b3 - corner_b1  "edge_b3"      (DAT_0048efe8)
#  [13] 0x48eff0 = corner_a3 - corner_a1  "edge_a3"      (DAT_0048eff0)
#  [14] 0x48eff8 = corner_c0 - corner_c2  "edge_c2"      (DAT_0048eff8)
#  [15] 0x48f000 = corner_b0 - corner_b2  "edge_b2"      (DAT_0048f000)
#  [16] 0x48f008 = corner_a0 - corner_a2  "edge_a2"      (DAT_0048f008)
#  [17] 0x48f010 = corner_c3 - corner_c2  "edge_c1"      (DAT_0048f010)
#  [18] 0x48f018 = corner_b3 - corner_b2  "edge_b1"      (DAT_0048f018)
#  [19] 0x48f020 = corner_a3 - corner_a2  "edge_a1"      (DAT_0048f020)
quad_scratch = [_F64() for _ in range(20)]

geom_scale_constant = _F64()    # @ 0x47a758

_QUARTER = 0.25            # _DAT_0047a7c8 (verified)
_INV2PI = 0.1591549        # _DAT_0047a7c0 (verified)
_INV8PI = 0.0397887        # _DAT_0047a7b0 (verified)
_ONE = 1.0                 # _DAT_0047a6a8 (verified)
_TWO = 2.0                 # _DAT_0047a6b0 (verified)
_ZERO = 0.0                # _DAT_0047a730 (verified)


def reduced_quadrilateral_influence() -> None:
    """Mirror of 0x412b5e..0x4137c0 (void(void))."""
    qc = quad_corners        # local aliases (no behaviour change)
    qs = quad_scratch
    # ---- 0x412b6c+: save mirror-state copies ----
    dVar29 = eval_point_c.value
    dVar28 = eval_point_b.value
    # ---- one-time scratch initialisation (0x412b83+, iff scratch_init_flag < 2)
    if scratch_init_flag.value < 2:
        qs[19].value = qc[3].value - qc[2].value     # DAT_0048f020
        qs[18].value = qc[11].value - qc[10].value   # DAT_0048f018
        qs[17].value = qc[7].value - qc[6].value     # DAT_0048f010
        qs[16].value = qc[0].value - qc[2].value     # DAT_0048f008
        qs[15].value = qc[8].value - qc[10].value    # DAT_0048f000
        qs[14].value = qc[4].value - qc[6].value     # DAT_0048eff8
        qs[13].value = qc[3].value - qc[1].value     # DAT_0048eff0
        qs[12].value = qc[11].value - qc[9].value    # DAT_0048efe8
        qs[11].value = qc[7].value - qc[5].value     # DAT_0048efe0
        qs[10].value = qs[16].value + qs[13].value   # DAT_0048efd8
        qs[9].value = qs[15].value + qs[12].value    # DAT_0048efd0
        qs[8].value = qs[14].value + qs[11].value    # DAT_0048efc8
        qs[7].value = (qc[0].value + qc[1].value
                       + qc[2].value + qc[3].value) \
            * _QUARTER                                  # DAT_0048efc0
        qs[6].value = (qc[8].value + qc[9].value
                       + qc[10].value + qc[11].value) \
            * _QUARTER                                  # DAT_0048efb8
        qs[5].value = (qc[4].value + qc[5].value
                       + qc[6].value + qc[7].value) \
            * _QUARTER                                  # DAT_0048efb0
        qs[4].value = (qs[11].value * qs[11].value
                       + qs[13].value * qs[13].value
                       + qs[12].value * qs[12].value)   # DAT_0048efa8
        fVar38 = (qs[16].value * qs[16].value
                  + qs[15].value * qs[15].value)
        qs[3].value = qs[14].value * qs[14].value + fVar38  # DAT_0048efa0
        # c058 argument = the value just stored into qs[3] (3-square
        # sum; FUN_00412b5e.asm.txt lines 88-99) — passed explicitly.
        fVar38 = x87_sqrt(qs[3].value)
        qs[2].value = fVar38                             # DAT_0048ef98
        scratch_init_flag.value = 2
        qs[1].value = fVar38 * _INV2PI                   # DAT_0048ef90
        qs[0].value = qs[2].value * _INV8PI              # DAT_0048ef88
    bVar31 = mirror_config_b.value == mirror_config_a.value
    bVar11 = False
    dVar12 = eval_point_a.value - qs[7].value
    bVar24 = True
    bVar19 = False
    bVar20 = False
    bVar25 = False
    bVar26 = False
    bVar27 = False
    while True:  # outer pass loop (0x412e2d+)
        iVar30 = 2
        dVar5 = eval_point_a.value - qc[3].value
        dVar6 = eval_point_c.value - qc[11].value
        dVar7 = eval_point_b.value - qc[7].value
        fVar38 = eval_point_b.value - qs[5].value
        fVar32 = ((fVar38 * fVar38
                   + (eval_point_c.value - qs[6].value)
                   * (eval_point_c.value - qs[6].value)
                   + dVar12 * dVar12) / qs[3].value)
        # ---- iVar30 doubling loop (0x412e59+) ----
        while True:
            fVar33 = float(int(0x100 // (iVar30 * iVar30)))   # IDIV
            if (not (fVar33 != fVar33) and not (fVar32 != fVar32)
                    and (fVar33 < fVar32) != (fVar33 == fVar32)):
                break
            iVar30 = _i32(iVar30 * 2)
            if not (iVar30 < 0x20):
                break
        dVar13 = geom_scale_constant.value / float(iVar30)
        dVar14 = qs[1].value * dVar13
        dVar4 = (eval_point_a.value - qc[2].value) \
            - dVar13 * qs[16].value
        dVar1 = ((eval_point_c.value - qc[10].value)
                 - dVar13 * qs[15].value)
        dVar2 = ((eval_point_b.value - qc[6].value)
                 - dVar13 * qs[14].value)
        fVar34 = x87_sqrt(dVar4 * dVar4 + dVar1 * dVar1
                          + dVar2 * dVar2)
        fVar38 = _ONE
        dVar5 = dVar13 * qs[13].value + dVar5
        dVar6 = dVar13 * qs[12].value + dVar6
        dVar7 = dVar13 * qs[11].value + dVar7
        fVar35 = x87_sqrt(dVar5 * dVar5 + dVar6 * dVar6
                          + dVar7 * dVar7)
        fVar32 = _ONE
        dVar8 = qs[19].value - dVar13 * qs[10].value
        dVar9 = qs[18].value - dVar13 * qs[9].value
        dVar10 = qs[17].value - dVar13 * qs[8].value
        fVar36 = x87_sqrt(dVar8 * dVar8 + dVar9 * dVar9
                          + dVar10 * dVar10)
        fVar37 = ((fVar32 / fVar35) - (fVar38 / fVar34)) / fVar36
        fVar33 = dVar8 * fVar37
        dVar3 = dVar9 * dVar2 - dVar10 * dVar1
        in_ST5 = dVar10 * dVar4 - dVar8 * dVar2
        in_ST6 = dVar8 * dVar1 - dVar9 * dVar4
        fVar39 = (dVar10 * dVar2 + dVar8 * dVar4 + dVar9 * dVar1)
        fVar32 = ((dVar10 * dVar7 + dVar8 * dVar5 + dVar9 * dVar6)
                  * (fVar32 / fVar35))
        fVar36 = (((fVar38 / fVar34) * fVar39 - fVar32)
                  / (in_ST6 * in_ST6 + dVar3 * dVar3
                     + in_ST5 * in_ST5)) / fVar36
        fVar34 = (in_ST5 * dVar10 - in_ST6 * dVar9) * fVar36 + fVar33
        fVar35 = ((in_ST6 * dVar8 - dVar3 * dVar10) * fVar36
                  + (dVar9 * fVar37))
        fVar38 = in_ST5 * dVar8
        fVar37 = ((dVar3 * dVar9 - fVar38) * fVar36 + (dVar10 * fVar37))
        # ---- doubled step + column updates (0x412f7f+) ----
        dVar13 = dVar13 + dVar13
        dVar3 = dVar13 * qs[16].value
        dVar15 = dVar13 * qs[15].value
        dVar16 = dVar13 * qs[14].value
        dVar17 = dVar13 * qs[13].value
        dVar18 = dVar13 * qs[12].value
        dVar13 = dVar13 * qs[11].value
        # ---- inner marching loop (0x412fb3+) ----
        while True:
            iVar30 = _i32(iVar30 - 1)
            dVar23 = fVar37
            dVar22 = fVar35
            dVar21 = fVar34
            if iVar30 < 1:
                break
            dVar4 = dVar4 - dVar3
            dVar1 = dVar1 - dVar15
            dVar2 = dVar2 - dVar16
            fVar36 = x87_sqrt(dVar4 * dVar4 + dVar1 * dVar1
                              + dVar2 * dVar2)
            fVar32 = _ONE
            dVar5 = dVar5 + dVar17
            dVar6 = dVar6 + dVar18
            dVar7 = dVar7 + dVar13
            fVar34 = x87_sqrt(dVar5 * dVar5 + dVar6 * dVar6
                              + dVar7 * dVar7)
            fVar39 = _ONE
            dVar8 = dVar8 + (-dVar3 - dVar17)
            dVar9 = dVar9 + (-dVar15 - dVar18)
            dVar10 = dVar10 + (-dVar16 - dVar13)
            fVar37 = x87_sqrt(dVar8 * dVar8 + dVar9 * dVar9
                              + dVar10 * dVar10)
            fVar38 = dVar9 * dVar2 - dVar10 * dVar1
            fVar33 = dVar10 * dVar4 - dVar8 * dVar2
            fVar35 = dVar8 * dVar1 - dVar9 * dVar4
            in_ST6 = ((dVar10 * dVar7 + dVar8 * dVar5 + dVar9 * dVar6)
                      * (fVar39 / fVar34))
            in_ST5 = ((fVar39 / fVar34) - (fVar32 / fVar36)) / fVar37
            fVar37 = (((fVar32 / fVar36)
                       * (dVar10 * dVar2 + dVar8 * dVar4 + dVar9 * dVar1)
                       - in_ST6)
                      / (fVar35 * fVar35 + fVar38 * fVar38
                         + fVar33 * fVar33)) / fVar37
            fVar34 = (dVar8 * in_ST5
                      + (fVar33 * dVar10 - fVar35 * dVar9) * fVar37
                      + dVar21)
            fVar32 = fVar38 * dVar10
            fVar39 = ((fVar35 * dVar8 - fVar32) * fVar37 + dVar22)
            fVar35 = dVar9 * in_ST5 + fVar39
            fVar33 = dVar8 * fVar33
            fVar36 = ((fVar38 * dVar9 - fVar33) * fVar37 + dVar23)
            fVar37 = dVar10 * in_ST5 + fVar36
        # ---- pass accumulation with sign selection (0x4132bb+) ----
        if bVar24:
            influence_acc_x.value = dVar21 * dVar14
            influence_acc_y.value = dVar22 * dVar14
            influence_acc_z.value = dVar23 * dVar14
        elif bVar19:
            influence_acc_x.value = dVar21 * dVar14 + influence_acc_x.value
            influence_acc_y.value = influence_acc_y.value - dVar22 * dVar14
            influence_acc_z.value = dVar23 * dVar14 + influence_acc_z.value
        else:
            if bVar20:
                influence_acc_y.value = dVar22 * dVar14 + influence_acc_y.value
                influence_acc_x.value = dVar21 * dVar14 + influence_acc_x.value
                influence_acc_z.value = influence_acc_z.value - dVar23 * dVar14
            elif bVar11:
                influence_acc_y.value = influence_acc_y.value - dVar22 * dVar14
                influence_acc_x.value = dVar21 * dVar14 + influence_acc_x.value
                influence_acc_z.value = influence_acc_z.value - dVar23 * dVar14
            # else: goto LAB_0041350d — all three updates skipped
        # LAB_0041350d: centre-correction term on the first pass
        if bVar24 & bVar31:
            center_correction_count.value = _i32(center_correction_count.value + 1)
            dVar5 = (((qc[2].value + qc[3].value)
                      - qc[0].value) - qc[1].value) \
                * geom_scale_constant.value
            dVar6 = (((qc[1].value + qc[3].value)
                      - qc[0].value) - qc[2].value) \
                * geom_scale_constant.value
            dVar7 = (((qc[10].value + qc[11].value)
                      - qc[8].value) - qc[9].value) \
                * geom_scale_constant.value
            dVar1 = (((qc[9].value + qc[11].value)
                      - qc[8].value) - qc[10].value) \
                * geom_scale_constant.value
            dVar2 = (((qc[6].value + qc[7].value)
                      - qc[4].value) - qc[5].value) \
                * geom_scale_constant.value
            dVar3 = (((qc[5].value + qc[7].value)
                      - qc[4].value) - qc[6].value) \
                * geom_scale_constant.value
            fVar36 = x87_sqrt(dVar6 * dVar6 + dVar1 * dVar1
                              + dVar3 * dVar3)
            fVar38 = dVar7 * dVar3 - dVar2 * dVar1
            fVar33 = dVar2 * dVar6 - dVar5 * dVar3
            fVar39 = dVar5 * dVar1 - dVar7 * dVar6
            fVar32 = fVar39 * fVar39 + fVar38 * fVar38 + fVar33 * fVar33
            fVar36 = ((qs[2].value * geom_scale_constant.value * fVar36)
                      / fVar32)
            if sign_flip_flag.value == 1:
                fVar36 = -fVar36
            influence_acc_x.value = fVar38 * fVar36 + influence_acc_x.value
            influence_acc_y.value = fVar33 * fVar36 + influence_acc_y.value
            influence_acc_z.value = fVar39 * fVar36 + influence_acc_z.value
        # ---- pass control (0x41343e+) ----
        if bVar25 or mirror_pass_selector_a.value < 1:
            if bVar26 or mirror_pass_selector_b.value == 0:
                if (mirror_pass_selector_b.value == 0 or bVar27
                        or mirror_pass_selector_a.value < 1):
                    return
                bVar24 = False
                bVar11 = True
                eval_point_c.value = -dVar29
                bVar19 = False
                bVar20 = False
                bVar27 = True
            else:
                bVar11 = False
                bVar24 = False
                bVar19 = False
                bVar20 = True
                eval_point_b.value = mirror_plane_offset.value * _TWO - dVar28
                bVar26 = True
                eval_point_c.value = dVar29
        else:
            bVar24 = False
            bVar11 = False
            bVar19 = True
            bVar25 = True
            bVar20 = False
            eval_point_c.value = -dVar29


# Native-name alias (registry keeps FUN_00412b5e canonical for address lookups).
FUN_00412b5e = reduced_quadrilateral_influence
