"""influence_farfield_tail (FUN_0041a2c5) — readable translation of Pansym98.exe code at 0x41a2c5.

Native address range: 0x41a2c5 .. 0x41a821 (exclusive end), 1372 addresses,
33 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0041a2c5(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5,
                   double *param_6)   [stdcall; asm RET 0x18 —
                   callee cleans 6 stack args]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x84; PUSH EBX/ESI/EDI
                   locals (Ghidra names): local_4c @ EBP-0x48, local_44 @
                   EBP-0x40, local_34 @ EBP-0x30, local_2c @ EBP-0x28,
                   local_28 @ EBP-0x24, local_24 @ EBP-0x20, local_20 @
                   EBP-0x1c, local_1c @ EBP-0x18, local_18 @ EBP-0x14,
                   local_14 @ EBP-0x10, local_10 @ EBP-0xc, local_c @ EBP-0x8
Caller:            FUN_0040d299 (0x40d299, compute_influence_a)
Callees:           FUN_0040d1eb (0x40d1eb, cross_product_normal) — no-arg,
                   shared 0xd88e20 block;
                   FUN_0044c058 (0x44c058, sqrt_wait_stub) — sole float10
                   arg in ST0

Semantics: far-field influence tail — for each enabled element record,
walks a double-precision element geometry block, forms the two
cross-product normals of a split quadrilateral via cross_product_normal,
scales the dot/sum-of-squares quotient by a 1/(|n|^2 * const) factor and
accumulates the induced influence into the three output components, with
three mirrored-image passes (mirror in z, mirror in y, mirror in both).

Globals touched (native address in comment; float64 unless noted):
  int32 scalars:
    group_count @ 0x26c5da0        outer loop count (read)
    mirror_pass_selector_a @ 0x26c5dc0  int32 flag (bVar8 break test)
    mirror_pass_selector_b @ 0x26c5dc4  int32 flag (bVar9/bVar10 break test)
  float64 scalars:
    DAT_0047a730 @ 0x47a730        double constant 0.0 (zero halves verified)
    inv_beta_compressibility @ 0x26735c0  double multiplier
    mirror_plane_offset @ 0x2673538       double multiplier
    DAT_0047a6a8 @ 0x47a6a8        double constant (numerator; UNRESOLVED value)
    DAT_0047a728 @ 0x47a728        double constant (UNRESOLVED value)
    DAT_0047a6b0 @ 0x47a6b0        double constant (UNRESOLVED value)
  int32 arrays:
    element_config_records @ 0x2653820  int32 struct array, stride 4
  float64 arrays:
    element_geometry @ 0x25d8310   double array (pdVar15 walk, +1/element)
    scale_table @ 0xd7f858         double array (indexed by record stride)
    row_carry_array @ 0xd7f860           double array (local_28 walk, +1/element)
  shared cells IMPORTED from FUN_0040d1eb (cross_product_normal; the
  write -> call -> read sequences are wired):
    inputs  vec_a_x/vec_a_y/vec_a_z @ 0xd88e20/0xd88e28/0xd88e30,
            vec_b_x/vec_b_y/vec_b_z @ 0xd88e38/0xd88e40/0xd88e48
    outputs cross_x/cross_y/cross_z @ 0xd88e50/0xd88e58/0xd88e60,
            cross_ssq @ 0xd88e70 (sum of squares)

Translation notes:
- param_1..param_6 are _F64-like objects (native `double *`; .value in/out),
  same convention as FUN_0040d299.py.
- Flag registers per the asm: primary_pass = ([EBP-0x4] == 1),
  bVar6 = ([EBP-0x4c] == 1), mirror_y_pass = (ESI == 1),
  mirror_both_pass = (EDI == 1), primary_done/mirror_z_done/mirror_y_done =
  ([EBP-0x50/-0x54/-0x58] == 1). ESI/EDI double as pass flags and as scratch
  in the store paths (harmless: those paths always reset the flags or break
  before the flags are re-tested).
- Pointer arithmetic in the binary is byte-granular; the array indices below
  are native ELEMENT indices (byte offset / 8) with index 0 = the native
  base address (same convention as FUN_0040d299.py). iVar7 (byte offset into
  the 0x25d8310 block) is always a multiple of 8 (0x2d20 = 8*1444,
  0x130 = 8*38).
- DISCREPANCY class 1 (assembly used; same pattern as FUN_004157a7.py): at
  the two sqrt_wait_stub sites Ghidra's `ffree(<expr>)` argument rendering
  drops one squared term. Simulating the compiler's FLD/FMUL/FSTP-ST1 idiom
  on a depth-1 stack (FSTP ST1 stores ST0 into the empty physical slot and
  the pop brings it back as ST0) gives a THREE-square argument both times:
    first call  (asm ~0x41a500 block): e20^2 + e28^2 + e30^2
    second call (asm ~0x41a540 block): e38^2 + e40^2 + e48^2
- DISCREPANCY class 2 (assembly used): pseudo line ~113 renders the second
  division as (dVar13*e48 + dVar11*e38 + dVar12*e40) / fVar17, but the asm
  idiom is FDIVRP (ST1 = ST1/ST0) with ST1 = fVar17, i.e. the native
  quotient is fVar17 / (sum). The first division is an ordinary FDIV mem
  (sum / fVar16). in_ST0 below follows the assembly:
      in_ST0 = (sum1/fVar16 - fVar17/sum2) * dVar4
- x87 float10 (80-bit) modelled as Python float (binary64); products and
  sums round one ulp earlier than the binary (global ROUNDING note, same as
  FUN_0040d1eb.py).


Moved from the flat ``port_sync/FUN_0041a2c5.py`` to
``pansym/influence/influence_farfield_tail.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0041a2c5.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.influence.cross_product_normal import cross_product_normal  # native 0x40d1eb
from pansym.influence.cross_product_normal import (  # noqa: F401  (shared cells, state wired)
    vec_a_x as _vec_a_x,
    vec_a_y as _vec_a_y,
    vec_a_z as _vec_a_z,
    vec_b_x as _vec_b_x,
    vec_b_y as _vec_b_y,
    vec_b_z as _vec_b_z,
    cross_x as _cross_x,
    cross_y as _cross_y,
    cross_z as _cross_z,
    cross_ssq as _cross_ssq,
)
from pansym.native.crtmath import sqrt_wait_stub  # native 0x44c058
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One int32 global slot (dword)."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One double global slot (qword / double ptr)."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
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

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def get(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def set(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def get(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


# Globals at their native addresses.
DAT_0047a730 = _F64(0.0)   # @ 0x47a730  double constant 0.0 (FLD @ 0x41a2d5)
group_count = _SI32(0x26C5DA0)       # @ 0x26c5da0  outer loop count (arena-backed: shared 0x26c5d block)
mirror_pass_selector_a = _SI32(0x26C5DC0)  # @ 0x26c5dc0  flag (primary_done break test) (arena-backed: shared 0x26c5d block)
mirror_pass_selector_b = _SI32(0x26C5DC4)  # @ 0x26c5dc4  flag (mirror_*_done break test) (arena-backed: shared 0x26c5d block)
inv_beta_compressibility = _SF64(0x26735C0)  # @ 0x26735c0  double multiplier (arena-backed: shared native cell)
mirror_plane_offset = _SF64(0x2673538)  # @ 0x2673538  double multiplier (arena-backed: shared native cell)
DAT_0047a6a8 = _F64()      # @ 0x47a6a8  double constant (numerator; UNRESOLVED)
DAT_0047a728 = _F64()      # @ 0x47a728  double constant (UNRESOLVED)
DAT_0047a6b0 = _F64()      # @ 0x47a6b0  double constant (UNRESOLVED)
element_config_records = _SI32Arr(0x2653820)  # @ 0x2653820 (arena-backed: shared native array)
element_geometry = _SF64Arr(0x25D8310)  # @ 0x25d8310 double array (walk) (arena-backed: shared native array)
scale_table = _SF64Arr(0xD7F858)   # @ 0xd7f858 double array (arena-backed: shared native array)
row_carry_array = _SF64Arr(0xD7F860)       # @ 0xd7f860 double array (local_28 walk) (arena-backed: shared native array)


def influence_farfield_tail(param_1: _F64, param_2: _F64, param_3: _F64,
                            param_4: _F64, param_5: _F64,
                            param_6: _F64) -> None:
    """Mirror of 0x41a2c5..0x41a820.

    param_1/2/3: _F64 inputs (native `double *`).
    param_4/5/6: _F64 accumulators (native `double *`, in/out).
    Returns: None (void).
    """
    # 0x41a2d5-0x41a2e9: FLD [0x47a730]; MOV EDI,[EBP+0x14]; MOV EBX,
    #                   [EBP+0x18]; MOV ESI,[EBP+0x1c]; FSTP [EDI]
    param_4.value = DAT_0047a730.value
    # 0x41a2dc: MOV ECX,[0x26c5da0]; MOV [EBP-0x8],ECX
    iVar7 = group_count.value
    local_c = group_count.value
    # 0x41a2e4-0x41a2f2: FLD [0x47a730]; FSTP [EBX]; FLD [0x47a730];
    #                   FSTP [ESI]   (JLE 0x41a814 skips the loops)
    param_5.value = DAT_0047a730.value
    param_6.value = DAT_0047a730.value
    if 0 < iVar7:
        # 0x41a2fe-0x41a30e: EDX = &element_config_records; [EBP-0xc]=EDX;
        #                   [EBP-0x10]=0x2d20; [EBP-0x14]=0x130
        local_10 = 0                # element index into element_config_records
        local_14 = 0x2D20           # byte offset (stride 0x2d20 per element)
        local_18 = 0x130            # byte offset (stride 0x130 per element)
        while True:                 # outer loop; JG 0x41a31a head
            # 0x41a31a-0x41a321: CMP dword ptr [local_10],0; JZ 0x41a7e5
            if element_config_records.get(local_10) != 0:
                # 0x41a323-0x41a330: local_1c = local_10[3] ([EBP-0x18]);
                #                   local_20 = 1 ([EBP-0x1c]); JLE skip
                local_1c = element_config_records.get(local_10 + 3)
                local_20 = 1
                if 0 < local_1c:
                    # 0x41a338-0x41a348: local_28 = local_18 + 0xd7f860
                    #                   ([EBP-0x24]); local_2c = 2 ([EBP-0x28])
                    local_28 = local_18 // 8   # ELEMENT index into
                                               # row_carry_array (byte offset
                                               # local_18, multiple of 8)
                    local_2c = 2
                    iVar7 = local_14           # byte offset, multiple of 8
                    while True:                # inner loop; JG 0x41a35d head
                        # 0x41a35d-0x41a364: local_24 = iVar7 + 0x130
                        local_24 = _i32(iVar7 + 0x130)
                        # 0x41a377-0x41a393: if (local_10[0x15] == 1 &&
                        #                   local_20 == local_10[3]) skip body
                        if (element_config_records.get(local_10 + 0x15) != 1
                                or local_20 != element_config_records.get(
                                    local_10 + 3)):
                            # 0x41a395-0x41a3a0: iVar14 = local_2c;
                            #                   if (local_20 == local_10[3])
                            #                   iVar14 = 1
                            iVar14 = local_2c
                            if local_20 == element_config_records.get(
                                    local_10 + 3):
                                iVar14 = 1
                            # 0x41a3a2-0x41a3b2: local_34 = local_10[0xf] - 1
                            local_34 = _i32(
                                element_config_records.get(local_10 + 0xF) - 1)
                            if 0 < local_34:
                                # 0x41a3b4-0x41a3ba: dVar1 = *param_3
                                #                   (FLD [ECX]; FSTP [EBP-0x38])
                                dVar1 = param_3.value
                                # 0x41a3bb: EBX = pdVar15 = 0x25d8310 + iVar7
                                #          (LEA EBX,[EBX+0x25d81e0] with
                                #          EBX = local_24 = iVar7 + 0x130)
                                pd_k = iVar7 // 8   # ELEMENT index into
                                                    # element_geometry
                                while True:  # innermost; JG 0x41a3b4 head
                                    # -- per-iteration flag init --
                                    # 0x41a3bf-0x41a3c5: primary_pass = true
                                    #   ([EBP-0x4] = 1); ESI = 0
                                    #   (mirror_y_pass); EDI = 0
                                    #   (mirror_both_pass)
                                    # 0x41a3c6-0x41a3d2: [EBP-0x4c]=0
                                    #   (mirror_z_pass); [EBP-0x50]=0
                                    #   (primary_done); [EBP-0x54]=0
                                    #   (mirror_z_done); [EBP-0x58]=0
                                    #   (mirror_y_done)
                                    primary_pass = True
                                    mirror_y_pass = False
                                    mirror_both_pass = False
                                    local_44 = param_2.value   # FLD [EBP-0x40]
                                    mirror_z_pass = False
                                    primary_done = False
                                    mirror_z_done = False
                                    mirror_y_done = False
                                    # 0x41a3d6-0x41a3f4: vec_a_x =
                                    #   (*param_1 - element_geometry[pd_k])
                                    #   * inv_beta_compressibility
                                    _vec_a_x.value = (
                                        param_1.value
                                        - element_geometry.get(pd_k)
                                    ) * inv_beta_compressibility.value
                                    local_4c = dVar1           # [EBP-0x48]
                                    while True:        # chain head @ 0x41a408
                                        while True:    # middle loop
                                            while True:  # inner loop
                                                # 0x41a408-0x41a439:
                                                #   vec_a_y = local_44 -
                                                #       geo[pd_k + 0x10ec]
                                                #   vec_a_z = local_4c -
                                                #       geo[pd_k + 0x21d8]
                                                #   vec_b_x = (geo[pd_k+1] -
                                                #       geo[pd_k])
                                                #       * inv_beta_compressibility
                                                #   vec_b_y = geo[pd_k+0x10ed]
                                                #       - geo[pd_k+0x10ec]
                                                #   vec_b_z = geo[pd_k+0x21d9]
                                                #       - geo[pd_k+0x21d8]
                                                _vec_a_y.value = (
                                                    local_44
                                                    - element_geometry.get(
                                                        pd_k + 0x10EC))
                                                _vec_a_z.value = (
                                                    local_4c
                                                    - element_geometry.get(
                                                        pd_k + 0x21D8))
                                                _vec_b_x.value = (
                                                    (element_geometry.get(
                                                        pd_k + 1)
                                                     - element_geometry.get(
                                                         pd_k))
                                                    * inv_beta_compressibility.value)
                                                _vec_b_y.value = (
                                                    element_geometry.get(
                                                        pd_k + 0x10ED)
                                                    - element_geometry.get(
                                                        pd_k + 0x10EC))
                                                _vec_b_z.value = (
                                                    element_geometry.get(
                                                        pd_k + 0x21D9)
                                                    - element_geometry.get(
                                                        pd_k + 0x21D8))
                                                # FFREE ST1; FFREE ST0
                                                # 0x41a43c: CALL 0x40d1eb
                                                cross_product_normal()
                                                # 0x41a441-0x41a463: dVar13/12/11
                                                #   = saved vec_b_z/vec_b_y/
                                                #   vec_b_x
                                                dVar13 = _vec_b_z.value
                                                dVar12 = _vec_b_y.value
                                                dVar11 = _vec_b_x.value
                                                # 0x41a446-0x41a463: FDIVR:
                                                #   dVar4 = 0x47a6a8 /
                                                #       (cross_ssq * 0x47a728)
                                                dVar4 = (DAT_0047a6a8.value
                                                         / (_cross_ssq.value
                                                            * DAT_0047a728.value))
                                                # 0x41a466-0x41a490:
                                                #   vec_b_x/vec_b_y/vec_b_z
                                                #   overwritten for second pass
                                                _vec_b_x.value = (
                                                    (param_1.value
                                                     - element_geometry.get(
                                                         pd_k + 1))
                                                    * inv_beta_compressibility.value)
                                                _vec_b_y.value = (
                                                    local_44
                                                    - element_geometry.get(
                                                        pd_k + 0x10ED))
                                                _vec_b_z.value = (
                                                    local_4c
                                                    - element_geometry.get(
                                                        pd_k + 0x21D9))
                                                # 0x41a493: CALL 0x40d1eb
                                                cross_product_normal()
                                                # 0x41a496-0x41a4bd: first
                                                #   sqrt_wait_stub;
                                                #   DISCREPANCY: pseudo renders
                                                #   two squares, asm idiom
                                                #   yields THREE:
                                                #   vec_a^2 sum (e20^2+e28^2+e30^2).
                                                fVar16 = sqrt_wait_stub(
                                                    _vec_a_x.value * _vec_a_x.value
                                                    + _vec_a_y.value * _vec_a_y.value
                                                    + _vec_a_z.value * _vec_a_z.value)
                                                # 0x41a4c0-0x41a4e7: second
                                                #   sqrt_wait_stub;
                                                #   DISCREPANCY: asm argument
                                                #   is vec_b^2 sum
                                                #   (e38^2+e40^2+e48^2).
                                                fVar17 = sqrt_wait_stub(
                                                    _vec_b_x.value * _vec_b_x.value
                                                    + _vec_b_y.value * _vec_b_y.value
                                                    + _vec_b_z.value * _vec_b_z.value)
                                                # 0x41a4ea-0x41a5b9: in_ST0 =
                                                #   (sum1/fVar16 - fVar17/sum2)
                                                #   * dVar4   (FDIVRP second
                                                #   term — DISCREPANCY class 2)
                                                in_ST0 = (
                                                    (dVar13 * _vec_a_z.value
                                                     + dVar12 * _vec_a_y.value
                                                     + dVar11 * _vec_a_x.value)
                                                    / fVar16
                                                    - fVar17 / (
                                                        dVar13 * _vec_b_z.value
                                                        + dVar11 * _vec_b_x.value
                                                        + dVar12 * _vec_b_y.value)
                                                ) * dVar4
                                                # ---- store dispatch ----
                                                # 0x41a5bc: CMP [EBP-0x4],1;
                                                #           JNZ 0x41a5dc
                                                if primary_pass:
                                                    # 0x41a5be-0x41a5dc:
                                                    #   all three +=
                                                    param_4.value = (
                                                        in_ST0 * _cross_x.value
                                                        + param_4.value)
                                                    param_5.value = (
                                                        in_ST0 * _cross_y.value
                                                        + param_5.value)
                                                    param_6.value = (
                                                        in_ST0 * _cross_z.value
                                                        + param_6.value)
                                                elif mirror_z_pass:
                                                    # 0x41a5dc-0x41a61a:
                                                    #   p4 +=, p5 +=, p6 -=
                                                    param_4.value = (
                                                        in_ST0 * _cross_x.value
                                                        + param_4.value)
                                                    param_5.value = (
                                                        in_ST0 * _cross_y.value
                                                        + param_5.value)
                                                    param_6.value = (
                                                        param_6.value
                                                        - in_ST0 * _cross_z.value)
                                                elif mirror_y_pass:
                                                    # 0x41a61a-0x41a657:
                                                    #   p4 +=, p5 -=, p6 +=
                                                    param_4.value = (
                                                        in_ST0 * _cross_x.value
                                                        + param_4.value)
                                                    param_5.value = (
                                                        param_5.value
                                                        - in_ST0 * _cross_y.value)
                                                    param_6.value = (
                                                        in_ST0 * _cross_z.value
                                                        + param_6.value)
                                                elif mirror_both_pass:
                                                    # 0x41a657-0x41a692:
                                                    #   p4 +=, p5 -=, p6 -=
                                                    param_4.value = (
                                                        in_ST0 * _cross_x.value
                                                        + param_4.value)
                                                    param_5.value = (
                                                        param_5.value
                                                        - in_ST0 * _cross_y.value)
                                                    param_6.value = (
                                                        param_6.value
                                                        - in_ST0 * _cross_z.value)
                                                # 0x41a692-0x41a6d1: if
                                                #   (primary_done ||
                                                #   mirror_pass_selector_a < 1)
                                                #   break
                                                if (primary_done
                                                        or mirror_pass_selector_a.value < 1):
                                                    break
                                                # else: switch to
                                                # mirror_z_pass
                                                # 0x41a6d4-0x41a6f2:
                                                #   [EBP-0x4]=0; ESI=0; FCHS;
                                                #   [EBP-0x4c]=1; EDI=0;
                                                #   local_4c = -dVar1;
                                                #   [EBP-0x50]=1; JMP 0x41a408
                                                primary_pass = False
                                                mirror_y_pass = False
                                                mirror_z_pass = True
                                                mirror_both_pass = False
                                                primary_done = True
                                                local_4c = -dVar1
                                            # 0x41a6d1-0x41a725: if
                                            #   (mirror_pass_selector_b == 0
                                            #   || mirror_z_done) break
                                            if (mirror_pass_selector_b.value == 0
                                                    or mirror_z_done):
                                                break
                                            # else: switch to mirror_y_pass
                                            # 0x41a728-0x41a74f:
                                            #   [EBP-0x4]=0; ESI=1;
                                            #   local_4c = dVar1; [EBP-0x4c]=0;
                                            #   EDI=0; [EBP-0x54]=1;
                                            #   local_44 = mirror_plane_offset*
                                            #            0x47a6b0 - *param_2
                                            primary_pass = False
                                            mirror_y_pass = True
                                            mirror_z_pass = False
                                            mirror_both_pass = False
                                            mirror_z_done = True
                                            local_44 = (mirror_plane_offset.value
                                                        * DAT_0047a6b0.value
                                                        - param_2.value)
                                            local_4c = dVar1
                                        # 0x41a725-0x41a767: if
                                        #   (mirror_pass_selector_b==0 ||
                                        #   mirror_pass_selector_a < 1 ||
                                        #   mirror_y_done) break
                                        if (mirror_pass_selector_b.value == 0
                                                or mirror_pass_selector_a.value < 1
                                                or mirror_y_done):
                                            break
                                        # else: switch to mirror_both_pass
                                        # 0x41a76a-0x41a786: [EBP-0x4]=0;
                                        #   ESI=0; FCHS; [EBP-0x4c]=0; EDI=1;
                                        #   local_4c = -dVar1; [EBP-0x58]=1
                                        primary_pass = False
                                        mirror_y_pass = False
                                        local_4c = -dVar1
                                        mirror_z_pass = False
                                        mirror_both_pass = True
                                        mirror_y_done = True

                                    # 0x41a767-0x41a78e: loop advance
                                    pd_k += 1                    # ADD EBX,8
                                    # FLD [local_28]; FSUB [iVar14*8 +
                                    #   local_18 + 0xd7f858]
                                    in_ST0 = (
                                        row_carry_array.get(local_28)
                                        - scale_table.get(local_18 // 8 + iVar14))
                                    local_34 = _i32(local_34 + -1)
                                    # 0x41a77e-0x41a78e: *param_4/5/6 *= in_ST0
                                    param_4.value = in_ST0 * param_4.value
                                    param_5.value = in_ST0 * param_5.value
                                    param_6.value = in_ST0 * param_6.value
                                    if not (0 < local_34):
                                        break

                            # inner tail 0x41a78e-0x41a7b1
                            local_20 = local_20 + 1
                            local_28 = local_28 + 1
                            local_2c = local_2c + 1
                            local_1c = local_1c + -1
                            iVar7 = local_24
                            if not (0 < local_1c):
                                break

                    # outer tail 0x41a7e5-0x41a80a
                    local_14 = _i32(local_14 + 0x2D20)
                    local_18 = _i32(local_18 + 0x130)
                    local_10 = local_10 + 1
                    local_c = local_c + -1
                    if not (0 < local_c):
                        break

    # 0x41a814-0x41a820: FFREE ST1; FFREE ST0; POP EDI/ESI/EBX; leave; RET 0x18
    return


FUN_0041a2c5 = influence_farfield_tail  # legacy alias used by FUN_0040d299
