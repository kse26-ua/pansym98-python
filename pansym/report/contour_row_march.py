"""contour_row_march (FUN_0042608a) — readable translation of Pansym98.exe
code at 0x42608a.

Native address range: 0x42608a .. 0x4266b6 (exclusive end), 1580 addresses,
36 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042608a(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5,
                   double *param_6, double *param_7, double *param_8,
                   double *param_9, int *param_10, int *param_11)
                   [stdcall, RET 0x2c]
Callers:           0x42558c (contour_band_driver).
Callees:           influence_column_average (0x40598f, plane-fit helper,
                   polished); sqrt_wait_stub (0x44c058, polished);
                   cubic_hermite_eval (0x4266b6, line-solve helper, polished
                   in this batch).
Constants:         double@0x47a9e0 = 1e-5 (tolerance),
                   double@0x47a9d8 = 0.5 (step halver),
                   double@0x47a938 = 0.0.
Semantics:         contour-row worker: plane-fits the direction at the
                   current point (influence_column_average), marches along
                   it in Newton-corrected steps (max 5 inner iterations,
                   tolerance 1e-5), then walks the level array (param_1):
                   exact hits store the march point, bracketing levels get
                   the crossing from cubic_hermite_eval (slopes from the
                   direction ratios), and both stores land in param_2 /
                   param_3 through the crossing-store globals.
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xb4; PUSH EBX/ESI/EDI.
Parameter model (per the slice's Python calling convention):
  param_1/2/3  _F64Arr   level array / output blocks (element cursors).
  param_4      _PairD    x cell of the caller's (int,int) dword pair —
                         read/written as one double.
  param_5      _Cell64   y cell (read/written).
  param_6      _PairD    z cell of the caller's dword pair.
  param_7      _F64      tolerance (1.0 from the caller).
  param_8      _Cell64   step distance (read).
  param_9      _Cell64   reach limit (read).
  param_10     _Cell32   contour count (read).
  param_11     _Cell32   per-row repeat count (read).
Translation notes (preserved verbatim from the raw translation):
- Ghidra's ffree() ST0 arguments at lines 68-71 and 101-104 render only
  TWO squared terms; the native sequences at 0x4260a3-0x4260c2 and
  0x42617f-0x42619d both add the third square (FLD cell; FMUL cell;
  FADD ST0,ST1).  Translated per assembly as the 3-term sum.
- Branch polarities verified against the listing: 0x4260f2 (AND AH,0x5;
  JNP exit iff len < 1e-5 or unordered), 0x4263c4 (AND AH,0x5; JZ loop iff
  *param_7 <= fVar13, equality included via C3), 0x4263fc (JNP then-branch
  iff |local_2c - level| < 1e-5 or unordered), the four-way interval test
  0x4263fc-0x42643c (JP/JNP/JNZ/JZ arms match Ghidra's <=/|| rendering
  exactly, NaN arms per the TEST AH,0x44 -> JNP equal-or-unordered skips
  at 0x426477/0x426483), the JP zero-clamps at 0x42648d/0x4264b4/0x426571/
  0x426598 (clamp iff value < 1e-5 or unordered), and the exit compare
  0x426640 (AND AH,0x5; JNP exit iff step < local_2c or unordered).
- Dead x87 stores omitted per slice convention; float10 modelled as
  binary64.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0042608a.py`` to
``pansym/report/contour_row_march.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042608a.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

try:
    from pansym.influence.influence_column_average import influence_column_average  # native 0x40598f
except ImportError:  # pending export; real module shadows this once polished
    def influence_column_average(*args):
        raise NotImplementedError(
            "FUN_0040598f (0x40598f) is a pending export")
from pansym.native.crtmath import sqrt_wait_stub           # native 0x44c058 (polished)
from pansym.report.cubic_hermite_eval import cubic_hermite_eval       # native 0x4266b6 (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F64:
    """One float64 slot; models a double global or stack cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _Cell32:
    """Address-taken int32 cell (models `&local` passed to a callee that
    may write through the pointer)."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)


class _Cell64:
    """Address-taken float64 cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


class _PairD:
    """8-byte cell formed from two dwords, addressed as one double
    (native `double *` into a pair of int slots).  The caller's
    (local_8c, local_88) / (local_9c, local_98) pairs."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)

    @property
    def as_double(self) -> float:
        return struct.unpack(
            "<d", struct.pack("<II", self.lo & 0xFFFFFFFF,
                               self.hi & 0xFFFFFFFF))[0]

    @as_double.setter
    def as_double(self, v: float) -> None:
        bits = struct.unpack("<Q", struct.pack("<d", float(v)))[0]
        self.lo = _i32(bits & 0xFFFFFFFF)
        self.hi = _i32(bits >> 32)


class _F64Arr:
    """Sparse float64 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


C_1EM5 = 1e-05    # double at 0x47a9e0
C_HALF = 0.5      # double at 0x47a9d8
C_ZERO = 0.0      # double at 0x47a938

# ------------------------------------------------------- scratch globals
# (written/read across the cubic_hermite_eval call sites; native addresses).
contour_cross_z = _SF64(0x5F4668)   # @ 0x5f4668 (cubic hit store -> param_3) (arena-backed: shared native cell)
contour_cross_y = _SF64(0x5F4670)   # @ 0x5f4670 (cubic hit store -> param_2) (arena-backed: shared native cell)
plane_dir_x = _SF64(0x5F4688)       # @ 0x5f4688 (plane-fit direction x / output) (arena-backed: shared native cell)
plane_dir_y = _SF64(0x5F4680)       # @ 0x5f4680 (direction y) (arena-backed: shared native cell)
plane_dir_z = _SF64(0x5F4678)       # @ 0x5f4678 (direction z) (arena-backed: shared native cell)
# Paired scratch globals, viewed as 2-element arrays because
# cubic_hermite_eval reads param_1[1] / param_2[1] / param_3[1] as the
# adjacent doubles (native addresses of the element-0 cells):
cubic_slope_pair = _SF64Arr(0x5F4690)  # @ 0x5f4690: slopes pair (arena-backed: shared native array)
cubic_z_pair = _SF64Arr(0x5F46A0)      # @ 0x5f46a0: [0..1] z values (arena-backed: shared native array)
cubic_y_pair = _SF64Arr(0x5F46B0)      # @ 0x5f46b0: [0..1] y values (arena-backed: shared native array)
cubic_x_pair = _SF64Arr(0x5F46C0)      # @ 0x5f46c0: [0..1] x values (arena-backed: shared native array)


def contour_row_march(param_1, param_2, param_3, param_4, param_5, param_6,
                      param_7, param_8, param_9, param_10,
                      param_11) -> None:
    """Mirror of 0x42608a..0x42668d (stdcall RET 0x2c; the callee cleans
    its own 11 stack args, modelled by the plain Python return)."""
    # 0x426096-0x4260a1: inbound copies.
    local_14 = param_8.value          # *param_8 (step distance)
    local_1c = param_4.as_double      # *param_4
    local_24 = param_5.value          # *param_5
    local_2c = param_6.as_double      # *param_6
    local_30 = None
    local_30_slot = _Cell32(0)        # [EBP-0x2c] := 0; its ADDRESS is
                                      # the 7th influence_column_average
                                      # argument
    # 0x4260a3-0x4260d8: first plane fit; consumed ST0 arg of the sqrt
    # helper is the 3-term sum of squares (see header).
    influence_column_average(_Cell64(local_1c), _Cell64(local_24),
                             _Cell64(local_2c),
                             plane_dir_x, plane_dir_y, plane_dir_z,
                             id(local_30_slot))
    dir_x = plane_dir_x.value         # (local_3c, uStack_38) pair
    dir_y = plane_dir_y.value         # (local_44, uStack_40) pair
    dir_z = plane_dir_z.value         # (local_4c, uStack_48) pair
    local_34 = 1
    while True:                       # outer do-while (ends 0x42668d)
        # 0x4260e2-0x4260f7: norm + length check (break iff len < 1e-5).
        fVar13 = sqrt_wait_stub(dir_x * dir_x + dir_y * dir_y
                                + dir_z * dir_z)
        dVar1 = fVar13 * local_14
        if fVar13 < C_1EM5:
            break
        # 0x4260f9-0x4261a2: march target and unit steps.
        iVar10 = 0
        fVar14 = (dVar1 * dir_x) / fVar13
        dVar2 = param_4.as_double     # *param_4 (re-read)
        fVar15 = fVar14 + dVar2
        dVar3 = (dVar1 * dir_y) / fVar13 + param_5.value
        dVar4 = (dVar1 * dir_z) / fVar13 + param_6.as_double
        fVar16 = dir_x / fVar13
        fVar17 = dir_y / fVar13
        fVar18 = dir_z / fVar13
        dVar7 = fVar15
        dVar8 = dVar3
        dVar9 = dVar4
        while True:                   # inner Newton loop (0x426209)
            local_30 = None
            local_30_slot = _Cell32(0)    # [EBP-0x2c] := 0 again
            influence_column_average(_Cell64(dVar7), _Cell64(dVar8),
                                     _Cell64(dVar9),
                                     plane_dir_x, plane_dir_y, plane_dir_z,
                                     id(local_30_slot))
            local_1c = plane_dir_y.value    # CONCAT44(0x5f4684, 0x5f4680)
            local_24 = plane_dir_z.value    # CONCAT44(0x5f467c, 0x5f4678)
            # 0x42617f-0x42619d: second sqrt arg, 3-term sum of squares.
            fVar14 = sqrt_wait_stub(
                plane_dir_x.value * plane_dir_x.value
                + plane_dir_y.value * plane_dir_y.value
                + plane_dir_z.value * plane_dir_z.value)
            in_ST2 = ((plane_dir_y.value / fVar14 - fVar17)
                      * dVar1 * C_HALF)
            local_2c = fVar15 + ((plane_dir_x.value / fVar14 - fVar16)
                                 * dVar1 * C_HALF)
            dVar5 = dVar3 + in_ST2
            dVar6 = dVar4 + ((plane_dir_z.value / fVar14 - fVar18)
                             * dVar1 * C_HALF)
            fVar14 = dVar9 - dVar6      # dead (ffree), kept for parity
            # 0x4261da-0x4261fb: plane-distance sqrt arg (2-term sum).
            fVar13 = sqrt_wait_stub((dVar7 - local_2c) * (dVar7 - local_2c)
                                    + (dVar8 - dVar5) * (dVar8 - dVar5))
            iVar10 += 1
            if 5 < iVar10:
                break
            dVar7 = local_2c
            dVar8 = dVar5
            dVar9 = dVar6
            # 0x4263bf: loop while *param_7 <= fVar13.
            if not (param_7.value <= fVar13):
                break
        # ---- 0x4263ce-0x426605: output loop over the level array ------
        iVar10 = param_10.value
        if 0 < iVar10:
            local_30 = 0              # element cursor into param_3
            pdVar11 = 0               # element cursor into param_1
            pdVar12 = 0               # element cursor into param_2
            while 0 < iVar10:
                fVar13 = param_1[pdVar11]
                hit = False
                if abs(local_2c - fVar13) < C_1EM5:
                    hit = True        # LAB_004265ed target values
                    contour_cross_z.value = dVar6
                    contour_cross_y.value = dVar5
                elif (((local_2c <= fVar13 or dVar2 <= fVar13)
                       and (fVar13 <= local_2c or fVar13 <= dVar2))):
                    cubic_x_pair[1] = local_2c            # _DAT_005f46c8
                    cubic_y_pair[0] = param_5.value       # _DAT_005f46b0
                    cubic_y_pair[1] = dVar5               # _DAT_005f46b8
                    cubic_x_pair[0] = dVar2               # _DAT_005f46c0
                    if dir_x == C_ZERO or plane_dir_x.value == C_ZERO:
                        hit = True    # goto LAB_004265ed
                        contour_cross_z.value = dVar6
                        contour_cross_y.value = dVar5
                    else:
                        if dir_y < C_1EM5:
                            dir_y = C_ZERO
                        if local_1c < C_1EM5:
                            local_1c = C_ZERO
                        cubic_slope_pair[0] = dir_y / dir_x   # 0x5f4690
                        cubic_slope_pair[1] = local_1c / plane_dir_x.value
                        local_c = param_1[pdVar11]
                        cubic_hermite_eval(cubic_x_pair, cubic_y_pair,
                                           cubic_slope_pair,
                                           _Cell64(local_c),
                                           contour_cross_y)
                        cubic_z_pair[0] = param_6.as_double   # 0x5f46a0
                        if dir_z < C_1EM5:
                            dir_z = C_ZERO
                        if local_24 < C_1EM5:
                            local_24 = C_ZERO
                        cubic_slope_pair[0] = dir_z / dir_x   # 0x5f4690
                        cubic_slope_pair[1] = local_24 / plane_dir_x.value
                        cubic_z_pair[1] = dVar6               # 0x5f46a8
                        cubic_hermite_eval(cubic_x_pair, cubic_z_pair,
                                           cubic_slope_pair,
                                           _Cell64(local_c),
                                           contour_cross_z)
                if hit:
                    # LAB_00426605: copy the globals to the outputs.
                    param_2[pdVar12] = contour_cross_y.value
                    param_3[local_30] = contour_cross_z.value
                iVar10 -= 1
                pdVar11 += 1
                pdVar12 += 1
                local_30 += 1
        # ---- 0x426630-0x426689: advance or exit ------------------------
        dir_x = plane_dir_x.value    # uStack_38 refresh (line 189)
        if param_11.value * local_14 + param_9.value < local_2c:
            break
        # local_3c := plane_dir_x lo dword == dir_x (pair view).
        param_4.as_double = local_2c  # *param_4 = local_2c
        local_34 += 1
        dir_y = local_1c              # local_44/uStack_40 := local_1c
        param_5.value = dVar5         # *param_5 = dVar5
        dir_z = local_24              # local_4c/uStack_48 := local_24
        param_6.as_double = dVar6     # *param_6 = dVar6
        if not (local_34 < 0xC351):
            break
    # 0x42668d: ffree / RET 0x2c.
    return


FUN_0042608a = contour_row_march  # legacy alias for callers
