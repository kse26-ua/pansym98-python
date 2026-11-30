"""decimate_and_resample_curve (FUN_0042acaa) — polished translation of
Pansym98.exe code at 0x42acaa.

Native address range: 0x42acaa .. 0x42b357 (exclusive end), 1709 addresses,
73 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0042acaa(double *param_1,
                      double *param_2, int *param_3, int *param_4)  [cdecl]
Callers:           0x43b8a1, 0x42f99e, 0x434713.
Callees:           FUN_0043fa51 (0x43fa51, pending — other stream);
                   FUN_0044178f (0x44178f, pending — other stream);
                   x87_sqrt (0x44c058, polished).

Semantics:
  Two passes over a polyline given by parallel x/y arrays:
  (1) decimation filter — keeps point k+1 iff
      1e-5 <= (dx^2 + dy^2) of the segment k -> k+1;
  (2) uniform arc-length resampling — builds the cumulative chord-length
      table, then overwrites the arrays with param_4[0] samples spaced
      evenly along the arc, interpolated piecewise-linearly
      (FUN_0044178f does the interval lookup/interpolation using the
      scratch copies at cumulative_arc_table[-0x2d4] and
      cumulative_arc_table[-0x25c]).  Degenerate total length < 1e-5 fills
      everything with the last point.

Constants:         double@0x47ab50 = 0.0, double@0x47ab10 = 1e-5,
                   double@0x47ab40 = 1.0.

Translation notes (preserved verbatim from the raw translation):
- All branch sites verified against the address-annotated listing:
  (1) filter record iff 1e-5 <= ABS(...) (0x42ad08 JNP -> loop-continue);
  (2) degenerate fill iff total < 1e-5 (0x42ae8c JNP -> fill block);
  (3) slope stores iff strictly-greater (AND AH,0x41 + SETZ/JZ / JNZ);
  (4) interval found iff (e[k] <= f) && f <= e[k+1] ordered (0x42b035
  JNZ -> continue; 0x42b04d JNP -> FOUND block 0x42b059).  Ghidra's
  rendering `fVar18 < fVar4 != (fVar18 == fVar4)` is its encoding of
  ordered `<=` and matches the native polarity at the boundary cases.
- x87_sqrt / FUN_0043fa51 / FUN_0044178f argument conventions: the
  x87 ST0 argument (arc-length integrand for x87_sqrt) is passed as
  the first positional argument per iteration-6 convention.
- The FPU-slot rotations at pseudo lines 246-250 / 357-361 (in_ST2 =
  in_ST3 = ...) rotate incoming FPU registers (in_ST6 is never written in
  this function); kept literal.
- The filter output arrays 0x65b440/0x65b800 receive indices 2..local_10
  (x) and 2..local_10 at +0x78 (y); 0x65b800 is the SAME physical array at
  +0x3c0 bytes, modelled as an offset view.  The copy-back reads the same
  cells via &0x65b450 (= index 2) and +0x78 element offsets.
- G65AE08 element -0x2d4 lands at 0x659768, element -0x25c at 0x659b28
  (scratch copies of the cumulative table and the param array).
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0042acaa.py`` to
``pansym/geometry/decimate_and_resample_curve.py`` (deep-refactor step 20,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042acaa.py``
is now a module-alias transition shim resolving to this
module object."""

try:
    from pansym.geometry.spline_second_derivative_setup import FUN_0043fa51  # native 0x43fa51 (pending export)
except ImportError:
    def FUN_0043fa51(*args):
        raise NotImplementedError(
            "FUN_0043fa51 (0x43fa51) is a pending export")
try:
    from pansym.geometry.knot_table_spline_eval import FUN_0044178f  # native 0x44178f (pending export)
except ImportError:
    def FUN_0044178f(*args):
        raise NotImplementedError(
            "FUN_0044178f (0x44178f) is a pending export")
from pansym.native.crtmath import FUN_0044c058  # native 0x44c058 x87_sqrt (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

x87_sqrt = FUN_0044c058


class _F64:
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[idx] = float(v)


C_ZERO = 0.0    # double at 0x47ab50
C_EPS = 1e-5    # double at 0x47ab10
C_ONE = 1.0     # double at 0x47ab40

# Filter output / temp array (ONE physical array at 0x65b440).  The filter
# writes kept x at index local_10 and kept y at index local_10 + 0x78
# (0x65b800 == 0x65b440 + 0x3c0 bytes == +120 doubles); the copy-back reads
# the same cells via &0x65b450 (= index 2) and +0x78 offsets.
filter_kept_points = _SF64Arr(0x65B440)     # @ 0x65b440 (arena-backed: shared native array)


class _OffsetArr:
    """View of a _F64Arr shifted by a fixed element offset (aliased memory)."""

    __slots__ = ("base", "off")

    def __init__(self, base, off: int):
        self.base = base
        self.off = off

    def __getitem__(self, idx: int) -> float:
        return self.base[idx + self.off]

    def __setitem__(self, idx: int, v: float) -> None:
        self.base[idx + self.off] = v


filter_kept_points_y = _OffsetArr(filter_kept_points, 0x78)  # @ 0x65b800
#                                    (alias of filter_kept_points + 0x78)
# Cumulative arc-length table (element 0 is the scalar at 0x65ae08).
cumulative_arc_table = _SF64Arr(0x65AE08)  # @ 0x65ae08 (arena-backed: shared native array)
# Interpolated output samples.
resampled_output = _SF64Arr(0x65AA50)          # @ 0x65aa50 (arena-backed: shared native array)

interpolation_query_point = _SF64(0x659760)   # @ 0x659760 (query point for FUN_0044178f) (arena-backed: shared native cell)
tail_slope_cell = _SF64(0x65AA40)             # @ 0x65aa40 (arena-backed: shared native cell)
head_slope_cell = _SF64(0x65AA38)             # @ 0x65aa38 (arena-backed: shared native cell)


def decimate_and_resample_curve(param_1, param_2, param_3, param_4) -> None:
    # 0x42acb3-0x42ad34: decimation filter over the input point pairs.
    iVar13 = param_3[0]
    local_c = param_3[0]
    local_10 = 1
    pdVar5 = 0                   # element index into param_2
    pdVar15 = 0                  # element index into param_1
    iVar13 = iVar13 + -1
    while 0 < iVar13:
        dVar1 = param_2[pdVar5 + 1]
        in_ST1 = dVar1
        in_ST2 = param_1[pdVar15]
        in_ST3 = param_1[pdVar15 + 1]
        in_ST4 = in_ST3 - in_ST2
        _expr = ((in_ST3 - in_ST2) * in_ST4 +
                 (in_ST1 - param_2[pdVar5]) * (in_ST1 - param_2[pdVar5]))
        # 0x42ad08: record iff 1e-5 <= ABS(_expr) (JNP skips on < eps).
        if C_EPS <= abs(_expr):
            local_10 = local_10 + 1
            filter_kept_points[local_10] = param_1[pdVar15 + 1]
            filter_kept_points_y[local_10] = dVar1
        pdVar15 = pdVar15 + 1
        pdVar5 = pdVar5 + 1
        iVar13 = iVar13 + -1
    iVar13 = local_10 + -1
    param_3[0] = local_10        # *param_3 = local_10 (0x42ad47)
    local_18 = 1 if iVar13 < 1 else 0
    if local_18 == 0:
        # 0x42ad5d-0x42add5: copy kept points back over the inputs.
        pdVar15 = 1              # param_1 + 1
        pdVar7 = 1               # param_2 + 1
        pdVar5 = 2               # &0x65b450 == filter_kept_points index 2
        pdVar6 = pdVar5
        pdVar8 = pdVar15
        iVar9 = iVar13
        pdVar14 = pdVar7
        if 3 < iVar13:
            while True:
                iVar9 = iVar9 + -4
                param_1[pdVar8] = filter_kept_points[pdVar6]
                pdVar15 = pdVar8 + 4
                pdVar5 = pdVar6 + 4
                param_2[pdVar14] = filter_kept_points[pdVar6 + 0x78]
                pdVar7 = pdVar14 + 4
                param_1[pdVar8 + 1] = filter_kept_points[pdVar6 + 1]
                param_2[pdVar14 + 1] = filter_kept_points[pdVar6 + 0x79]
                param_1[pdVar8 + 2] = filter_kept_points[pdVar6 + 2]
                param_2[pdVar14 + 2] = filter_kept_points[pdVar6 + 0x7a]
                param_1[pdVar8 + 3] = filter_kept_points[pdVar6 + 3]
                param_2[pdVar14 + 3] = filter_kept_points[pdVar6 + 0x7b]
                pdVar6 = pdVar5
                pdVar8 = pdVar15
                pdVar14 = pdVar7
                if not (3 < iVar9):
                    break
        if 0 < iVar9:
            while True:
                iVar9 = iVar9 + -1
                param_1[pdVar15] = filter_kept_points[pdVar5]
                pdVar15 = pdVar15 + 1
                pdVar6 = pdVar5 + 0x78
                pdVar5 = pdVar5 + 1
                param_2[pdVar7] = filter_kept_points[pdVar6]
                pdVar7 = pdVar7 + 1
                if not (0 < iVar9):
                    break
    # LAB_0042add7: cumulative arc lengths.
    cumulative_arc_table[0] = C_ZERO         # 0x65ae08 = 0.0
    local_24 = param_1[local_10 + -1]
    local_2c = param_2[local_10 + -1]
    local_14 = iVar13
    if local_18 == 0:
        local_1c = 0             # element index into cumulative_arc_table
        pdVar15 = 0              # param_2
        pdVar5 = 0               # param_1
        while True:
            in_ST1 = param_1[pdVar5]
            in_ST2 = param_1[pdVar5 + 1]
            in_ST3 = in_ST2 - in_ST1
            _st0 = ((param_2[pdVar15 + 1] - param_2[pdVar15]) *
                    (param_2[pdVar15 + 1] - param_2[pdVar15]) +
                    in_ST3 * in_ST3)          # dx^2 + dy^2, 80-bit native
            fVar17 = x87_sqrt(_st0)
            pdVar15 = pdVar15 + 1
            pdVar5 = pdVar5 + 1
            iVar13 = iVar13 + -1
            cumulative_arc_table[local_1c + 1] = fVar17 + cumulative_arc_table[local_1c]
            local_1c = local_1c + 1
            if not (0 < iVar13):
                break
    fVar17 = cumulative_arc_table[local_10 + -1]   # *(0x65ae00 + local_10*8)
    if fVar17 < C_EPS:
        # 0x42b2cb: degenerate — fill *param_4 entries with the last point.
        iVar13 = param_4[0]
        if 0 < iVar13:
            pdVar15 = 0
            pdVar5 = 0
            if 3 < iVar13:
                while True:
                    iVar13 = iVar13 + -4
                    param_1[pdVar5] = local_24
                    p1 = pdVar5 + 4
                    param_2[pdVar15] = local_2c
                    p2 = pdVar15 + 4
                    param_1[pdVar5 + 1] = local_24
                    param_2[pdVar15 + 1] = local_2c
                    param_1[pdVar5 + 2] = local_24
                    param_2[pdVar15 + 2] = local_2c
                    param_1[pdVar5 + 3] = local_24
                    param_2[pdVar15 + 3] = local_2c
                    pdVar15 = p2
                    pdVar5 = p1
                    if not (3 < iVar13):
                        break
            if 0 < iVar13:
                while True:
                    iVar13 = iVar13 + -1
                    param_1[pdVar5] = local_24
                    pdVar5 = pdVar5 + 1
                    param_2[pdVar15] = local_2c
                    pdVar15 = pdVar15 + 1
                    if not (0 < iVar13):
                        break
        # goto LAB_0042b33a (final *param_3 store + return)
        param_3[0] = local_c
        return
    # ---- uniform resampling ----------------------------------------------
    local_1c = param_4[0]        # (double*)*param_4
    local_30 = local_1c + -1
    in_ST2 = fVar17 / (local_1c + -1)
    in_ST3 = fVar17 - cumulative_arc_table[local_10 + -2]   # 0x65adf8 + local_10*8
    tail_slope_cell.value = C_ZERO
    bVar16 = C_EPS < abs(in_ST3)     # 0x42aee4 AND AH,0x41; SETZ; JZ
    if bVar16:
        tail_slope_cell.value = (local_24 - param_1[local_10 + -2]) / in_ST3
    dVar1 = param_1[1]
    dVar2 = param_1[0]
    in_ST4 = cumulative_arc_table[1] - cumulative_arc_table[0]  # 0x65ae10 - 0x65ae08
    head_slope_cell.value = C_ZERO
    if C_EPS < abs(in_ST4):
        head_slope_cell.value = (dVar1 - dVar2) / in_ST4
    local_34 = 1 if local_10 < 1 else 0
    if local_34 == 0:
        # 0x42af63: copy cumulative_arc_table[k] -> [k-0x2d4] and
        #           param_1[k] -> cumulative_arc_table[k-0x25c].
        pdVar15 = 0
        pdVar5 = 0
        puVar11 = 0              # element index into cumulative_arc_table
        puVar10 = 0
        iVar13 = local_10
        if 3 < local_10:
            while True:
                iVar13 = iVar13 + -4
                pdVar15 = pdVar5 + 4
                cumulative_arc_table[puVar10 + -0x2d4] = cumulative_arc_table[puVar10]
                puVar11 = puVar10 + 4
                cumulative_arc_table[puVar10 + -0x25c] = param_1[pdVar5]
                cumulative_arc_table[puVar10 + -0x2d3] = cumulative_arc_table[puVar10 + 1]
                cumulative_arc_table[puVar10 + -0x25b] = param_1[pdVar5 + 1]
                cumulative_arc_table[puVar10 + -0x2d2] = cumulative_arc_table[puVar10 + 2]
                cumulative_arc_table[puVar10 + -0x25a] = param_1[pdVar5 + 2]
                cumulative_arc_table[puVar10 + -0x2d1] = cumulative_arc_table[puVar10 + 3]
                cumulative_arc_table[puVar10 + -0x259] = param_1[pdVar5 + 3]
                pdVar5 = pdVar15
                puVar10 = puVar11
                if not (3 < iVar13):
                    break
        if 0 < iVar13:
            while True:
                iVar13 = iVar13 + -1
                cumulative_arc_table[puVar11 + -0x2d4] = cumulative_arc_table[puVar11]
                cumulative_arc_table[puVar11 + -0x25c] = param_1[pdVar15]
                pdVar15 = pdVar15 + 1
                puVar11 = puVar11 + 1
                if not (0 < iVar13):
                    break
    # LAB_0042afe3: x-side interpolation setup.
    local_38 = [local_10]
    FUN_0043fa51(local_38)
    bVar3 = 0 < local_30
    if bVar3:
        in_ST5 = C_ONE
        pdVar15 = 0              # element index into resampled_output
        iVar13 = local_30
        fVar17 = 0.0             # extraout_ST1 (incoming FPU slot)
        while True:
            fVar18 = in_ST2 * in_ST5
            if local_18 == 0:
                pdVar5 = 0       # element index into cumulative_arc_table
                iVar9 = local_14
                while True:
                    # 0x42b02e: found iff (cumulative_arc_table[k] <= fVar18)
                    #           && (fVar18 <= cumulative_arc_table[k+1]) ordered.
                    if cumulative_arc_table[pdVar5] <= fVar18:
                        fVar4 = cumulative_arc_table[pdVar5 + 1]
                        if not (fVar18 != fVar18) and not (fVar4 != fVar4) and \
                                ((fVar18 < fVar4) != (fVar18 == fVar4)):
                            interpolation_query_point.value = fVar18
                            fVar17 = in_ST2
                            in_ST2 = in_ST3
                            in_ST3 = in_ST4
                            in_ST4 = in_ST5
                            in_ST5 = 0.0     # in_ST6 (never set here)
                            fVar18 = FUN_0044178f(local_38)
                            resampled_output[pdVar15] = fVar18
                            break
                    iVar9 = iVar9 + -1
                    pdVar5 = pdVar5 + 1
                    if not (0 < iVar9):
                        break
            iVar13 = iVar13 + -1
            pdVar15 = pdVar15 + 1
            in_ST5 = C_ONE + in_ST5
            if not (0 < iVar13):
                break
    iVar13 = local_30 + -1
    if 0 < iVar13:
        # 0x42b09d: shift resampled_output[0..iVar13-1] into param_1[1..].
        pdVar5 = 1
        pdVar15 = 0
        iVar9 = iVar13
        pdVar7 = pdVar5
        pdVar6 = pdVar15
        if 3 < iVar13:
            while True:
                iVar9 = iVar9 + -4
                pdVar15 = pdVar6 + 4
                param_1[pdVar7] = resampled_output[pdVar6]
                pdVar5 = pdVar7 + 4
                param_1[pdVar7 + 1] = resampled_output[pdVar6 + 1]
                param_1[pdVar7 + 2] = resampled_output[pdVar6 + 2]
                param_1[pdVar7 + 3] = resampled_output[pdVar6 + 3]
                pdVar7 = pdVar5
                pdVar6 = pdVar15
                if not (3 < iVar9):
                    break
        if 0 < iVar9:
            while True:
                dVar1 = resampled_output[pdVar15]
                iVar9 = iVar9 + -1
                pdVar15 = pdVar15 + 1
                param_1[pdVar5] = dVar1
                pdVar5 = pdVar5 + 1
                if not (0 < iVar9):
                    break
    # LAB_0042b0e6: x-side tail + y-side setup.
    param_1[local_1c + -1] = local_24
    tail_slope_cell.value = C_ZERO
    if bVar16:
        tail_slope_cell.value = (local_2c - param_2[local_10 + -2]) / in_ST3
    dVar1 = param_2[1]
    dVar2 = param_2[0]
    head_slope_cell.value = C_ZERO
    if bVar16:
        head_slope_cell.value = (dVar1 - dVar2) / in_ST4
    if local_34 == 0:
        # 0x42b157: same scratch copies for the y side (param_2 source).
        pdVar15 = 0
        pdVar5 = 0
        puVar11 = 0
        puVar10 = 0
        iVar9 = local_10
        if 3 < local_10:
            while True:
                iVar9 = iVar9 + -4
                pdVar15 = pdVar5 + 4
                cumulative_arc_table[puVar10 + -0x2d4] = cumulative_arc_table[puVar10]
                puVar11 = puVar10 + 4
                cumulative_arc_table[puVar10 + -0x25c] = param_2[pdVar5]
                cumulative_arc_table[puVar10 + -0x2d3] = cumulative_arc_table[puVar10 + 1]
                cumulative_arc_table[puVar10 + -0x25b] = param_2[pdVar5 + 1]
                cumulative_arc_table[puVar10 + -0x2d2] = cumulative_arc_table[puVar10 + 2]
                cumulative_arc_table[puVar10 + -0x25a] = param_2[pdVar5 + 2]
                cumulative_arc_table[puVar10 + -0x2d1] = cumulative_arc_table[puVar10 + 3]
                cumulative_arc_table[puVar10 + -0x259] = param_2[pdVar5 + 3]
                pdVar5 = pdVar15
                puVar10 = puVar11
                if not (3 < iVar9):
                    break
        if 0 < iVar9:
            while True:
                iVar9 = iVar9 + -1
                cumulative_arc_table[puVar11 + -0x2d4] = cumulative_arc_table[puVar11]
                cumulative_arc_table[puVar11 + -0x25c] = param_2[pdVar15]
                pdVar15 = pdVar15 + 1
                puVar11 = puVar11 + 1
                if not (0 < iVar9):
                    break
    # LAB_0042b1d7: y-side interpolation.
    FUN_0043fa51(local_38)
    if bVar3:
        in_ST3 = C_ONE
        pdVar15 = 0
        iVar9 = local_30
        while True:
            fVar17 = in_ST2 * in_ST3
            if local_18 == 0:
                pdVar5 = 0
                iVar12 = local_14
                while True:
                    if cumulative_arc_table[pdVar5] <= fVar17:
                        fVar18 = cumulative_arc_table[pdVar5 + 1]
                        if not (fVar17 != fVar17) and not (fVar18 != fVar18) and \
                                ((fVar17 < fVar18) != (fVar17 == fVar18)):
                            interpolation_query_point.value = fVar17
                            in_ST1 = 0.0     # incoming FPU slot
                            in_ST1 = in_ST2
                            in_ST2 = in_ST3
                            in_ST3 = in_ST4
                            in_ST4 = in_ST5
                            in_ST5 = 0.0     # in_ST6 (never set here)
                            fVar17 = FUN_0044178f(local_38)
                            resampled_output[pdVar15] = fVar17
                            break
                    iVar12 = iVar12 + -1
                    pdVar5 = pdVar5 + 1
                    if not (0 < iVar12):
                        break
            iVar9 = iVar9 + -1
            pdVar15 = pdVar15 + 1
            in_ST3 = C_ONE + in_ST3
            if not (0 < iVar9):
                break
    if 0 < iVar13:
        # 0x42b275: shift resampled_output[0..iVar13-1] into param_2[1..].
        pdVar5 = 1
        pdVar15 = 0
        pdVar7 = pdVar15
        pdVar6 = pdVar5
        if 3 < iVar13:
            while True:
                iVar13 = iVar13 + -4
                pdVar15 = pdVar7 + 4
                param_2[pdVar6] = resampled_output[pdVar7]
                pdVar5 = pdVar6 + 4
                param_2[pdVar6 + 1] = resampled_output[pdVar7 + 1]
                param_2[pdVar6 + 2] = resampled_output[pdVar7 + 2]
                param_2[pdVar6 + 3] = resampled_output[pdVar7 + 3]
                pdVar7 = pdVar15
                pdVar6 = pdVar5
                if not (3 < iVar13):
                    break
        if 0 < iVar13:
            while True:
                dVar1 = resampled_output[pdVar15]
                iVar13 = iVar13 + -1
                pdVar15 = pdVar15 + 1
                param_2[pdVar5] = dVar1
                pdVar5 = pdVar5 + 1
                if not (0 < iVar13):
                    break
    # LAB_0042b2ba:
    param_2[local_1c + -1] = local_2c
    # LAB_0042b33a: final store + return.
    param_3[0] = local_c
    return


FUN_0042acaa = decimate_and_resample_curve  # legacy alias (FUN_0042f99e)
