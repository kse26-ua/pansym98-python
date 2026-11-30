"""interpolation — geometry interpolation helpers (deep-refactor
step 23 merge, docs/refactor/ARCHITECTURE.md section 2.3).

guarded_linear_interpolate (FUN_004346ae, 0x4346ae) and
even_arc_resample_curve (FUN_00434cc3, 0x434cc3).  This module merges the collision-free subset of the
interpolation family (AST-verified: no shared top-level names, no
per-module cell mirrors, no intra-set top-level imports, no import
cycles in the collapsed top-level import graph).  The colliding
siblings query_bracket_interpolate_emit (FUN_004342c8) and
column_pack_resample_emit (FUN_00434713) carry per-module mutable MEM32
mirrors; emit_grid_interpolate (FUN_00440def) and
panel_column_extremes_scan (FUN_00441498) each define their own _F64
class — all four moved as individual package modules per the collision
rule.  Each original module docstring is kept verbatim as a bare string
literal at the head of its section; no statement was edited, reordered
within a section, or removed except the duplicated ``from __future__
import annotations`` lines (only one may head a module).  Every flat
source module is now a module-alias transition shim.
"""

from __future__ import annotations


# =====================================================================
# Section: FUN_004346ae.py (moved verbatim; original docstring below)
# =====================================================================

"""guarded_linear_interpolate (FUN_004346ae) — readable translation of
Pansym98.exe code at 0x4346ae.

Native address range: 0x4346ae .. 0x434713 (exclusive end), 101 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004346ae(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5,
                   double *param_6)  [stdcall, RET 0x18]
Callers:           0x43f58f, 0x43b8a1, 0x4342c8, 0x440def.
Callees:           none.
Constants:         double@0x47ab10 = 1e-5 (epsilon).

Semantics: linear interpolation of (param_2,param_1)->(param_4,param_3)
evaluated at param_5, stored to *param_6.  *param_6 = param_1 unless
ABS(param_4 - param_2) > 1e-5 (strict, ordered), in which case
*param_6 = param_1 + (param_3 - param_1) * (param_5 - param_2)
              / (param_4 - param_2).

Translation notes (carried from the raw):
- The guard (FABS/FCOMP 1e-5/FNSTSW/AND AH,0x41/JNZ at 0x4346d2-0x4346e1)
  executes the interpolation iff ABS(param_4 - param_2) > 1e-5 strictly
  ordered; Ghidra's `1e-5 < ABS(fVar1)` is exact.
- float10 modelled as binary64.
- UNRESOLVED: none.
"""


C_INTERP_EPSILON = 1e-5    # double at 0x47ab10


def guarded_linear_interpolate(value_lo: list, station_lo: list,
                               value_hi: list, station_hi: list,
                               query: list, result: list) -> None:
    """Guarded linear interpolation (native 0x4346ae..0x434711).

    Each argument is a single-element list standing in for a native double
    pointer.  On entry *result = *value_lo; if the station span exceeds
    1e-5 the interpolated value replaces it."""
    # 0x4346b8-0x4346c3: *param_6 = *param_1
    result[0] = value_lo[0]
    # 0x4346c7-0x4346d0: fVar1 = *param_4 - *param_2 (FABS for the guard)
    span = station_hi[0] - station_lo[0]
    if C_INTERP_EPSILON < abs(span):             # AND AH,0x41; JNZ skip
        # 0x4346e3-0x434703: linear interpolation of param_3 at param_5
        offset = query[0] - station_lo[0]
        result[0] = ((value_hi[0] - value_lo[0]) * offset) / span \
            + value_lo[0]
    # 0x434707-0x434711: epilogue (FFREEs only).
    return


FUN_004346ae = guarded_linear_interpolate  # legacy alias


# =====================================================================
# Section: FUN_00434cc3.py (moved verbatim; original docstring below)
# =====================================================================

"""even_arc_resample_curve (FUN_00434cc3) — readable translation of
Pansym98.exe code at 0x434cc3.

Native address range: 0x434cc3 .. 0x435034 (exclusive end), 881 addresses,
42 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00434cc3(double *param_1, double *param_2,
                   int *param_3, int *param_4)  [stdcall, RET 0x10]
Callers:           0x43b8a1, 0x42f99e, 0x434713.
Callees:           sqrt_wait_stub (0x44c058, polished by another stream —
                   KNOWN CROSS-STREAM BLOCKER: the stub currently returns
                   None, see notes).
Constants:         double@0x47ab50 = 0.0, double@0x47ab10 = 1e-5,
                   double@0x47ab40 = 1.0.
Globals:           double@0x600370 (chord_length_total, read at element
                   iVar15), double@0x600378 (cumulative_chord_table;
                   element 0 initialised to 0.0), double@0x6006a0
                   (resample_interp_scratch).

Semantics: given a 2D curve as parallel arrays param_1/param_2 of
*param_3 points, redistribute it onto *param_4 evenly spaced arc-length
stations.  If the total chord length is < 1e-5 both arrays are instead
filled with their last value.  Interior stations 1..*param_4-2 are
overwritten by linear interpolation along the cumulative chord table;
the first and last stations are untouched except for the final restore of
the captured last values.

Translation notes (carried from the raw):
- Gate polarities verified against the listing: FCOMP 1e-5 / AND AH,0x5 /
  JNP at 0x434d83-0x434d86 enters the fill arm iff total < 1e-5 ordered;
  scan bracket gates at 0x434de9-0x434df1 (AND AH,0x5/JNZ skips to the
  next k iff in_ST2 < a or unordered) and 0x434dfd-0x434e02 (AND AH,0x41/
  JNP enters the interpolation iff in_ST2 < b ordered) — Ghidra's
  rendering `a <= in_ST2 && in_ST2 < b` is exact.
- `fVar24 = *(double *)(&DAT_00600370 + iVar15 * 2)` is FLD
  [EDX*8 + 0x600370] (native 0x434d81): element iVar15 of the 0x600370
  double table.
- The fill arm writes every element with the LAST input value: dVar1/
  dVar3/dVar6/dVar8/dVar10/dVar12 were all initialised from
  param_1[iVar15-1] (and dVar4/dVar5/dVar7/dVar9/dVar11/dVar13 from
  param_2[iVar15-1]), so the distinct Ghidra names hold equal values.
- If no bracket matches during a scan, 0x6006a0[j] keeps its previous
  contents (stale slot), matching the native (no store executed).
- sqrt_wait_stub cross-stream blocker (carried from the s1 batch-14
  notes): the polished stub does not yet return the FSQRT result, so the
  cumulative-chord accumulation lights up only once the owning stream
  adds `return FUN_0046ee80(st0)`.  This module follows the raw
  convention (positional ST0 argument, use the return value).
- float10 modelled as binary64.
- UNRESOLVED: none.
"""


from pansym.native.crtmath import FUN_0044c058  # native 0x44c058 sqrt_wait_stub (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

x87_sqrt = FUN_0044c058

C_ZERO = 0.0    # double @ 0x47ab50
C_1EM5 = 1e-5   # double @ 0x47ab10
C_ONE = 1.0     # double @ 0x47ab40


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        self.cells[idx] = float(v)


chord_length_total = _SF64Arr(0x600370)        # @ 0x600370 (arena-backed: shared native array)
cumulative_chord_table = _SF64Arr(0x600378)  # @ 0x600378 (arena-backed: shared native array)
                                                        # (element 0 initialised)
resample_interp_scratch = _SF64Arr(0x6006A0)  # @ 0x6006a0 (arena-backed: shared native array)


def even_arc_resample_curve(param_1, param_2, param_3, param_4) -> None:
    """Even-arc-length resample of a 2D curve (native 0x434cc3..0x435034).

    param_1/param_2 are the curve's coordinate arrays (callee writes
    interior stations), param_3[0] the input point count, param_4[0] the
    requested station count."""
    # 0x434cc3..0x434d10: init; capture last values of both arrays
    point_count = param_3[0]
    cumulative_chord_table[0] = C_ZERO
    last_value_1 = param_1[point_count - 1]   # *pdVar21 (all of dVar1/3/6/8/10/12)
    last_value_2 = param_2[point_count - 1]   # (all of dVar4/5/7/9/11/13)
    segment_count = point_count - 1
    # ------------------------------------------- 0x434d10..0x434d76:
    # cumulative chord table into cumulative_chord_table[1..segment_count]
    if 0 < segment_count:
        k = 0
        cnt = segment_count
        while True:
            dx = param_1[k + 1] - param_1[k]
            dy = param_2[k + 1] - param_2[k]
            chord = x87_sqrt(dx * dx + dy * dy)   # ST0 = dx^2 + dy^2
            k += 1
            cumulative_chord_table[k] = chord + cumulative_chord_table[k - 1]
            cnt -= 1
            if not (0 < cnt):
                break
    # ------------------------------------------- 0x434d78..0x434d97:
    total = chord_length_total[point_count]       # [EDX*8 + 0x600370]
    if total < C_1EM5:                            # AND AH,0x5; JNP fill arm
        # --------------------------------------- fill both arrays with
        # their last value, *param_4 elements
        station_count = param_4[0]
        if 0 < station_count:
            for j in range(station_count):
                param_1[j] = last_value_1
                param_2[j] = last_value_2
        return
    # ------------------------------------------- 0x434d99..: re-sample both
    # curves at station_count evenly spaced stations.
    station_count = param_4[0]
    inner_stations = station_count - 1
    step = total / (station_count - 1)            # FILD (station_count-1); FDIVP
    # ---- pass A (param_1) ----
    if 0 < inner_stations:
        station_index = C_ONE
        j = 0
        cnt = inner_stations
        while True:
            station = step * station_index
            if 0 < point_count:
                k = 0
                iVar19 = 1
                scan_left = point_count
                while True:
                    if cumulative_chord_table[k] <= station \
                            < cumulative_chord_table[k + 1]:
                        span = cumulative_chord_table[k + 1] \
                            - cumulative_chord_table[k]
                        value_lo = param_1[iVar19 - 1]
                        value_delta = param_1[iVar19] - value_lo
                        resample_interp_scratch[j] = \
                            ((station - cumulative_chord_table[k])
                             * value_delta) / span + value_lo
                        break
                    iVar19 = iVar19 + 1
                    k += 1
                    scan_left -= 1
                    if not (0 < scan_left):
                        break
            j += 1
            station_index = C_ONE + station_index
            cnt -= 1
            if not (0 < cnt):
                break
    # ---- copy pass A back into param_1[1..station_count-2] ----
    copy_count = station_count - 2
    if 0 < copy_count:
        for i in range(copy_count):
            param_1[1 + i] = resample_interp_scratch[i]
    # ---- pass B (param_2) ----
    if 0 < inner_stations:
        station_index = C_ONE
        j = 0
        while True:
            station = step * station_index
            if 0 < point_count:
                k = 0
                iVar19 = 1
                scan_left = point_count
                while True:
                    if cumulative_chord_table[k] <= station \
                            < cumulative_chord_table[k + 1]:
                        span = cumulative_chord_table[k + 1] \
                            - cumulative_chord_table[k]
                        value_lo = param_2[iVar19 - 1]
                        value_delta = param_2[iVar19] - value_lo
                        resample_interp_scratch[j] = \
                            ((station - cumulative_chord_table[k])
                             * value_delta) / span + value_lo
                        break
                    iVar19 = iVar19 + 1
                    k += 1
                    scan_left -= 1
                    if not (0 < scan_left):
                        break
            j += 1
            inner_stations -= 1
            station_index = C_ONE + station_index
            if not (0 < inner_stations):
                break
    # ---- copy pass B back into param_2[1..station_count-2] ----
    if 0 < copy_count:
        for i in range(copy_count):
            param_2[1 + i] = resample_interp_scratch[i]
    # ---- restore last stations ----
    param_1[station_count - 1] = last_value_1
    param_2[station_count - 1] = last_value_2
    return


FUN_00434cc3 = even_arc_resample_curve  # legacy alias (FUN_0042f99e,
                                          # FUN_00432360, FUN_00434713)
