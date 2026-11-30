"""chord_table_interpolate_3d (FUN_00435034) — readable translation of
Pansym98.exe code at 0x435034.

Native address range: 0x435034 .. 0x4352b7 (exclusive end), 643 addresses,
23 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00435034(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5,
                   double *param_6, double *param_7, int *param_8,
                   int *param_9)  [stdcall, RET 0x24]
Callers:           0x435e68.
Callees:           sqrt_wait_stub (0x44c058, polished by another stream —
                   KNOWN CROSS-STREAM BLOCKER: the stub currently returns
                   None, see notes).
Constants:         double@0x47ab50 = 0.0 (accumulator init),
                   double@0x47ac20 = 1e-4 (epsilon).
Globals:           double@0x600a10 (chord_divisor_cell, read at index
                   iVar1), double@0x600a18 (chord_accumulator, element 0
                   initialised), double@0x600a20 (chord_scan_table).

Semantics: given a 3D curve as param_1/param_2/param_3 of *param_8
points, build the cumulative chord table into chord_accumulator
(element k = sum of sqrt(dx^2+dy^2+dz^2) over the first k segments),
scale it by 1/chord_divisor_cell[*param_8], normalise param_4 in place
by its last element, then walk the remaining *param_9-1 outputs,
interpolating the coordinates at each param_4 fraction against the
chord_scan_table (exact-match / degenerate-span snaps copy the node
coordinates verbatim).

Translation notes (carried from the raw):
- All epsilon gates verified against the address-annotated listing
  (rea evidence ev_1acf20c7...): AND AH,0x5/JNP at 0x4351b7 jumps to the
  exact-copy block iff |a20[k]-x| < 1e-4 ordered; AND AH,0x5/JNZ at
  0x4351cc advances iff x < a20[k-1] or unordered; AND AH,0x41/JNP at
  0x4351dc enters the interpolation iff x < a20[k] ordered; AND AH,0x5/
  JNP at 0x435208 snaps iff |a20[k]-a20[k-1]| < 1e-4. Ghidra's pseudo is
  correct at every gate.
- The divide loop (0x4350ff) uses a FIXED index iVar1 into 0x600a10 (EBX
  is not decremented in the loop) — Ghidra's `&DAT_00600a10 + iVar1*8`
  rendering is exact.
- The scan is skipped entirely when iVar1-1 <= 0 (SETLE byte [EBP-0x10],
  JNZ 0x43527f): the outer loop then just advances until iVar1 < 1.
- sqrt_wait_stub cross-stream blocker (carried from the s1 batch-14
  notes): the polished stub does not yet return the FSQRT result, so the
  chord accumulation lights up only once the owning stream adds
  `return FUN_0046ee80(st0)`.  This module follows the raw convention
  (positional ST0 argument, use the return value).
- float10 modelled as binary64.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_00435034.py`` to
``pansym/geometry/chord_table_interpolate_3d.py`` (deep-refactor step 22,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00435034.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import FUN_0044c058  # native 0x44c058 sqrt_wait_stub (polished)

x87_sqrt = FUN_0044c058

C_EPS = 1e-4    # double @ 0x47ac20

chord_divisor_cell = [0.0]     # @ 0x600a10 (divisor cell)
chord_accumulator = [0.0]      # @ 0x600a18 (accumulator base, element 0)
chord_scan_table = [0.0]       # @ 0x600a20 (scan table base)


def chord_table_interpolate_3d(param_1, param_2, param_3, param_4,
                               param_5, param_6, param_7,
                               param_8: list, param_9: list) -> None:
    """3D chord-table interpolation (native 0x435034..0x4352b7)."""
    # 0x43503d-0x43506d: iVar1 = *param_8; chord_accumulator[0] = 0.0
    point_count = param_8[0]
    chord_accumulator[0] = 0.0
    segment_count = point_count - 1
    # ------------------------------------------------ 0x435073..0x4350f2:
    # accumulate sqrt(sum of squared deltas) into
    # chord_accumulator[1..segment_count]
    if 0 < segment_count:
        k = 0
        cnt = segment_count
        while True:                       # do {} while (0 < local_10)
            dz = param_3[k + 1] - param_3[k]
            s = ((param_1[k + 1] - param_1[k]) * (param_1[k + 1] - param_1[k])
                 + (param_2[k + 1] - param_2[k])
                 * (param_2[k + 1] - param_2[k])
                 + dz * dz)               # ST0 arg of sqrt_wait_stub
            chord = x87_sqrt(s)
            k += 1
            chord_accumulator[k] = chord + chord_accumulator[k - 1]
            cnt -= 1
            if not (0 < cnt):
                break
    # ------------------------------------------------ 0x4350f2..0x435116:
    # scale the accumulator by 1/chord_divisor_cell[point_count]
    if 0 < point_count:
        k = 0
        cnt = point_count
        while True:
            chord_accumulator[k] = chord_accumulator[k] \
                / chord_divisor_cell[point_count]
            k += 1
            cnt -= 1
            if not (0 < cnt):
                break
    # ------------------------------------------------ 0x435116..0x435136:
    # normalise param_4 in place by its last element
    output_count = param_9[0]
    for k in range(output_count):
        param_4[k] = param_4[k] / param_4[output_count - 1]
    # ------------------------------------------------ 0x435138..0x435167:
    # first outputs = first inputs; outer loop count = *param_9 - 1
    param_5[0] = param_1[0]
    param_6[0] = param_2[0]
    param_7[0] = param_3[0]
    outputs_left = output_count - 1
    if outputs_left < 1:
        return
    out_x = 0                         # output cursors (element offsets)
    out_y = 0
    out_z = 0
    frac = 0                          # param_4 cursor
    while True:                       # 0x435182 outer loop
        while True:                 # advance-until-scan gate (0x43518a)
            outputs_left = outputs_left - 1
            if outputs_left < 1:
                return
            frac += 1
            out_x += 1
            out_y += 1
            out_z += 1
            node = 1                  # ESI = 1 (scan index)
            query = param_4[frac]
            if not (0 >= segment_count):   # CMP [EBP-0x10],0; JNZ 0x43527f
                break
        # -------------------------------------------- 0x43519b..0x4351e7:
        # scan chord_scan_table for the bracket of query
        scan_elem = 0                 # element cursor into chord_scan_table
        scan_left = segment_count
        while True:
            if abs(chord_scan_table[scan_elem] - query) < C_EPS:  # JNP 0x435261
                param_5[out_x] = param_1[node]
                param_6[out_y] = param_2[node]
                param_7[out_z] = param_3[node]
                break
            # enter interpolation iff a20[k-1] <= query < a20[k] (ordered)
            if chord_scan_table[scan_elem - 1] <= query:
                span = chord_scan_table[scan_elem]
                if query < span:
                    span = chord_scan_table[scan_elem] \
                        - chord_scan_table[scan_elem - 1]
                    if abs(span) < C_EPS:      # JNP 0x435261
                        param_5[out_x] = param_1[node]
                        param_6[out_y] = param_2[node]
                        param_7[out_z] = param_3[node]
                        break
                    delta_x = param_1[node] - param_1[node - 1]
                    query = query - chord_scan_table[scan_elem - 1]
                    param_5[out_x] = (delta_x * query) / span \
                        + param_1[node - 1]
                    param_6[out_y] = ((param_2[node] - param_2[node - 1])
                                      * query) / span \
                        + param_2[node - 1]
                    z_lo = param_3[node - 1]
                    param_7[out_z] = ((param_3[node] - z_lo) * query) \
                        / span + z_lo
                    break
            node = node + 1
            scan_elem = scan_elem + 1
            scan_left = scan_left - 1
            if not (0 < scan_left):
                break
        # -------------------------------------------- 0x43527f loop tail
        if not (0 < outputs_left):
            return


FUN_00435034 = chord_table_interpolate_3d  # legacy alias (FUN_00435e68)
