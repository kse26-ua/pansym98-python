"""weighted_station_smooth (FUN_0042101d) — readable translation of
Pansym98.exe code at 0x42101d.

Native address range: 0x42101d .. 0x42112f (exclusive end), 274 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042101d(float *param_1, float *param_2,
                   int *param_3, float *param_4)   [stdcall, RET 0x10:
                   callee cleans the four 4-byte arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc; PUSH EBX/ESI/EDI;
                   locals: EBP-0x8 = *param_3 copy (Ghidra iVar3),
                   EBP-0x4 = iVar3-1, EBP-0xc = local_10 (0x48b8a0 cursor).
Globals touched:   the float32 cluster at 0x48b894..0x48ba34+, modelled
                   here as one sparse array `segment_slope_length_scratch`
                   whose element 0 is native 0x48b894 (element k = native
                   0x48b894 + 4k):
                   elem 0 = DAT_0048b894, elem 1 = DAT_0048b898,
                   elem 2 = DAT_0048b89c, elem 3 = DAT_0048b8a0,
                   elem 100 = 0x48ba24, elem 102 = 0x48ba2c,
                   elem 104 = 0x48ba34.
Calls:             FUN_0044c058 (0x44c058, x87_sqrt — polished; sqrt-like,
                   one float10 arg on ST0, here: sum of squares; result in
                   ST0).
Callers:           0x41c703 (FUN_0041c703, viscous closure per-station
                   integrate; index.json).

Semantics (recovered): per-station weighted smoothing pass.
- Loop 1 (0x42103f..0x421086) walks source_stations/weights one element per
  step for *count-1 steps, writing the inter-station slope
  (weights[1]-weights[0])/(source[1]-source[0]) into scratch elem 3+i and
  the segment length FUN_0044c058(d1^2 + d2^2) (a hypot-like length) into
  scratch elem 103+i.
- Loop 2 (0x42108a..0x4210c6) smooths into dest[1..]:
  (len[i-1]*slope[i-1] + len[i]*slope[i]) / (slope[i-1] + slope[i])
  — i.e. a segment-length-weighted average of neighbouring slopes.
- The tail overwrites dest[0] and dest[*count-1] with boundary formulas
  (0x4210cb..0x421125).
- x87 float10 modelled as Python float (binary64), per slice convention.

STRICT-identity notes (preserved from the raw translation):
- segment_slope_length_scratch.__setitem__ stores float(v) WITHOUT an
  f32 rounding wrap, exactly as the raw module did (native stores are
  FSTP float, but the raw translation deliberately did not re-round;
  preserved verbatim to avoid any behaviour change).
- No UNRESOLVED markers: all argument shapes are resolved.


Moved from the flat ``port_sync/FUN_0042101d.py`` to
``pansym/viscous/weighted_station_smooth.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042101d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from typing import Any, MutableSequence

from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models an int32 cell."""

    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32Arr:
    """Sparse float32 array; index 0 is the named native base address.

    NOTE (strict identity with the raw translation): stores use float(v)
    with NO binary32 re-rounding — see module docstring.
    """

    __slots__ = ("name", "cells")

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells: dict[int, float] = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


# Global cluster: element 0 = native 0x48b894 (slope/length scratch row:
# elems 3..102 hold inter-station slopes, elems 103..202 segment lengths).
segment_slope_length_scratch = _F32Arr("segment_slope_length_scratch")


def weighted_station_smooth(
    source_stations: MutableSequence[float],   # native param_1 (float*)
    weights: MutableSequence[float],           # native param_2 (float*)
    count_slot: Any,                           # native param_3 (int*, .value)
    dest: MutableSequence[float],              # native param_4 (float*)
) -> None:
    """Mirror of 0x42101d..0x42112a (stdcall, callee-cleans 4 args).

    source_stations/weights/dest: sequence-likes (native float*, [i]
    indexing; negative indices address below the base, as native
    pfVar5[-100]).
    count_slot: object with .value = int32 *param_3.
    """
    # 0x421028-0x421033: iVar3 = *param_3; iVar4 = iVar3 - 1
    n_stations = count_slot.value
    n_minus_1 = _i32(n_stations - 1)
    if 0 < n_minus_1:
        # 0x42103f-0x42104d: cursor = &DAT_0048b8a0 (elem 3); remaining = n-1
        cursor = 3
        remaining = n_minus_1
        # source_stations/weights walk upward one float per iteration
        i_src = 0
        i_wgt = 0
        while True:  # loop head 0x421047 (do-while, 0 < remaining)
            # 0x421047-0x421054: d_station = source[1] - source[0]
            d_station = source_stations[i_src + 1] - source_stations[i_src]
            # d_weight = weights[1] - weights[0]; scratch[cursor] = d_weight /
            # d_station  (inter-station slope)
            d_weight = weights[i_wgt + 1] - weights[i_wgt]
            segment_slope_length_scratch[cursor] = d_weight / d_station
            # 0x421058-0x42107a: ssq = d_station^2 + d_weight^2;
            # seg_len = FUN_0044c058(ssq)  (segment length)
            ssq = d_station * d_station + d_weight * d_weight
            seg_len = x87_sqrt(ssq)
            # 0x42107d-0x421089: param_1++; param_2++; remaining--;
            # scratch[cursor + 100] = seg_len; cursor++
            i_src = _i32(i_src + 1)
            i_wgt = _i32(i_wgt + 1)
            remaining = _i32(remaining - 1)
            segment_slope_length_scratch[cursor + 100] = seg_len
            cursor = _i32(cursor + 1)
            if not (0 < remaining):
                break
    # 0x42108a-0x421090: remaining = n_stations - 2
    remaining = _i32(n_stations - 2)
    if 0 < remaining:
        # 0x421094-0x4210a5: scratch_ptr = &DAT_0048ba34 (elem 104);
        # dest_idx = param_4; dest_idx++; *dest_idx = ...; (do-while)
        scratch_ptr = 104
        dest_idx = 0
        while True:  # loop head 0x4210a0
            dest_idx = _i32(dest_idx + 1)
            remaining = _i32(remaining - 1)
            # 0x4210a0-0x4210c1: length-weighted smooth into dest[dest_idx]
            dest[dest_idx] = (
                segment_slope_length_scratch[scratch_ptr - 100]
                * segment_slope_length_scratch[scratch_ptr - 1]
                + segment_slope_length_scratch[scratch_ptr - 0x65]
                * segment_slope_length_scratch[scratch_ptr]
            ) / (segment_slope_length_scratch[scratch_ptr - 1]
                 + segment_slope_length_scratch[scratch_ptr])
            scratch_ptr = _i32(scratch_ptr + 1)
            if not (0 < remaining):
                break
    # ---- tail (0x4210cb..0x421125) ----
    # tail_len_a = *(float *)(0x48ba2c + iVar4*4)  -> elem 102 + n_minus_1
    tail_len_a = segment_slope_length_scratch[102 + n_minus_1]
    # tail_len_b = *(float *)(0x48ba24 + iVar3*4)  -> elem 100 + n_stations
    tail_len_b = segment_slope_length_scratch[100 + n_stations]
    # *param_4 = DAT_0048b8a0  (elem 3: first slope)
    dest[0] = segment_slope_length_scratch[3]
    # dest[n_stations-1] =
    #   ((elem(2+n_minus_1) - elem(0+n_stations)) * tail_len_a)
    #   / (tail_len_a + tail_len_b) + elem(2+n_minus_1)
    dest[n_stations - 1] = (
        ((segment_slope_length_scratch[2 + n_minus_1]
          - segment_slope_length_scratch[0 + n_stations]) * tail_len_a)
        / (tail_len_a + tail_len_b)
        + segment_slope_length_scratch[2 + n_minus_1]
    )
    # 0x421125-0x42112a: epilogue; RET 0x10
    return


FUN_0042101d = weighted_station_smooth  # legacy alias for callers
