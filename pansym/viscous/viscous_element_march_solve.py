"""viscous_element_march_solve (FUN_00421942) — readable translation of
Pansym98.exe code at 0x421942.

Native address range: 0x421942 .. 0x4223f3 (exclusive end), 2738 addresses,
86 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00421942(int *param_1, undefined4 param_2,
                   undefined4 param_3, int param_4, int param_5)
                   [stdcall, RET 0x14]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x74; PUSH EBX/ESI/EDI.
Locals (Ghidra names): local_c @ EBP-0x8, local_10 @ EBP-0xc,
                   local_14 @ EBP-0x10, fVar1 @ EBP-0x14, fVar25 @ EBP-0x18,
                   fVar14 @ EBP-0x1c, fVar13 @ EBP-0x20, fVar27 @ EBP-0x24,
                   fVar2 @ EBP-0x2c, iVar12 @ EBP-0x30, iVar15 @ EBP-0x34,
                   slot -0x38 (SETLE flag, then FPU CW, then local_3c),
                   fVar8/abs @ EBP-0x3c, bVar22 @ EBP-0x40, fVar11 @
                   EBP-0x44, iVar21 @ EBP-0x48, ptr @ EBP-0x4c,
                   slot -0x50 (fVar9 then local_54 counter), fVar6 @
                   EBP-0x54, local_38 @ EBP-0x58, local_64 @ EBP-0x60,
                   fVar10 @ EBP-0x64, fVar24 @ EBP-0x68, fVar4 @ EBP-0x6c,
                   fVar5 @ EBP-0x70, local_78 @ EBP-0x74.
Semantics:         final stage of the viscous closure chain
                   (viscous_closure_setup -> viscous_station_table_build ->
                   viscous_limit_growth_solve -> this function).  Zeros the
                   boundary table, seeds the limit value from the
                   phase-selector state, optionally inserts a new element
                   row at the sweep-rate break point, then marches across
                   the elements running an inner fixed-point iteration
                   (x87-wait evaluations + convergence-window test) writing
                   march positions, results, ratios and geometry trace bits
                   per element.  selector_cell values 1/2 dispatch the
                   per-element scratch store to mode1_out_row /
                   mode2_out_row.
Globals touched (native address in comments; registry names reused):
  float32 runtime cells:
    flow_state_scalar @ 0xd8cb80    march formula seed (registry)
    flow_state_aux @ 0xd8cb90       fVar13 source (new name)
    march_coeff_a @ 0x1dc3994       fVar14 source (new name)
    prev_limit_value @ 0x1dc391c    limit carry (in/out; new name)
    limit_scale_cell @ 0x1dc3918    guarded-limit operand (new name)
    limit_floor_cell @ 0x1dc3908    clamped against 0x47a528 (new name)
    prev_step_magnitude @ 0x1dc3988 abs/min seed (registry)
    station_gate_value @ 0x678508   march gate value (registry)
    phase_selector @ 0x1dc39cc      selects the local_c/local_14 seed
                                    state (registry)
    march_flag_cell @ 0x48b88c      per-element slope/intercept cell
                                    (written; new name)
    march_pos_prev @ 0x48b884       previous march position (written; new)
    march_position @ 0x48b888       current march position (written; new)
  int32 cells:
    primary_group_count @ 0xd88e84  first element index (registry)
    element_work_count @ 0xd88ee0   element count (registry)
    secondary_group_count @ 0xd88e88  one-shot marker (written; registry)
    sort_chain_carry @ 0xd88ec8     set -1 on the guard path (written; new)
  float32 arrays (element 0 = named address):
    insert_scratch @ 0x67887c       sweep-rate break scan table (registry)
    boundary_table @ 0xd8923c       zeroed/seeded boundary values (registry)
    boundary_table_prev @ 0xd89238  alias, one element below (new name)
    drag_normalization_cell @ 0xd8955c  element weight row (registry name;
                                    walked as an array here)
    arc_cumulative_row @ 0x678b9c   cumulative arc row (new name)
    arc_prev_row @ 0x678b98         arc row, one below (new name)
    radius_numerator_row @ 0x67a94c radius numerator row (new name)
    radius_row @ 0xd893cc           radius/denominator row (new name)
    march_position_row @ 0xd8a9a8   per-element march position (new name)
    element_limit_store @ 0xd8a9ac  (registry)
    spacing_ratio_row @ 0xd8ab3c    (registry)
    end_correction_row @ 0xd8acc8   final-element correction (new name)
    march_result_row @ 0xd8accc     per-element march result (new name)
    end_value_lo @ 0xd8ae54 / end_value_hi @ 0xd8ae58  final blend ends
                                    (new names)
    element_ratio_store @ 0xd8ae5c  (registry)
    geometry_trace_row @ 0xd8b630   int32 trace row (registry)
    geometry_trace_bits @ 0xd8b62c  raw-dword bits row (float bits of
                                    2*fVar4 stored; new name)
  .data float constants (raw DAT_ kept; zero-init placeholders per
  convention): the 0x47a4b0..0x47a508 constant bank, visc_const_510 @
  0x47a510, fill_constant @ 0x47a530, zero_const_f32 @ 0x47a538,
  DAT_0047a52c (0.5f; registry: round_divisor).
Calls:             math_wait_stub_op24 (0x4504ff, polished),
                   sqrt_wait_stub (0x44c058, polished),
                   math_wait_stub_op19 (0x44c076, polished).
Callers:           0x419cb9 (viscous_closure_chain).

Translation notes (preserved verbatim from the raw translation):
- Every branch site was verified against the address-annotated
  disassembly: 0x42198b, 0x4219af, 0x4219d9, 0x421a78, 0x421a9e,
  0x421b0b/0x421b26/0x421b39/0x421b57/0x421b73, 0x421b7d,
  0x421ba1..0x421c11, 0x421c7b, 0x421cff..0x421d89, 0x421db6, 0x421f6a,
  0x422020/0x422034, 0x422068, 0x4220fc, 0x4221af/0x4221c5/0x4221d1,
  0x4221fc/0x422216, 0x422266/0x422282/0x422296, 0x422375.  Ghidra's
  pseudo matches the native CFG at all of them (e.g. 0x4220fc JP skips
  the DAT_0048b888 = 0x47a4ec store, which therefore executes iff
  DAT_0048b888 <= DAT_0047a538 — exactly Ghidra's `x < c != (x == c)`
  idiom for ordered x <= c).
- The min-loop (0x421ced..0x421d8b) is a running MIN of successive
  differences of boundary_table[insert_index..element_work_count], seeded
  with fVar25 = 0x47a510 and fVar28 = boundary_table_prev[insert_index];
  the native unrolls by 4 but the group-end state equals the
  element-at-a-time remainder form used below (each FCOM/JNZ family
  branch keeps the smaller value).
- Slot reuse in the native frame ([EBP-0x38] = SETLE flag, then FPU CW,
  then local_3c; [EBP-0x50] = fVar9 temp then the local_54 convergence
  counter) is modelled with distinct Python locals named by role.
- Dead x87 values (Ghidra ffree() renderings) are kept as `_dead_*`
  lines: 0x421da5-0x421e11 and 0x421e21-0x421e2d.
- x87 stack housekeeping follows the FSTP ST(k) keep-copy semantics
  (store ST0 into ST(k), pop: new ST0 keeps ST0's value, old ST(1..k)
  are lost/shifted), verified against FUN_0042101d's hypot chain and
  this function's blend block.
- **Ghidra gap (assembly authoritative):** the [EBP-0x64] overwrite at
  0x4220a9-0x4220d1 is not rendered by the pseudo; the slot receives
  fVar10_new = (0x47a530 - fVar6*0x47a4f4 + fVar9*0x47a4f8*fVar6) *
  fVar24 (fVar24 = the line-253 blend result), and it is the multiplier
  of march_position in math_wait_stub_op19's ST0 argument (0x42211c reads
  [EBP-0x64]).  Modelled as `fVar10_new` below.
- The fVar24 blend direction at 0x422066 (FDIVRP: ST1 = ST0/ST1) yields
  (fVar14*fVar9)/denom, matching Ghidra's line 253; the flat .asm.txt
  text "FDIV ST0,ST1" at 0x422059 is the correct decode for the
  denominator term (the annotated rea listing shows ST2 there; the
  operand-source pattern [EBP-0x64],[0x47a508],[EBP-0x68] matches
  Ghidra's formula in both readings, and ST1 is the only decode
  consistent with the verified stack state).
- insert_index uses TRUNC-toward-zero rounding (FNSTCW/OR 0xc00/FLDCW/
  FISTP, 0x421c26-0x421c4f); Python int() matches.
- sqrt_wait_stub's ST0 argument at 0x422226-0x422228 is the clamped
  fVar30 + 0x47a4c4 (FADD [0x47a4c4] immediately precedes the CALL);
  Ghidra renders it no-arg; the arg is passed explicitly per slice
  convention for ST0-arg intrinsics.  The two sqrt_wait_stub calls at
  0x421e19/0x421e30 have no ST0 arg (stack empty after FSTP ST1).
- bVar22 is the native frame local [EBP-0x40]; the insertion predicate
  0x421f53-0x421f6a reads it, so the same value is threaded into
  _march_tail_loop as a parameter.
- geometry_trace_bits holds raw dwords: 0x42236f stores the float32 bits
  of 2*fVar4 (struct bit-conversion); 0x4223e4 copies an int32 from
  geometry_trace_row[iVar12].
- x87 float10 modelled as Python float (binary64); long chains may differ
  from native 80-bit results by a few ulp.


Moved from the flat ``port_sync/FUN_00421942.py`` to
``pansym/viscous/viscous_element_march_solve.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00421942.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

from pansym.native.math_wait_stub_op24 import math_wait_stub_op24  # native 0x4504ff (polished)
from pansym.native.crtmath import sqrt_wait_stub       # native 0x44c058 (polished)
from pansym.native.crtmath import math_wait_stub_op19  # native 0x44c076 (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F32:
    """One float32 slot; models a dword global or stack cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


class _I32:
    """One signed 32-bit slot; models an int32 cell."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32Arr:
    """Sparse float32 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    """Sparse int32 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


def _f32_bits(x: float) -> int:
    """float32 bit pattern for a raw dword store."""
    return struct.unpack("<i", struct.pack("<f", float(x)))[0]


# Scalar globals at their native addresses.
flow_state_scalar = _F32()       # @ 0xd8cb80
flow_state_aux = _F32()          # @ 0xd8cb90
march_coeff_a = _F32()           # @ 0x1dc3994
prev_limit_value = _F32()        # @ 0x1dc391c (written)
limit_scale_cell = _F32()        # @ 0x1dc3918
limit_floor_cell = _F32()        # @ 0x1dc3908 (written)
phase_selector = _SI32(0x1DC39CC)          # @ 0x1dc39cc (arena-backed: shared native cell)
prev_step_magnitude = _F32()     # @ 0x1dc3988
station_gate_value = _F32()      # @ 0x678508
DAT_0047a50c = _F32()            # @ 0x47a50c (.data constant)
fill_constant = _F32()           # @ 0x47a530 (0.0f constant)
DAT_0047a520 = _F32()            # @ 0x47a520 (.data constant)
DAT_0047a51c = _F32()            # @ 0x47a51c (.data constant)
DAT_0047a518 = _F32()            # @ 0x47a518 (.data constant)
DAT_0047a514 = _F32()            # @ 0x47a514 (.data constant)
visc_const_510 = _F32()          # @ 0x47a510 (registry name)
DAT_0047a528 = _F32()            # @ 0x47a528 (.data constant)
DAT_0047a524 = _F32()            # @ 0x47a524 (.data constant)
zero_const_f32 = _F32()          # @ 0x47a538 (0.0f constant)
DAT_0047a52c = _F32()            # @ 0x47a52c (0.5f; registry: round_divisor)
DAT_0047a500 = _F32()            # @ 0x47a500 (.data constant)
DAT_0047a504 = _F32()            # @ 0x47a504 (.data constant)
DAT_0047a508 = _F32()            # @ 0x47a508 (.data constant)
DAT_0047a4fc = _F32()            # @ 0x47a4fc (.data constant)
DAT_0047a4f8 = _F32()            # @ 0x47a4f8 (.data constant)
DAT_0047a4f4 = _F32()            # @ 0x47a4f4 (.data constant)
DAT_0047a4f0 = _F32()            # @ 0x47a4f0 (.data constant)
DAT_0047a4ec = _F32()            # @ 0x47a4ec (.data constant)
DAT_0047a4e8 = _F32()            # @ 0x47a4e8 (.data constant)
DAT_0047a4e4 = _F32()            # @ 0x47a4e4 (.data constant)
DAT_0047a4e0 = _F32()            # @ 0x47a4e0 (.data constant)
DAT_0047a4dc = _F32()            # @ 0x47a4dc (.data constant)
DAT_0047a4d8 = _F32()            # @ 0x47a4d8 (.data constant)
DAT_0047a4d4 = _F32()            # @ 0x47a4d4 (.data constant)
DAT_0047a4d0 = _F32()            # @ 0x47a4d0 (.data constant)
DAT_0047a4cc = _F32()            # @ 0x47a4cc (.data constant)
DAT_0047a4c8 = _F32()            # @ 0x47a4c8 (.data constant)
DAT_0047a4c4 = _F32()            # @ 0x47a4c4 (.data constant)
DAT_0047a4c0 = _F32()            # @ 0x47a4c0 (.data constant)
DAT_0047a4bc = _F32()            # @ 0x47a4bc (.data constant)
DAT_0047a4b8 = _F32()            # @ 0x47a4b8 (.data constant)
DAT_0047a4b4 = _F32()            # @ 0x47a4b4 (.data constant)
DAT_0047a4b0 = _F32()            # @ 0x47a4b0 (.data constant)
march_flag_cell = _F32()         # @ 0x48b88c (written)
march_pos_prev = _F32()          # @ 0x48b884 (written)
march_position = _F32()          # @ 0x48b888 (written)
primary_group_count = _SI32(0xD88E84)     # @ 0xd88e84 (arena-backed: shared native cell)
element_work_count = _SI32(0xD88EE0)      # @ 0xd88ee0 (arena-backed: shared native cell)
secondary_group_count = _SI32(0xD88E88)   # @ 0xd88e88 (written) (arena-backed: shared native cell)
sort_chain_carry = _SI32(0xD88EC8)        # @ 0xd88ec8 (written) (arena-backed: shared native cell)

# Array globals (element 0 = named native address).
insert_scratch = _SF32Arr(0x67887C)            # @ 0x67887c (arena-backed: shared native array)
boundary_table = _SF32Arr(0xD8923C)            # @ 0xd8923c (arena-backed: shared native array)
boundary_table_prev = _SF32Arr(0xD89238)  # @ 0xd89238 (arena-backed: shared native array)
arc_cumulative_row = _SF32Arr(0x678B9C)    # @ 0x678b9c (arena-backed: shared native array)
arc_prev_row = _SF32Arr(0x678B98)                # @ 0x678b98 (arena-backed: shared native array)
radius_numerator_row = _SF32Arr(0x67A94C)  # @ 0x67a94c (arena-backed: shared native array)
radius_row = _SF32Arr(0xD893CC)                    # @ 0xd893cc (arena-backed: shared native array)
march_position_row = _SF32Arr(0xD8A9A8)    # @ 0xd8a9a8 (arena-backed: shared native array)
element_limit_store = _SF32Arr(0xD8A9AC)  # @ 0xd8a9ac (arena-backed: shared native array)
spacing_ratio_row = _SF32Arr(0xD8AB3C)      # @ 0xd8ab3c (arena-backed: shared native array)
end_correction_row = _SF32Arr(0xD8ACC8)    # @ 0xd8acc8 (arena-backed: shared native array)
march_result_row = _SF32Arr(0xD8ACCC)        # @ 0xd8accc (arena-backed: shared native array)
end_value_lo = _SF32Arr(0xD8AE54)                # @ 0xd8ae54 (arena-backed: shared native array)
end_value_hi = _SF32Arr(0xD8AE58)                # @ 0xd8ae58 (arena-backed: shared native array)
element_ratio_store = _SF32Arr(0xD8AE5C)  # @ 0xd8ae5c (arena-backed: shared native array)
geometry_trace_row = _SI32Arr(0xD8B630)    # @ 0xd8b630 (arena-backed: shared native array)
geometry_trace_bits = _SI32Arr(0xD8B62C)  # @ 0xd8b62c (raw dwords) (arena-backed: shared native array)

# Constant read at 0x421999 for local_14's initial value (0x47a534).
# UNRESOLVED: export artifacts give no initializer; modelled as 0.0f
# (the 0x47a5xx constant bank is zero-initialised data in this image).
DAT_0047a534 = 0.0


def viscous_element_march_solve(
    selector_cell: _I32,
    opaque_param_2,
    opaque_param_3,
    mode1_out_row,
    mode2_out_row,
) -> None:
    """Mirror of 0x421956..0x4223eb.

    selector_cell: _I32-like cell (native int* selector; values 1/2
                   dispatch the per-element scratch store).
    opaque_param_2/opaque_param_3: unused opaque native values.
    mode1_out_row/mode2_out_row: sequence-likes (native float* raw bases;
                   written at index iVar21-1 when *selector == 1 / == 2).
    """
    # ---- 0x421948-0x42198b: zero 100 floats at 0xd89240 (25 x 4) ----
    for grp in range(25):
        b = _i32(1 + grp * 4)          # 0xd89240 = element 1 of 0xd8923c
        boundary_table[b] = zero_const_f32.value
        boundary_table[b + 1] = zero_const_f32.value
        boundary_table[b + 2] = zero_const_f32.value
        boundary_table[b + 3] = zero_const_f32.value

    # ---- 0x42198d-0x4219c0: limit carry / insert_index / march seed ----
    limit_carry = prev_limit_value.value       # @ EBP-0x8
    insert_index = element_work_count.value    # @ EBP-0xc
    march_seed = DAT_0047a534                  # @ EBP-0x10
    if phase_selector.value == 0:
        limit_carry = limit_scale_cell.value
        march_seed = fill_constant.value

    # 0x4219c3-0x4219e5: if (limit_floor < 0x47a52c) limit_floor = 0x47a528
    if limit_floor_cell.value < DAT_0047a52c.value:
        limit_floor_cell.value = DAT_0047a528.value

    # ---- 0x4219e7-0x421a75: shared coefficients ----
    fVar24 = flow_state_scalar.value       # ST1 seed (Ghidra fVar24)
    secondary_group_count.value = 0
    iVar15 = _i32(element_work_count.value - primary_group_count.value) + 1
    iVar12 = primary_group_count.value     # @ EBP-0x30
    fVar14 = march_coeff_a.value           # @ EBP-0x1c
    fVar13 = flow_state_aux.value          # @ EBP-0x20
    fVar1 = (fVar24 - fill_constant.value) * DAT_0047a52c.value  # EBP-0x14
    fVar25 = fVar24 * DAT_0047a52c.value
    fVar26 = fVar13 * fVar13
    fVar27 = fVar25 * fVar26               # @ EBP-0x24
    fVar2 = fVar1 * fVar26 + fill_constant.value               # @ EBP-0x2c

    # ---- 0x421a78 (JNZ 0x421ada iff iVar15 <= 0): first pass ----
    if 0 < iVar15:
        for i in range(iVar12, _i32(iVar12 + iVar15)):
            if DAT_0047a524.value <= insert_scratch[i]:
                fVar28 = math_wait_stub_op24()
                boundary_table[i] = (fVar28 - fill_constant.value) / fVar27

    # ---- 0x421ada-0x421b4d: fVar8 (ABS(min)) and bVar22 ----
    fVar8 = prev_step_magnitude.value
    if fill_constant.value < fVar8:
        fVar8 = fill_constant.value
    fVar8 = abs(fVar8)                     # FABS -> @ EBP-0x3c
    if zero_const_f32.value <= prev_step_magnitude.value:
        bVar22 = 1 if selector_cell.value == 2 else 0
    else:
        bVar22 = 1 if selector_cell.value == 1 else 0

    # ---- 0x421b4d-0x421b73: early dispatch to LAB_00421e6e ----
    if bVar22 == 1 or (fill_constant.value < limit_floor_cell.value):
        _march_tail_loop(selector_cell, mode1_out_row, mode2_out_row,
                         iVar12, fVar1, fVar2, fVar13, fVar14, insert_index,
                         fVar8, fVar27, march_seed, bVar22)
        return

    # ---- 0x421b79-0x421c11: search first insert_scratch[i] > limit_floor
    iVar19 = iVar12
    if 0 < iVar15:
        i = iVar12
        remaining = iVar15
        while True:
            if limit_floor_cell.value < insert_scratch[i]:
                iVar19 = i
                break
            i = _i32(i + 1)
            remaining = _i32(remaining - 1)
            if not (0 < remaining):
                iVar19 = i
                break

    # ---- LAB_00421c13: insert_index = ee0 + TRUNC((iVar19-ee0+1) *
    #       ABS(fVar8)) - 1 (0x421c13-0x421c4c) ----
    insert_index = _i32(element_work_count.value + int(
        _i32(_i32(iVar19 - element_work_count.value) + 1) * abs(fVar8))
        - 1)

    # ---- 0x421c6a-0x421cb0: guarded limit_carry recompute ----
    if limit_scale_cell.value < zero_const_f32.value:
        limit_carry = (
            (boundary_table[element_work_count.value]
             - ((fVar13 - DAT_0047a520.value) * DAT_0047a51c.value
                + DAT_0047a520.value) * limit_scale_cell.value)
            - fVar14 * DAT_0047a514.value
        ) + insert_scratch[iVar12] * DAT_0047a518.value

    # ---- 0x421cb3-0x421d8b: min of successive differences ----
    fVar25 = visc_const_510.value
    fVar28 = boundary_table_prev[insert_index]
    cnt = _i32(element_work_count.value - insert_index) + 1
    if 0 < cnt:
        i = insert_index
        while True:
            fVar26 = boundary_table[i]
            fVar29 = fVar26 - fVar28
            if fVar25 < fVar29:
                fVar29 = fVar25
            fVar25 = fVar29
            i = _i32(i + 1)
            fVar28 = fVar26
            cnt = _i32(cnt - 1)
            if not (0 < cnt):
                break
    # LAB_00421d8d: prev_limit_value = fVar25*0x47a52c + limit_carry
    prev_limit_value.value = fVar25 * DAT_0047a52c.value + limit_carry

    # ---- 0x421da5-0x421e11: dead value + math_wait_stub_op24 + limit ----
    _dead_421da5 = fill_constant.value / (
        (fill_constant.value / (fVar24 - fill_constant.value)) * fVar24)
    _rnd = math_wait_stub_op24()
    limit_carry = (fill_constant.value / (fVar2 / _rnd)
                   - fill_constant.value) / fVar1

    # ---- 0x421e19-0x421e68: march_flag_cell ----
    fVar24b = sqrt_wait_stub()             # no ST0 arg (FSTP ST1 precedes)
    _dead_421e21 = fVar2 / (fVar1 * limit_carry + fill_constant.value)
    fVar30 = sqrt_wait_stub()
    march_flag_cell.value = (
        ((station_gate_value.value * fVar24b) / fVar13) * fVar30
        - radius_row[insert_index]
    ) / (arc_cumulative_row[element_work_count.value]
         - arc_cumulative_row[insert_index])

    _march_tail_loop(selector_cell, mode1_out_row, mode2_out_row,
                     iVar12, fVar1, fVar2, fVar13, fVar14, insert_index,
                     fVar8, fVar27, march_seed, bVar22)
    return


def _march_tail_loop(selector_cell, mode1_out_row, mode2_out_row,
                     iVar12, fVar1, fVar2, fVar13, fVar14, insert_index,
                     fVar8, fVar27, march_seed, bVar22):
    """LAB_00421e6e .. 0x4223eb: marching outer loop (native tail)."""
    # 0x421e6e-0x421e97: setup
    limit_carry = DAT_0047a50c.value           # @ EBP-0x8
    local_3c = fill_constant.value             # @ EBP-0x38 (local_3c)
    fVar11 = station_gate_value.value          # @ EBP-0x44
    iVar15 = iVar12
    fVar7 = arc_cumulative_row[iVar12] - arc_prev_row[iVar12]   # @ EBP-0x34

    while True:  # outer do-while (loop-back 0x422375 JNZ 0x421ea3)
        # 0x421ea3-0x421ed9: per-step coefficients
        local_38 = fVar7                   # @ EBP-0x58
        iVar21 = _i32(iVar15 + 1)          # @ EBP-0x48
        fVar9 = (drag_normalization_cell[iVar15]
                 + drag_normalization_cell[iVar21]) \
            * DAT_0047a52c.value           # @ EBP-0x50
        fVar6 = fVar9 * fVar9              # @ EBP-0x54
        fVar3 = arc_cumulative_row[iVar21]
        fVar7 = fVar3 - arc_cumulative_row[iVar15]
        local_64 = (radius_numerator_row[iVar15] / radius_row[iVar15]
                    + radius_numerator_row[iVar21] / radius_row[iVar21]) \
            * DAT_0047a52c.value           # @ EBP-0x60
        fVar10 = fVar2 / (fVar1 * fVar6 + fill_constant.value)  # @ EBP-0x64
        fVar24 = math_wait_stub_op24()     # @ EBP-0x68

        # ---- 0x421f6a (JNZ 0x42203f skips): insertion block ----
        # entered iff NOT bVar22 AND insert_index < iVar21
        if insert_index < iVar21 and not bVar22:
            # 0x421f70-0x421f9a
            fVar30 = (fVar3 - arc_cumulative_row[insert_index]) \
                * march_flag_cell.value + radius_row[insert_index]
            radius_numerator_row[iVar21] = march_flag_cell.value
            radius_row[iVar21] = fVar30
            # 0x421fac-0x421fca: local_64 update
            local_64 = (((radius_numerator_row[iVar15]
                          / radius_row[iVar15])
                         + march_flag_cell.value / fVar30)
                        * DAT_0047a52c.value - local_64) * abs(fVar8) \
                + local_64
            # 0x421fcd-0x421fe3: drag_normalization_cell[iVar21]
            fVar25 = (fVar30 / fVar11) * fVar13
            fVar25 = fVar25 * fVar25
            drag_normalization_cell[iVar21] = fVar25 / (fVar2
                                                      - fVar25 * fVar1)
            # 0x421ff9-0x42203c: boundary_table[iVar21] + mode row stores
            fVar30 = (math_wait_stub_op24() - fill_constant.value) / fVar27
            boundary_table[iVar21] = fVar30
            if selector_cell.value == 1:
                mode1_out_row[iVar21 - 1] = fVar30
            if selector_cell.value == 2:
                mode2_out_row[iVar21 - 1] = fVar30

        # ---- 0x42203f-0x422080: fVar24 blend + first-step init ----
        fVar24 = (fVar14 * fVar9) / (
            ((fVar10 * DAT_0047a504.value)
             / ((fVar10 + DAT_0047a508.value) * fVar24)) * fVar13)
        if iVar15 == iVar12:
            march_pos_prev.value = march_position_row[iVar15]
            march_position.value = march_pos_prev.value

        # ---- 0x422082-0x4220e3: inner-loop constants ----
        iVar18 = 500                         # EBX
        fVar3 = fVar9 * DAT_0047a500.value
        fVar10 = fVar6 * DAT_0047a4fc.value + fill_constant.value
        local_54 = 1                         # @ EBP-0x50 (slot reuse)
        fVar30 = fVar9 * DAT_0047a4f8.value * fVar6
        # 0x4220a9-0x4220d1: [EBP-0x64] overwrite (Ghidra's pseudo does
        # not render this store; formula verified by x87 stack trace with
        # FSTP STk keep-copy semantics — see header notes):
        #   fVar10_new = (fill - fVar6*0x47a4f4 + fVar9*0x47a4f8*fVar6)
        #                * fVar24       (fVar24 = blend result, line 253)
        fVar10_new = (fill_constant.value - fVar6 * DAT_0047a4f4.value
                      + fVar9 * DAT_0047a4f8.value * fVar6) * fVar24
        fVar9 = fVar6 * DAT_0047a4f0.value + fill_constant.value

        # ---- 0x4220e6-0x4222ba: inner iteration do-while ----
        while True:
            # 0x4220e6-0x422104: clamp march_position from above
            if march_position.value <= zero_const_f32.value:
                march_position.value = DAT_0047a4ec.value
            fVar4 = limit_carry * DAT_0047a4e8.value
            # 0x422116-0x422125: math_wait_stub_op19 arg = march_position *
            # ([EBP-0x64] = fVar10_new computed above)
            fVar24 = math_wait_stub_op19(march_position.value * fVar10_new)
            # 0x42212a-0x42216d: fVar24 = fill / ((0x47a4d8 /
            #   (limit_carry^2 + 0x47a4dc) + (fVar24*0x47a4e4 + 0x47a4e0) *
            #   (fVar10 - fVar3*fVar6) + fVar4) - 0x47a4d4)
            fVar24 = fill_constant.value / (
                (DAT_0047a4d8.value / (limit_carry * limit_carry
                                       + DAT_0047a4dc.value)
                 + (fVar24 * DAT_0047a4e4.value + DAT_0047a4e0.value)
                 * (fVar10 - fVar3 * fVar6) + fVar4)
                - DAT_0047a4d4.value)
            fVar4 = fVar24 * fVar24
            # 0x422170-0x422190: fVar5
            fVar5 = ((fill_constant.value
                      / (fill_constant.value - limit_carry * fVar24)
                      + fill_constant.value) * fVar9 - fill_constant.value)
            # 0x422193-0x42219e: local_78 = -(march_position * local_64)
            local_78 = -(march_position.value * local_64)
            # 0x4221a1-0x4221e3: guard + one-time flag
            if DAT_0047a4d0.value <= local_78:
                if insert_scratch[iVar15] < march_seed:
                    local_78 = DAT_0047a4d0.value
                if secondary_group_count.value == 0:
                    sort_chain_carry.value = -1
                    secondary_group_count.value = iVar15
            # 0x4221e3-0x422226: fVar30 = clamp(fVar5*local_78/fVar4,
            #   min 0x47a4c8, max 0x47a4cc) + 0x47a4c4
            fVar30 = (fVar5 * local_78) / fVar4
            if DAT_0047a4cc.value < fVar30:
                fVar30 = DAT_0047a4cc.value
            if fVar30 < DAT_0047a4c8.value:
                fVar30 = DAT_0047a4c8.value
            fVar30 = fVar30 + DAT_0047a4c4.value
            # 0x422226-0x422237: fVar24 = sqrt_wait_stub(fVar30)*0x47a4c0
            #   - 0x47a4bc
            fVar24 = sqrt_wait_stub(fVar30)
            fVar24 = fVar24 * DAT_0047a4c0.value - DAT_0047a4bc.value
            # 0x42223d-0x422249: fVar30 = ABS(fVar24 - limit_carry) /
            #   limit_carry; limit_carry = fVar24
            fVar30 = abs(fVar24 - limit_carry) / limit_carry
            # 0x422249-0x422263: local_3c = (fVar5 + 0x47a4b8 - fVar6) *
            #   local_78 + fVar4; fVar24 = old local_3c
            fVar24 = local_3c
            local_3c = (fVar5 + DAT_0047a4b8.value - fVar6) * local_78 \
                + fVar4
            # 0x422266 (JZ 0x422298 iff local_54 == 1): convergence break
            if local_54 != 1:
                if abs((local_3c - fVar24) / local_3c) \
                        < DAT_0047a4b4.value and \
                        fVar30 < DAT_0047a4b0.value:
                    break
            # 0x422298-0x4222ba: loop step
            local_54 = _i32(local_54 + 1)
            iVar18 = _i32(iVar18 - 1)
            march_position.value = local_3c * DAT_0047a52c.value * fVar7 \
                + march_pos_prev.value
            if not (0 < iVar18):
                break

        # ---- 0x4222c0-0x422375: post-inner updates ----
        march_pos_prev.value = local_3c * fVar7 + march_pos_prev.value
        element_limit_store[iVar21] = march_pos_prev.value
        fVar24 = -(march_position.value * local_64)
        march_position.value = march_pos_prev.value
        march_result_row[iVar15] = (fVar24 * local_38
                                    + fVar7 * march_result_row[iVar15]) \
            / (fVar7 + local_38)
        march_result_row[iVar21] = fVar24
        element_ratio_store[iVar15] = (fVar5 * local_38
                                       + fVar7
                                       * element_ratio_store[iVar15]) \
            / (fVar7 + local_38)
        element_ratio_store[iVar21] = fVar5
        bVar23 = iVar21 == element_work_count.value
        spacing_ratio_row[iVar15] = element_ratio_store[iVar15] \
            * element_limit_store[iVar15]
        geometry_trace_bits[iVar21] = _f32_bits(fVar4 + fVar4)
        iVar15 = iVar21
        if bVar23:
            # 0x42237b-0x4223eb: final-element corrections + return
            ee0 = element_work_count.value
            fVar30 = (fVar7 / local_38) \
                * (end_value_hi[ee0] - end_value_lo[ee0]) \
                + end_value_hi[ee0]
            element_ratio_store[ee0] = fVar30
            march_result_row[ee0] = march_result_row[ee0] \
                * DAT_0047a4b8.value - end_correction_row[ee0]
            spacing_ratio_row[ee0] = fVar30 * element_limit_store[ee0]
            geometry_trace_bits[iVar12] = geometry_trace_row[iVar12]
            return
        # else: fall through to outer loop continuation (0x422375 JNZ
        # 0x421ea3 taken)


FUN_00421942 = viscous_element_march_solve  # legacy alias for callers
