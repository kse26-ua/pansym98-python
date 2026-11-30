"""adaptive_quadrature_driver (FUN_00420b8b) — readable translation of
Pansym98.exe code at 0x420b8b.

Native address range: 0x420b8b .. 0x420e49 (exclusive end), 702 addresses,
23 basic blocks (Ghidra 12.2).
Native signature:  float10 adaptive_quadrature_driver(float *param_1,
                   float *param_2, code *param_3, int *param_4)
                   [stdcall, RET 0x10 — callee cleans 4 stack args;
                   float10 result in x87 ST0]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x2c; PUSH EBX/ESI/EDI
                   locals: local_2c[2] @ EBP-0x28, local_24 @ EBP-0x20,
                   local_20 @ EBP-0x1c, local_1c @ EBP-0x18, local_18 @
                   EBP-0x14, local_14 @ EBP-0x10, local_10 @ EBP-0xc,
                   local_c @ EBP-0x8, local_8 @ EBP-0x4
Globals touched (native address in comment):
  float32 constants:
    round_divisor @ 0x47a52c      step-halving multiplier (= 0.5f per
                                  FUN_00406af4 evidence; canonical name from
                                  assemble_network_influence_columns)
    weight_coeff @ 0x47a57c       coefficient on the callback result in the
                                  weighted accumulations
    refinement_ratio_ref @ 0x47a578  denominator of |sum/ref| in the exit
                                  tolerance test
    sum_scale @ 0x47a574          divisor of the accumulated sum in the
                                  return value
    result_scale @ 0x47a554       final normalizer of the return value
    zero_const_f32 @ 0x47a538     f32 0.0 constant (sum initializer; also
                                  the zero-comparison pivot elsewhere)
  raw-dword float slots (initial-state dump):
    dump_interval_start @ 0x48ce84  = *param_1
    dump_interval_step  @ 0x48c204  = initial halved interval step
    dump_value_start    @ 0x48c844  = callback(*param_1)
    dump_value_next     @ 0x48cb64  = callback(midpoint)
    dump_integral       @ 0x48c524  = initial weighted integral estimate
    dump_value_end      @ 0x48bbc4  = callback(*param_2)
    dump_value_end_mirror @ 0x48bee4  = callback(*param_2) (element 0 of
                                  the quad_table array; one native space)
  growth tables (element-indexed by the table length fVar4; row fields of
  quad_table are offset +1000/+800/+400/+200/-200 from the walker):
    quad_table @ 0x48bee4         master walker array (pfVar3)
    quad_abscissa_next @ 0x48ce80 new abscissa (x_left + step)
    quad_step_table @ 0x48c200    current step (half of parent's)
    quad_prev_mid @ 0x48c840      previous midpoint abscissa
    quad_value_table @ 0x48cb60   callback value at the new midpoint
    quad_mid_table @ 0x48c520     previous midpoint value (field +400)
    quad_weight_table @ 0x48bbc0  Richardson-style weight combination
    quad_delta_table @ 0x48bee0   per-row increment written back
Calls:             indirect (*param_3) — FUN_00420b41 (0x420b41) at the
                   known call sites; the integrand callback is supplied by
                   the caller, so no module import is needed.
Callers:           FUN_0041bab2 (0x41bab2, friction_drag_integral),
                   FUN_0041ef0e (0x41ef0e)
Ownership note:    this module defines local copies; same-address cells also
                   exist in other modules — the completion audit reconciles
                   shared ownership.

Translation notes (preserved verbatim from the raw translation):
- fVar4 (and its snapshot local_1c, plus counter fVar5) are small INTS in
  float slots (pseudo's 1.4013e-45 = bit pattern 1); modelled as ints.
  Array stores at (int)fVar4 * 4 + base are ELEMENT indices = fVar4.
- local_10 is a raw dword flag: 0.0 bits (0) normally, 0xffffffff (-1 =
  pseudo's "-NAN") on the 199-overflow path; the exit test is
  (local_10 & 1) != 0.
- Entry sequence (0x420b98-0x420ba6): the FLD/FSTP-ST1/FST-ST2 keep idiom
  resolves (per the decompiler's tag analysis, matching the pseudo) to
  local_8 = *param_1 and local_c = (*param_2 - local_8) * round_divisor;
  the Ghidra-rendered FSUB ST0,ST3 operand refers to the saved copies.
- Growth-body guard (0x420c66-0x420c72): FABS; FCOMP; AND AH,0x41; JNP —
  the body is entered iff fVar1 > local_14 OR unordered (NaN); modelled
  with math.isnan.
- Exit check (0x41dde-0x41e02): AND 0x5; JZ exits when
  |fVar7/refinement_ratio_ref| <= |local_18| (equal exits: C3 not in mask);
  NaN (C2 set) does NOT exit — the scale loop continues.
- x87 float10 (80-bit) modelled as Python float (binary64); ABS() in the
  pseudo is FABS.
- x87 queue resolution for caller FUN_0041bab2 (RESOLVED by this
  translation): the driver consumes NO caller x87 queue slots — its float
  arguments arrive via memory pointers and its only x87 contract is the
  single ST0 result (fpu registers are caller-managed scratch per the
  calling-convention rules). Callers keep any queued values underneath the
  returned ST0.


Moved from the flat ``port_sync/FUN_00420b8b.py`` to
``pansym/viscous/adaptive_quadrature_driver.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00420b8b.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct
from typing import Any, Callable, List


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x: float) -> float:
    """Round a Python float to binary32 (models FLD float / FSTP float)."""
    return struct.unpack('<f', struct.pack('<f', x))[0]


class _F32:
    """One float32 slot."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = _f32(value)


class _F32Arr:
    """Sparse float32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def get(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = _f32(v)


# Globals at their native addresses.
round_divisor = _F32()             # @ 0x47a52c  (canonical: round_divisor)
refinement_ratio_ref = _F32()      # @ 0x47a578
weight_coeff = _F32()              # @ 0x47a57c
sum_scale = _F32()                 # @ 0x47a574
result_scale = _F32()              # @ 0x47a554
zero_const_f32 = _F32(0.0)         # @ 0x47a538
# Raw-dword float slots (initial-state dump).
dump_interval_start = _F32()       # @ 0x48ce84
dump_interval_step = _F32()        # @ 0x48c204
dump_value_start = _F32()          # @ 0x48c844
dump_value_next = _F32()           # @ 0x48cb64
dump_integral = _F32()             # @ 0x48c524
dump_value_end = _F32()            # @ 0x48bbc4
dump_value_end_mirror = _F32()     # @ 0x48bee4 (element 0 of quad_table)
# Growth tables (element-indexed by the table length).
quad_abscissa_next = _F32Arr("quad_abscissa_next")  # @ 0x48ce80
quad_step_table = _F32Arr("quad_step_table")        # @ 0x48c200
quad_prev_mid = _F32Arr("quad_prev_mid")            # @ 0x48c840
quad_value_table = _F32Arr("quad_value_table")      # @ 0x48cb60
quad_mid_table = _F32Arr("quad_mid_table")          # @ 0x48c520
quad_weight_table = _F32Arr("quad_weight_table")    # @ 0x48bbc0
quad_delta_table = _F32Arr("quad_delta_table")      # @ 0x48bee0
quad_table = _F32Arr("quad_table")                  # @ 0x48bee4 (walker)


def adaptive_quadrature_driver(
    param_1: _F32,
    param_2: _F32,
    param_3: Callable[[Any], float],
    param_4: List[int],
) -> float:
    """Mirror of 0x420b8b..0x420e48.

    param_1: _F32 — native `float *` interval-start cell (read: *param_1).
    param_2: _F32 — native `float *` interval-end cell (read: *param_2;
             passed to (*param_3)).
    param_3: callback callable — native `code *` (the integrand).
    param_4: 1-element list — native `int *` (incremented on overflow).
    Returns: float (native float10 in ST0).
    """
    # 0x420b98-0x420ba6: entry keep-idiom (see Translation notes):
    #   local_8 = *param_1;
    #   local_c = (*param_2 - local_8) * round_divisor
    fVar4 = 1                 # pseudo 1.4013e-45 (bit pattern 1)
    local_8 = param_1.value
    local_c = _f32((param_2.value - local_8) * round_divisor.value)
    # 0x420ba6-0x420bb0: (*param_3)(&local_8)
    fVar6 = param_3(local_8)
    local_10_cb = _f32(fVar6)     # [EBP-0xc] initial value
    # 0x420bb5-0x420bbd: local_1c = local_8 + local_c; (*param_3)(&local_1c)
    local_1c = _f32(local_8 + local_c)
    fVar6 = param_3(local_1c)
    local_14 = _f32(fVar6)
    # 0x420bc4-0x420bc9: (*param_3)(param_2)
    fVar7 = param_3(param_2)
    # 0x420bcf-0x420bf8: raw dword stores, then local_18 accumulation.
    # NOTE: the FADD [EBP-0xc] at 0x420bf5 reads the CALLBACK RESULT (the
    # slot is zeroed by MOV [EBP-0xc],0 only AFTER, at 0x420bf8).
    dump_interval_start.value = local_8
    dump_interval_step.value = local_c
    dump_value_start.value = local_10_cb
    dump_value_next.value = local_14
    fVar6 = ((local_14 * weight_coeff.value + local_10_cb) + fVar7)
    local_18 = _f32(fVar6 * local_c)
    # 0x420bf8: the local_10 FLAG slot is now zeroed (raw bits).
    local_10 = 0              # raw flag bits (0, or 0xffffffff on overflow)
    dump_integral.value = local_18
    dump_value_end.value = _f32(fVar7)
    dump_value_end_mirror.value = _f32(fVar7)
    quad_table.set(0, _f32(fVar7))
    # 0x420c0d-0x420c1e: local_c = refinement_ratio_ref; scale loop
    local_c = refinement_ratio_ref.value
    while True:
        # ---- 0x420c48 growth pass ----
        while True:
            # 0x420c1e-0x420c48: local_14 = |local_c * local_18|;
            #                   local_1c = fVar4 (snapshot)
            local_14 = abs(_f32(local_c * local_18))
            local_1c = fVar4
            if 0 < fVar4:
                k3 = 0            # pfVar3 walker offset (quad_table base)
                fVar5 = fVar4
                while True:
                    # 0x420c66-0x420c72: FABS; FCOMP; AND AH,0x41; JNP —
                    # body entered iff |elem| > local_14 or NaN.
                    fVar1 = abs(quad_table.get(k3))
                    if (fVar1 > local_14 or math.isnan(fVar1)
                            or math.isnan(local_14)):
                        if 199 < fVar4:
                            # 0x420e12: local_10 = -NAN (0xffffffff);
                            #           *param_4 = *param_4 + 1
                            local_10 = -1     # raw bits 0xffffffff
                            param_4[0] = _i32(param_4[0] + 1)
                            break             # goto LAB_00420d99
                        # ---- 0x420c7e element growth ----
                        fVar4 = fVar4 + 1
                        fVar7 = _f32(quad_table.get(k3 + 1000)
                                     + quad_table.get(k3 + 200))
                        quad_abscissa_next.set(fVar4, fVar7)
                        local_20 = _f32(quad_table.get(k3 + 200)
                                        * round_divisor.value)
                        local_24 = quad_table.get(k3 + 800)
                        quad_step_table.set(fVar4, local_20)
                        quad_prev_mid.set(fVar4, local_24)
                        local_2c = [_f32(fVar7 + local_20)]
                        fVar7 = param_3(local_2c)
                        quad_value_table.set(fVar4, _f32(fVar7))
                        fVar8 = quad_table.get(k3 + 400)
                        quad_mid_table.set(
                            fVar4, quad_table.get(k3 + 400))
                        fVar6 = weight_coeff.value
                        quad_table.set(k3 + 200, local_20)
                        quad_weight_table.set(
                            fVar4,
                            _f32((fVar7 * fVar6 + local_24 + fVar8)
                                 * local_20))
                        local_2c = [_f32(quad_table.get(k3 + 1000)
                                         + local_20)]
                        fVar7 = param_3(local_2c)
                        quad_table.set(k3 + 800, _f32(fVar7))
                        quad_table.set(k3 + 400, local_24)
                        fVar6 = quad_table.get(k3 + -200)
                        fVar7 = _f32((fVar7 * weight_coeff.value
                                      + quad_table.get(k3 + 600)
                                      + local_24) * local_20)
                        quad_table.set(k3 + -200, fVar7)
                        fVar7 = _f32((fVar7 + quad_weight_table.get(fVar4))
                                     - fVar6)
                        local_18 = _f32(local_18 + fVar7)
                        quad_table.set(k3, fVar7)
                        quad_delta_table.set(fVar4, fVar7)
                    fVar5 = fVar5 + -1
                    k3 = k3 + 1
                    if not (0 < fVar5):
                        break
            if not (local_1c < fVar4):
                break
        # ---- LAB_00420d99: sum pass (0x420d99-0x420dda) ----
        fVar7 = zero_const_f32.value
        if 0 < fVar4:
            k3 = 0
            fVar5 = fVar4
            while 3 < fVar5:
                fVar5 = fVar5 + -4
                fVar7 = (fVar7 + quad_table.get(k3)
                         + quad_table.get(k3 + 1)
                         + quad_table.get(k3 + 2)
                         + quad_table.get(k3 + 3))
                k3 = k3 + 4
            while 0 < fVar5:
                fVar7 = fVar7 + quad_table.get(k3)
                fVar5 = fVar5 + -1
                k3 = k3 + 1
        # ---- exit check (0x41dde-0x41e1c) ----
        if (local_10 & 1) != 0:
            return _f32((fVar7 / sum_scale.value + local_18)
                        / result_scale.value)
        # FCOMP |local_18| vs |fVar7/refinement_ratio_ref|; AND AH,0x5; JZ
        # exits when |fVar7/c| <= |local_18| (equality exits: C3 not in the
        # mask); NaN (C2) does NOT exit — the scale step runs again.
        if not (abs(local_18) < abs(fVar7 / refinement_ratio_ref.value)
                or math.isnan(local_18)
                or math.isnan(fVar7)):
            return _f32((fVar7 / sum_scale.value + local_18)
                        / result_scale.value)
        # 0x41e02-0x41e0d: local_c = local_c * round_divisor; loop
        local_c = _f32(local_c * round_divisor.value)


# Legacy alias so callers importing the raw name keep working.
FUN_00420b8b = adaptive_quadrature_driver
