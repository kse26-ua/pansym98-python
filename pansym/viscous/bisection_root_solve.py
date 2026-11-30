"""bisection_root_solve (FUN_0042112f) — readable translation of
Pansym98.exe code at 0x42112f.

Native address range: 0x42112f .. 0x42131d (exclusive end), 495 addresses,
18 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042112f(float *param_1, float *param_2,
                   float *param_3, code *param_4, float *param_5,
                   float *param_6, undefined4 param_7)
                   [stdcall, RET 0x1c: callee cleans seven 4-byte args]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x34; PUSH EBX/ESI/EDI;
                   locals: bracket_lo @ EBP-0x4, bracket_hi @ EBP-0x8,
                   initial_budget @ EBP-0xc (int), FPU CW @ EBP-0x10/-0xe,
                   report_cell @ EBP-0x30 (float), report_block[5] @ EBP-0x24
                   (only [0] written: 0).
Semantics:         budget-doubling bisection driver. The evaluation callback
                   (*param_4) writes its result through its first argument;
                   the bracket [bracket_lo, bracket_hi] is halved each inner
                   step, doubling the step budget until
                   ABS(*target - eval_result_cell) < *tolerance or the
                   budget exceeds 0xc8 (error report via the forrtl WRITE
                   entry + format engine).
Globals touched (native address in comments):
  eval_result_cell @ 0x48b894   callback result scratch (registry name
                                segment_slope_length_scratch; callback
                                out-cell in this function)
  eval_aux_cell @ 0x48b898      callback aux scratch (read by callback)
  prev_eval_cell @ 0x48b89c     previous callback result (written here)
  width_divisor @ 0x47a570      scales the log-width into a step budget
  round_divisor @ 0x47a52c      0.5f midpoint/halving constant (registry name)
  zero_const_f32 @ 0x47a538     0.0f product-sign pivot (registry name)
  fill_constant @ 0x47a530      0.0f base constant (registry name; unused here)
  DAT_0047a560 / DAT_0047a568   message-format float cells (raw DAT_ kept)
  DAT_00481738                  opaque format pointer (raw DAT_ kept)
Calls:             (*param_4) — indirect evaluation callback, 4 cdecl args,
                   called twice per inner iteration and once up front;
  math_wait_stub_op1a (0x44c091, polished) — log/scale-like, one float10
                   arg on ST0 ((*hi-*lo)/*step here);
  FUN_00444f80 (0x444f80, pending) — forrtl WRITE entry, 6 cdecl args;
  FUN_004455e0 (0x4455e0, pending) — forrtl format engine, 3 cdecl args.
Callers:           0x41ef0e, 0x41c703 (from index.json).

Translation notes (preserved verbatim from the raw translation):
- The convergence branch was verified against address-annotated
  disassembly: 0x42123d JNP 0x421311 exits iff ABS(...) < *param_5 or
  unordered (C2); Python `abs() <` keeps the ordered semantics, NaN
  continues instead of exiting (edge case, noted).
- The budget-doubling back edge 0x42124d JLE 0x4211a6 re-executes
  `MOV ESI,EDX; MOV EDI,EDX` (counter reset), matching Ghidra's
  `iVar1 = iVar2 * 2; iVar2 = iVar1` re-entry into the inner for.
- math_wait_stub_op1a's argument is present in ST0 at the CALL
  (0x42116c-0x421172: FLD/FSUB/FDIV then CALL); Ghidra's pseudo hides it
  (shows no-arg).  Passed explicitly here, per the slice convention for
  ST0-arg intrinsics.
- initial_budget = trunc-toward-zero of scaled_width/width_divisor: the
  FNSTCW/OR 0xc00/FLDCW/FISTP sequence rounds toward zero; Python int()
  matches.
- x87 float10 modelled as Python float (binary64).


Moved from the flat ``port_sync/FUN_0042112f.py`` to
``pansym/viscous/bisection_root_solve.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042112f.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00444f80(*args):
        raise NotImplementedError("FUN_00444f80 (0x444f80) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004455e0(*args):
        raise NotImplementedError("FUN_004455e0 (0x4455e0) is a pending export")

from pansym.native.crtmath import math_wait_stub_op1a  # native 0x44c091 (polished)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F32:
    """One float32 slot; models a dword global or stack cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


class _Ptr:
    """Opaque pointer slot (e.g. DAT_00481738); value passed through."""
    __slots__ = ("value",)

    def __init__(self, value=None):
        self.value = value


# Globals at their native addresses.
segment_slope_length_scratch = _F32()   # @ 0x48b894 (eval result cell)
eval_aux_cell = _F32()                  # @ 0x48b898
prev_eval_cell = _F32()                 # @ 0x48b89c (written by this function)
width_divisor = _F32()                  # @ 0x47a570
DAT_0047a52c = _F32()                   # @ 0x47a52c (0.5f; registry: round_divisor)
zero_const_f32 = _F32()                 # @ 0x47a538 (0.0f constant)
DAT_0047a560 = _F32()                   # @ 0x47a560
DAT_0047a568 = _F32()                   # @ 0x47a568
DAT_00481738 = _Ptr()                   # @ 0x481738 (opaque)


def bisection_root_solve(
    bracket_lo_cell: _F32,
    bracket_hi_cell: _F32,
    target_cell: _F32,
    eval_callback,
    tolerance_cell: _F32,
    step_cell: _F32,
    callback_context,
) -> None:
    """Mirror of 0x421138..0x42131b.

    bracket_lo_cell/bracket_hi_cell: _F32-like cells (initial bracket ends).
    target_cell/tolerance_cell/step_cell: _F32-like cells (native float*).
    eval_callback: Python callable for the native indirect call (4 args).
    callback_context: opaque value passed through to eval_callback.
    """
    # 0x421138-0x42114e: bracket_lo = *param_1; bracket_hi = *param_2
    bracket_lo = _F32(bracket_lo_cell.value)     # @ EBP-0x4
    bracket_hi = _F32(bracket_hi_cell.value)     # @ EBP-0x8

    # 0x421151-0x421160: (*param_4)(&bracket_lo, &0x48b89c, param_7,
    #                               &0x48b898)
    eval_callback(bracket_lo, prev_eval_cell, callback_context, eval_aux_cell)

    # 0x421163-0x421172: FLD *param_2; FSUB *param_1; FDIV *param_6;
    #                    CALL 0x44c091  (arg in ST0)
    scaled_width = math_wait_stub_op1a(
        (bracket_hi_cell.value - bracket_lo_cell.value) / step_cell.value)
    # 0x421177-0x421183: width_divisor = 0x47a570
    divisor = width_divisor.value
    # 0x421185-0x4211a2: control word 0xc00 (truncate); FISTP;
    #                    initial_budget = (int)TRUNC(scaled_width/divisor);
    #                    EDX = initial_budget + 2
    initial_budget = _i32(int(scaled_width / divisor))   # @ EBP-0xc
    budget = _i32(initial_budget + 2)
    budget_next = budget
    converged = False        # set when the JNP 0x421311 exit is taken
    while True:  # outer do-while; back edge 0x42124d JLE 0x4211a6
        # inner for (; 0 < budget; budget--)  (counter EDI; <=0 skips body,
        # matching 0x4211aa TEST ESI / JLE 0x42121e)
        while 0 < budget:
            # 0x4211ae-0x4211cc: *param_6 = (bracket_lo + bracket_hi) *
            #                    0x47a52c
            step_cell.value = ((bracket_lo.value + bracket_hi.value)
                               * DAT_0047a52c.value)
            # 0x4211d2: (*param_4)(param_6, &0x48b894, param_7, &0x48b898)
            eval_callback(step_cell, segment_slope_length_scratch,
                          callback_context, eval_aux_cell)
            # 0x4211d5-0x4211ff: diff_a = 0x48b894 - *param_3;
            #   product = (0x48b89c - *param_3) * diff_a;
            #   JZ 0x421208 iff product > 0x47a538
            diff_a = segment_slope_length_scratch.value - target_cell.value
            product = (prev_eval_cell.value - target_cell.value) * diff_a
            if zero_const_f32.value < product:
                # 0x421208-0x421213: bracket_hi = *param_6
                bracket_hi.value = step_cell.value
            else:
                # 0x421201-0x421206: bracket_lo = *param_6
                bracket_lo.value = step_cell.value
                # 0x42120a-0x421213: 0x48b89c = 0x48b894
                prev_eval_cell.value = segment_slope_length_scratch.value
            budget = _i32(budget - 1)
        # 0x42121e-0x42123d: if ABS(*param_3 - 0x48b894) < *param_5 -> exit
        # (0x42123d JNP 0x421311; unordered also exits natively)
        if abs(target_cell.value - segment_slope_length_scratch.value) \
                < tolerance_cell.value:
            converged = True
            break
        # 0x421243-0x42124d: budget = budget_next * 2; budget_next = budget;
        #                    loop while budget <= 0xc8
        budget = _i32(budget_next * 2)
        budget_next = budget
        if not (budget <= 0xC8):
            break

    if not converged:
        # ---- error/report path (0x421253..0x42130e) ----
        # 0x421253-0x42126f: report_cell = *param_1; report_block[0] = 0
        report_cell = [bracket_lo_cell.value]   # @ EBP-0x30 (single-slot cell)
        report_block = [0]                      # @ EBP-0x24 (dword, [0] only)
        # 0x421272-0x421288: FUN_00444f80(report_block, 0x12, 0x784ff00,
        #                                 &0x47a568, report_cell, &0x481738)
        FUN_00444f80(report_block, 0x12, 0x784FF00, DAT_0047a568,
                     report_cell, DAT_00481738)
        # 0x42128b-0x4212ad: report_cell = *param_2;
        # FUN_004455e0(report_block, &0x47a568, report_cell)
        report_cell[0] = bracket_hi_cell.value
        FUN_004455e0(report_block, DAT_0047a568, report_cell)
        # 0x4212b0-0x4212cf: report_cell = *param_3; FUN_004455e0(...)
        report_cell[0] = target_cell.value
        FUN_004455e0(report_block, DAT_0047a568, report_cell)
        # 0x4212d2-0x4212f2: report_cell = 0x48b894; FUN_004455e0(...)
        report_cell[0] = segment_slope_length_scratch.value
        FUN_004455e0(report_block, DAT_0047a568, report_cell)
        # 0x4212f5-0x42130e: report_cell = *param_6; FUN_004455e0(...)
        report_cell[0] = step_cell.value
        FUN_004455e0(report_block, DAT_0047a568, report_cell)
    # 0x421311-0x42131b: epilogue; RET 0x1c
    return


FUN_0042112f = bisection_root_solve  # legacy alias for callers
