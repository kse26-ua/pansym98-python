"""viscous_limit_eval_callback (FUN_0042131e) — readable translation of
Pansym98.exe code at 0x42131e.

Native address range: 0x42131e .. 0x4214c2 (exclusive end), 420 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042131e(float *param_1, float *param_2,
                   float *param_3, undefined4 *param_4)   [stdcall,
                   RET 0x10: callee cleans the four 4-byte arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x18;
                   locals: poly_val @ EBP-0x4, aux_a @ EBP-0x8, fit_sqrt @
                   EBP-0xc, neg_product @ EBP-0x10, slope @ EBP-0x14,
                   intercept @ EBP-0x18.
Semantics:         evaluation callback passed by code pointer to the
                   bisection driver (bisection_root_solve 0x42112f) and the
                   integration helpers. Evaluates a viscous limit-state
                   polynomial at *x_cell (seeded from lookup_table_y,
                   quadratic_coeff_cell and the bank-B coefficient cells),
                   writes the value through value_out_cell and the auxiliary
                   limit value through aux_out_cell, and sets flag_cell when
                   the input equals the zero pivot (degenerate branch).
Globals touched (native address in comments; registry names reused):
  lookup_table_y @ 0xd89560      squared into the seed polynomial
  element_limit_base @ 0x679820  (x + fill) * poly - fill base shift
  fit_arg_30 @ 0x678530          sqrt-wait input (fit coefficient)
  flow_state_scalar @ 0xd8cb80   dead-chain operand
  fit_ratio_28 @ 0x678528        common formula multiplier
  viscous_unit_factor @ 0x6799b0 unit factor in the product chain
  station_result @ 0x678538      scale base (product seed)
  bank_b_product_b @ 0x678510    common formula divisor
  sweep_rate_cell @ 0x67ac70     |x| vs 0x47a690 selects fit vs formula
  quadratic_coeff_cell @ 0x1dc3aa8  x*x*C + fill polynomial shape
  fill_constant @ 0x47a530       0.0f base constant (registry name)
  zero_const_f32 @ 0x47a538      0.0f equality pivot (registry name)
  aux_equal_value @ 0x47a53c     *aux_out_cell value on the x==0 branch
  DAT_0047a558/55c/554/4b8/550/54c/544/540/52c/548
                                 .data constants (raw DAT_ kept; values are
                                 zero-init placeholders per convention)
Calls:             sqrt_wait_stub (0x44c058, polished); math_wait_stub_op24
                   (0x4504ff, polished).
Callers:           none recorded in index.json for this body; passed as a
                   code pointer by FUN_0041ef0e / FUN_0041c703.

Translation notes (preserved verbatim from the raw translation):
- 0x4213b0-0x4213d6 computes (0xd8cb80-0x47a554)/(0x47a4b8-0xd8cb80*
  0x47a4b8) on the x87 and pops it into a dead register (FSTP ST2);
  Ghidra renders it as an ffree() argument.  Kept as `_dead_*` lines for
  one-to-one mapping; the values have no consumer.
- The equality test 0x421489-0x421491 (FCOMP 0x47a538; TEST AH,0x44;
  JNP 0x4214a8) jumps on EQUAL (ordered), matching Ghidra's
  `if (poly_val == DAT_0047a538)`.
- sqrt_wait_stub / math_wait_stub_op24 argument presence follows the
  assembly: ST0 holds the documented value at each CALL;
  math_wait_stub_op24 is treated as no-arg rand-like per Ghidra and the
  slice convention (a leftover FLD of 0x47a548 sits in ST0 at the second
  call — noted, passed through the result variable only).
- x87 float10 modelled as Python float (binary64).


Moved from the flat ``port_sync/FUN_0042131e.py`` to
``pansym/viscous/viscous_limit_eval_callback.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042131e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.crtmath import sqrt_wait_stub        # native 0x44c058 (polished)
from pansym.native.math_wait_stub_op24 import math_wait_stub_op24   # native 0x4504ff (polished)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F32:
    """One float32 slot; models a dword global or stack/param cell."""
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
# Globals at their native addresses.
lookup_table_y = _F32()        # @ 0xd89560
element_limit_base = _F32()    # @ 0x679820
fit_arg_30 = _F32()            # @ 0x678530
flow_state_scalar = _F32()     # @ 0xd8cb80
fit_ratio_28 = _F32()          # @ 0x678528
viscous_unit_factor = _F32()   # @ 0x6799b0
station_result = _F32()        # @ 0x678538
bank_b_product_b = _F32()      # @ 0x678510
sweep_rate_cell = _F32()       # @ 0x67ac70
quadratic_coeff_cell = _F32()  # @ 0x1dc3aa8
fill_constant = _F32()         # @ 0x47a530 (0.0f constant)
zero_const_f32 = _F32()        # @ 0x47a538 (0.0f constant)
aux_equal_value = _F32()       # @ 0x47a53c (x==0 branch aux value)
DAT_0047a558 = _F32()          # @ 0x47a558 (.data constant)
DAT_0047a55c = _F32()          # @ 0x47a55c (.data constant)
DAT_0047a554 = _F32()          # @ 0x47a554 (.data constant)
DAT_0047a4b8 = _F32()          # @ 0x47a4b8 (.data constant)
DAT_0047a550 = _F32()          # @ 0x47a550 (.data constant)
DAT_0047a54c = _F32()          # @ 0x47a54c (.data constant)
DAT_0047a544 = _F32()          # @ 0x47a544 (.data constant)
DAT_0047a540 = _F32()          # @ 0x47a540 (.data constant)
DAT_0047a52c = _F32()          # @ 0x47a52c (0.5f; registry: round_divisor)
DAT_0047a548 = _F32()          # @ 0x47a548 (.data constant)


def viscous_limit_eval_callback(
    x_cell: _F32,
    value_out_cell: _F32,
    aux_out_cell: _F32,
    flag_cell: _I32,
) -> None:
    """Mirror of 0x42131e..0x4214c0.

    x_cell: _F32-like input cell (evaluation abscissa).
    value_out_cell/aux_out_cell: _F32-like output cells.
    flag_cell: _I32-like cell (native undefined4*; written 0/1).
    """
    # 0x42131e-0x42132f: *param_4 = 0
    flag_cell.value = 0

    # 0x421332-0x421345: poly_val = x*x*quadratic_coeff + fill_constant
    #   (x = lookup_table_y; FLD/FMUL/FMUL/FADD chain)
    x = lookup_table_y.value
    poly_val = x * x * quadratic_coeff_cell.value + fill_constant.value

    # 0x421346-0x421357: aux_a = (element_limit_base + fill)*poly_val - fill
    aux_a = ((element_limit_base.value + fill_constant.value) * poly_val
             - fill_constant.value)

    # 0x421358-0x42135c: FLD fit_arg_30 (ST0 arg); CALL sqrt_wait_stub
    # 0x421361: FSTP [EBP-0xc]  -> fit_sqrt = sqrt_wait_stub(fit_arg_30)
    fit_sqrt = sqrt_wait_stub(fit_arg_30.value)

    # 0x421362-0x42137f: aux_a = (0x47a558 - fit_sqrt*0x47a55c)*aux_a + fill
    aux_a = ((DAT_0047a558.value - fit_sqrt * DAT_0047a55c.value) * aux_a
             + fill_constant.value)

    # 0x421380-0x4213a6: DEAD x87 computation (result popped via FSTP
    # ST1/ST2 into dead registers, consumed by nothing):
    #   (flow_state_scalar - 0x47a554) / (0x47a4b8 - flow_state_scalar *
    #   0x47a4b8)
    _dead_421380 = (flow_state_scalar.value - DAT_0047a554.value) / (
        DAT_0047a4b8.value - flow_state_scalar.value * DAT_0047a4b8.value)

    # 0x4213a7-0x4213b0: rand_a = math_wait_stub_op24()  (FLD ST1/FFREE ST2
    # beforehand is a stack shuffle of dead values)
    rand_a = math_wait_stub_op24()

    # 0x4213b5-0x4213da: loads (Ghidra fVar11..fVar3; kept as locals)
    gain = fit_ratio_28.value
    unit_factor = viscous_unit_factor.value
    scale_base = station_result.value
    denominator = bank_b_product_b.value
    rate = sweep_rate_cell.value

    # 0x4213b5-0x4213da: neg_product = -(gain*unit_factor*scale_base*rand_a)
    #   /denominator/rate   (EBP-0x10; FMUL chain, FCHS, FSTP [EBP-0x10])
    neg_product = -((gain * unit_factor * scale_base * rand_a)
                    / denominator / rate)

    # 0x4213db-0x4213e8: slope = -(aux_a * 0x47a550)
    slope = -(aux_a * DAT_0047a550.value)

    # 0x4213e9-0x4213f3: intercept = fit_sqrt * 0x47a54c
    intercept = fit_sqrt * DAT_0047a54c.value

    # 0x4213f7-0x4213f8: FLD 0x47a548 (ST0 at call); CALL math_wait_stub_op24
    rand_b = math_wait_stub_op24()

    # 0x421403-0x42144e: blend = aux_a*0x47a540 + (poly_val - fill) *
    #   (rand_b*0x47a544 - intercept) * fit_sqrt
    blend = aux_a * DAT_0047a540.value + (
        (poly_val - fill_constant.value)
        * (rand_b * DAT_0047a544.value - intercept)
        * fit_sqrt)

    # 0x42144f-0x421453: poly_val = *param_1
    poly_val = x_cell.value

    # 0x421454-0x421463: value = slope*poly_val + blend
    value = slope * poly_val + blend

    # 0x421464-0x421471: *param_2 = sqrt_wait_stub(neg_product*poly_val) *
    #   value
    sqrt_term = sqrt_wait_stub(neg_product * poly_val)
    value_out_cell.value = sqrt_term * value

    # 0x421472-0x421491: if (poly_val == zero_const_f32) { *param_4 = 1;
    #   *param_3 = aux_equal_value; return; }
    if poly_val == zero_const_f32.value:
        flag_cell.value = 1
        aux_out_cell.value = aux_equal_value.value
        return

    # ---- else branch (0x421492..0x4214a4) ----
    # 0x421492-0x42149f: ST0 at CALL = neg_product*0x47a52c*poly_val (arg)
    aux_sqrt = sqrt_wait_stub(neg_product * DAT_0047a52c.value * poly_val)
    # 0x4214a0-0x4214c0: *param_3 = slope*sqrt_term + (fill/aux_sqrt) *
    #   neg_product * value
    aux_out_cell.value = slope * sqrt_term \
        + (fill_constant.value / aux_sqrt) * neg_product * value
    # 0x4214b5-0x4214c0: epilogue; RET 0x10
    return


FUN_0042131e = viscous_limit_eval_callback  # legacy alias for callers
