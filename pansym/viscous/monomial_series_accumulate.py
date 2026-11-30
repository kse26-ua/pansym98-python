"""monomial_series_accumulate (FUN_0042155e) — readable translation of
Pansym98.exe code at 0x42155e.

Native address range: 0x42155e .. 0x42173d (exclusive end), 480 addresses,
26 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042155e(float *param_1, float *param_2,
                   float *param_3, float *param_4, int *param_5, int *param_6)
                   [stdcall, RET 0x18: callee cleans six 4-byte args]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x1c; PUSH EBX/ESI/EDI;
                   locals: inner_count_plus=*param_5+1 @ EBP-0x8,
                   outer_count_plus=*param_6+1 @ EBP-0x4, x @ EBP-0xc,
                   outer counter @ EBP-0x10, row_cursor @ EBP-0x14,
                   power_cursor @ EBP-0x18, scratch @ EBP-0x1c.
Semantics:         monomial-basis series accumulator. Seeds
                   *accumulator_cell with coefficient_row[0], then adds
                   powi_square_multiply(x, i) * coefficient_row[i] terms over
                   either a single loop (count from *inner_count_cell or
                   *outer_count_cell depending on the zero-pivot tests) or a
                   double loop (outer over *outer_count_cell powers of y,
                   inner over *inner_count_cell powers of x) writing
                   zero_const_f32 first in the double-loop case.
Globals touched:   zero_const_f32 @ 0x47a538 (0.0f equality pivot, registry).
Calls:             powi_square_multiply (0x4528d0, polished) — cdecl
                   (float, int) -> float in ST0, x**k by square-and-multiply.
Callers:           0x41ef0e, 0x41c703 (from index.json).

Translation notes (preserved verbatim from the raw translation):
- **Ghidra pseudo discrepancy (branch/body swap), resolved against the
  address-annotated disassembly:** the pseudo attaches loop bodies to the
  wrong guards.  Verified CFG (exact targets):
    * 0x4215b6 JZ 0x4215d0: fVar1 != E goes to 0x4215d0.
    * 0x4215ca JNP 0x421735 (RETURN): only on the fVar1==E path, iff
      *param_4 == E.
    * 0x4215d6 JZ 0x4216f6 / 0x4215f1 JNP 0x4216f6: on the fVar1!=E path,
      *param_6==0 OR *param_4==E enters the block at 0x4216f6
      (count = *param_5, from [EBP-0x8] DEC at 0x4216fc).
    * 0x421602 JZ 0x421649: *param_5!=0 && fVar1!=E enters the nested
      block at 0x421649; otherwise the block at 0x421604
      (count = *param_6, from [EBP-0x4] DEC at 0x421604).
  The pseudo's "block A" (guard (*param_6==0)||(*param_4==E), count
  *param_5) is the code at 0x4216f6, and the pseudo's trailing "block C"
  (count *param_6) is the code at 0x421604.  This translation follows the
  assembly; the pseudo additionally shows the loop bodies with the two
  counts interchanged.
- The equality tests use the TEST AH,0x44 / JNP idiom = jump-if-equal
  (ordered); SETNP BL at 0x4215b1 yields BL = (x == E).
- powi_square_multiply is called cdecl with (float, int) pushed on the
  stack (SUB ESP,8 / two MOV [ESP] stores / ADD ESP,8 after).
- x87 float10 modelled as Python float (binary64).


Moved from the flat ``port_sync/FUN_0042155e.py`` to
``pansym/viscous/monomial_series_accumulate.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042155e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

try:
    from pansym.native.powi_square_multiply import powi_square_multiply  # native 0x4528d0 (polished)
except ImportError:  # transitive dep FUN_0046e42e still pending in another
                     # slice; real import shadows this once that lands
    def powi_square_multiply(*args):
        raise NotImplementedError(
            "powi_square_multiply (0x4528d0) is blocked by a pending "
            "transitive export (FUN_0046e42e)")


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
zero_const_f32 = _F32()    # @ 0x47a538 (0.0f constant)


def monomial_series_accumulate(
    coefficient_row,
    accumulator_cell: _F32,
    x_cell: _F32,
    y_cell: _F32,
    inner_count_cell: _I32,
    outer_count_cell: _I32,
) -> None:
    """Mirror of 0x421567..0x42173b.

    coefficient_row: sequence-like (native float*, walked upward).
    accumulator_cell/x_cell/y_cell: _F32-like cells.
    inner_count_cell/outer_count_cell: _I32-like cells.
    """
    # 0x421567-0x421584: inner_count_plus = *param_5 + 1;
    #                    outer_count_plus = *param_6 + 1;
    #                    *param_2 = param_1[0]
    inner_count_plus = _i32(inner_count_cell.value + 1)    # @ EBP-0x8
    outer_count_plus = _i32(outer_count_cell.value + 1)    # @ EBP-0x4
    accumulator_cell.value = coefficient_row[0]

    # 0x421581-0x42158e: if (*param_5 == 0 && *param_6 == 0) return
    if inner_count_cell.value == 0 and outer_count_cell.value == 0:
        return

    # 0x421594-0x42159d: x = *param_3  (EBP-0xc)
    x = x_cell.value
    E = zero_const_f32.value

    # 0x4215a3-0x4215b6: BL = (x == E); JZ 0x4215d0 iff x != E
    if x == E:
        # 0x4215b8-0x4215ca: if (*param_4 == E) return
        if y_cell.value == E:
            return
        # 0x4215d0-0x4215d6: if (*param_6 == 0) -> inner-count single loop
        if outer_count_cell.value == 0:
            _single_loop_inner_count(coefficient_row, accumulator_cell,
                                     x, inner_count_cell.value)
            return
        # 0x4215dc-0x4215f1 (JNP 0x4216f6 if *param_4 == E) is dead here
        # (*param_4 != E).  0x4215f7: EBX=1 -> outer-count single loop.
        _single_loop_outer_count(coefficient_row, accumulator_cell,
                                 x, outer_count_cell.value)
        return
    else:
        # 0x4215d0-0x4215d6: if (*param_6 == 0) -> inner-count single loop
        if outer_count_cell.value == 0:
            _single_loop_inner_count(coefficient_row, accumulator_cell,
                                     x, inner_count_cell.value)
            return
        # 0x4215dc-0x4215f1: if (*param_4 == E) -> inner-count single loop
        if y_cell.value == E:
            _single_loop_inner_count(coefficient_row, accumulator_cell,
                                     x, inner_count_cell.value)
            return
        # 0x4215f7-0x421602: if (*param_5 == 0) -> outer-count single loop,
        #                    else -> double loop
        if inner_count_cell.value == 0:
            _single_loop_outer_count(coefficient_row, accumulator_cell,
                                     x, outer_count_cell.value)
            return
        _double_loop(coefficient_row, accumulator_cell, x, y_cell.value,
                     inner_count_plus, outer_count_plus)
        return


def _single_loop_outer_count(coefficient_row, accumulator_cell, x, count):
    """0x421604..0x421646: single loop of `count` steps (native count =
    *param_6 on the only path here), coefficient powi_square_multiply(x, i),
    accumulating powi(x,i)*coefficient_row[i] + *param_2."""
    ebx = _i32(count - 1)      # DEC EDI ([EBP-0x4] held *param_6+1)
    if ebx <= 0:
        return                 # JLE 0x421735
    idx = 1                    # EDI = param_1 + 4
    power = 1                  # second powi_square_multiply arg
    while True:                # loop head 0x42161a (do-while)
        term = powi_square_multiply(x, power)
        accumulator_cell.value = term * coefficient_row[idx] \
            + accumulator_cell.value
        idx = _i32(idx + 1)
        power = _i32(power + 1)
        ebx = _i32(ebx - 1)
        if not (0 < ebx):
            break
    # JMP 0x421735 (return)


def _single_loop_inner_count(coefficient_row, accumulator_cell, x, count):
    """0x4216f6..0x421733: single loop of `count` steps (native count =
    *param_5 on both paths here), same accumulation as the outer-count
    loop."""
    ebx = _i32(count - 1)      # DEC EAX ([EBP-0x8] held *param_5+1)
    if ebx <= 0:
        return                 # JLE 0x421735
    idx = 1                    # ESI = param_1 + 4
    power = 1                  # second powi_square_multiply arg
    while True:                # loop head 0x42170b (do-while)
        term = powi_square_multiply(x, power)
        accumulator_cell.value = term * coefficient_row[idx] \
            + accumulator_cell.value
        idx = _i32(idx + 1)
        power = _i32(power + 1)
        ebx = _i32(ebx - 1)
        if not (0 < ebx):
            break
    # fall through to 0x421735 (return)


def _double_loop(coefficient_row, accumulator_cell, x, y,
                 inner_count_plus, outer_count_plus):
    """0x421649..0x4216f4: *param_2 = E; double loop — outer
    outer_count_plus steps (power of y), inner inner_count_plus steps
    (power of x); coefficient powi_square_multiply(y, outer_power) *
    powi_square_multiply(x, inner_power) per term."""
    E = zero_const_f32.value
    accumulator_cell.value = E
    outer = outer_count_plus   # @ EBP-0x10 = *param_6 + 1
    if outer <= 0:
        return                 # JLE 0x421735
    row_cursor = 0             # @ EBP-0x14
    outer_power = 0            # @ EBP-0x18
    while True:                # outer loop head 0x421670 (do-while)
        inner = inner_count_plus   # inner counter = *param_5 + 1
        if 0 < inner:
            element = row_cursor   # element index into coefficient_row
            inner_power = 0        # inner powi_square_multiply arg
            # 0x42167d-0x4216a7: y_term = powi_square_multiply(y,
            #                    outer_power)
            y_term = powi_square_multiply(y, outer_power)
            while True:        # inner loop head 0x4216a2 (do-while)
                # 0x4216a2-0x4216a7: product = coefficient_row[element] *
                #                    y_term
                product = coefficient_row[element] * y_term
                # 0x4216aa-0x4216d1: x_term = powi_square_multiply(x,
                #   inner_power); *param_2 = x_term * product + *param_2
                x_term = powi_square_multiply(x, inner_power)
                element = _i32(element + 1)
                inner_power = _i32(inner_power + 1)
                inner = _i32(inner - 1)
                accumulator_cell.value = x_term * product \
                    + accumulator_cell.value
                if not (0 < inner):
                    break
        # 0x4216d5-0x4216ee: row_cursor += inner_count_plus;
        #                    outer_power++; outer--
        row_cursor = _i32(row_cursor + inner_count_plus)
        outer_power = _i32(outer_power + 1)
        outer = _i32(outer - 1)
        if not (0 < outer):
            break
    # JMP 0x421735 (return)


FUN_0042155e = monomial_series_accumulate  # legacy alias for callers
