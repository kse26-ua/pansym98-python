"""spacing_table_fill (FUN_00441690) — simple spacing-table fill plus two
forrtl trace records.

Native address range: 0x441690 .. 0x44178f (exclusive end), 255 addresses,
9 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00441690(double *param_1, int *param_2)
                   [cdecl, RET 0x8]
Callers:           0x42f99e, 0x42b357 (negated-count spacing arm).
Callees:           FUN_00444f80 (0x444f80, forrtl trace-open/WRITE entry,
                   pending export — guarded); FUN_0044c007
                   (0x44c007, math_wait_stub_op15, polished).
Constants:         double@0x47ab50/54 = 0.0, double@0x47ab40 = 1.0,
                   double@0x47ab38 = 0.5 (prior bank), double@0x47abb0 =
                   UNRESOLVED runtime value.

Semantics (preserved from the raw translation):
- Fill loop (0x4416bf..0x4416f5): accumulator local_14 starts at 0.0,
  += 1.0 per row; the ST0 argument of FUN_0044c007 is
  local_14 * 0x47abb0 / (count - 1) (FILD loads the CONSTANT cell
  [EBP-8] = count-1 each iteration; FDIVR ST0,ST1 = ST1/ST0).
  Per iteration-6 convention the ST0 arg is passed positionally.
  Result: table[row] = RN53(1.0 - fcos64(arg)) * 0.5 — the FSUBR consumes
  the 64-bit-significand FCOS ST0 un-rounded (PC=53 rounds the exact
  difference once; FMUL 0.5 exact).  Cycle-21 evidence: validation/debug/
  panel2_rot_20261126/ (10/10 native stations; f64-cos model 8/10).
- The tail slot repacks (local_34[0] = 8, local_38, local_40, local_3c)
  are stack-slot noise not consumed by the second FUN_00444f80 (which
  takes &local_44); translated literally for line mapping.
- float10 modelled as binary64.
- UNRESOLVED: _DAT_0047abb0 (0x47abb0) runtime value.


Moved from the flat ``port_sync/FUN_00441690.py`` to
``pansym/geometry/spacing_table_fill.py`` (deep-refactor step 20,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00441690.py``
is now a module-alias transition shim resolving to this
module object."""

try:
    from pansym.native.crtmath import math_wait_stub_op15  # native 0x44c007 (polished)
except ImportError:  # pragma: no cover - raw module fallback
    from pansym.native.crtmath import FUN_0044c007 as math_wait_stub_op15
try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as trace_open_record  # 0x444f80
except ImportError:
    def trace_open_record(*args):
        raise NotImplementedError(
            "FUN_00444f80 (0x444f80) is a pending export")

import struct as _struct
import decimal as _decimal
# Deep-refactor step 18 (ARCHITECTURE 2.11 consolidation):
# _one_minus_fcos64_half (+ C_HALF) moved verbatim to
# pansym/native/crtmath.py; this module re-imports it so existing
# `from FUN_00441690 import _one_minus_fcos64_half` keeps working.
from pansym.native.crtmath import _one_minus_fcos64_half



C_ZERO = 0.0             # double @ 0x47ab50 (hi dword 0x47ab54)
C_ONE = 1.0              # double @ 0x47ab40
C_HALF = 0.5             # double @ 0x47ab38 (banked in FUN_004338c5)
C_47ABB0 = 3.141592653589793    # double @ 0x47abb0 = pi (image .rdata; verified via pe_image.read_va)

try:
    from pansym.runtime.forrtl.wseq_lis_acquire import _Ref  # shared opaque-address marker
except ImportError:  # pragma: no cover - raw module fallback
    class _Ref:
        __slots__ = ("addr", "note")

        def __init__(self, addr, note=""):
            self.addr = addr
            self.note = note

T_0047AB18 = _Ref(0x0047ab18)    # forrtl format string @ 0x47ab18
T_0047ABA8 = _Ref(0x0047aba8)    # forrtl format string @ 0x47aba8
T_00483750 = _Ref(0x00483750)    # @ 0x483750
T_0048373C = _Ref(0x0048373c)    # @ 0x48373c


def _cell0(cell):
    """Read a by-reference scalar cell: callers pass either a one-element
    list ([0] convention) or a small object with a .value attribute
    (_Cell32/_F64 convention) — both are native &cell renderings."""
    try:
        return cell[0]
    except TypeError:
        return cell.value


def spacing_table_fill(table, count_cell) -> None:
    """Mirror of 0x441690..0x44178e (cdecl, RET 0x8).

    Fills table[0..count) with the (1 - f(i * C_47ABB0 / (count-1))) *
    0.5 profile, then emits two forrtl trace records.
    """
    count = _cell0(count_cell)
    count_m1 = count + -1                      # iVar1 @ EBP-8 (FILD cell)
    saved_count = count                        # local_8
    if 0 < count:
        accumulator = C_ZERO                   # local_14 @ EBP-0x10
        for row in range(count):
            # 0x4416e7: FDIVR -> product / (count-1) is the ST0 arg
            st0_arg = (accumulator * C_47ABB0) / count_m1
            math_wait_stub_op15(st0_arg)   # op-code slot side effects; the
            # native ST0 result is the 64-bit-significand FCOS consumed
            # un-rounded by the FSUBR below (see _one_minus_fcos64_half)
            table[row] = _one_minus_fcos64_half(st0_arg)
            accumulator += C_ONE
    # 0x4416fd: FUN_00444f80(unit, 0x42, 0x784ff00, 0x47ab18,
    #                        local_34, 0x483750)  (local_34[0] = count)
    count_slot = [saved_count]                 # local_34
    unit = [0]                                 # local_28 (forrtl unit cell)
    trace_open_record(unit, 0x42, 0x784ff00, T_0047AB18, count_slot,
                      T_00483750, 0)
    clamped = saved_count                      # local_38
    if saved_count < 0:
        clamped = 0
    table_ptr = table                          # local_40
    unit[0] = 0
    record_flag = 1                            # local_44
    spare_flag = 1                             # local_3c
    # native local_34[0] = 8 is stack-slot noise before the second trace
    # call (which passes &local_44); the first write may have consumed the
    # cursor list, so only repack when it still exists.
    if len(count_slot) > 0:
        count_slot[0] = 8
    # 0x44173b: FUN_00444f80(unit, 0x42, 0x784ff00, 0x47aba8,
    #                        &local_40, 0x48373c)
    # Native arg5 is the 20-byte dope vector at EBP-0x40:
    #   {1, table_ptr, 1, clamped_count, 8}   (0x44173d-0x441769)
    # NOT &record_flag — the printed value count and the data pointer both
    # come from this block (the iolist token 0x47aba8 item class 0x30
    # dereferences it), which is why the table previously echoed as zeros.
    table_base = getattr(table, "_base", 0)    # native [ebp+8] table pointer
    dope = [1, table_base, 1, clamped, 8]      # 20-byte dope vector
    trace_open_record(unit, 0x42, 0x784ff00, T_0047ABA8, [dope],
                      T_0048373C, 0)
    return


FUN_00441690 = spacing_table_fill  # legacy alias
