"""spacing_table_fill_fraction (FUN_00441531) — spacing-table fill with a
fraction scale, followed by endpoint normalization and two forrtl trace
records.

Native address range: 0x441531 .. 0x441690 (exclusive end), 351 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00441531(double *param_1, double *param_2,
                   int *param_3)  [cdecl, RET 0xc]
Callers:           0x42b357 (input card dispatch: mod-100 spacing arm).
Callees:           FUN_00444f80 (0x444f80, forrtl trace-open/WRITE entry,
                   pending export — guarded); FUN_0044c007
                   (0x44c007, math_wait_stub_op15, polished); FUN_004455e0
                   (0x4455e0, forrtl format engine, pending export —
                   guarded).
Constants:         double@0x47ab50/54 = 0.0, double@0x47ab40 = 1.0,
                   double@0x47ab38 = 0.5 (prior bank), double@0x47abc0 =
                   UNRESOLVED runtime value (see FUN_0042f99e).

Semantics (preserved from the raw translation):
- Fill loop (0x441568..0x441590): the accumulator local_14 starts at
  0.0 and += 1.0 (_DAT_0047ab40) per row; the ST0 argument of
  FUN_0044c007 is local_14 * 0x47abc0 * *param_2 / (count - 1)
  (FILD loads the CONSTANT cell [EBP-4] = count-1 each iteration;
  FDIVR ST0,ST1 = ST1/ST0).  Per iteration-6 convention the ST0 arg is
  passed positionally.  Result: table[row] = RN53(1.0 - fcos64(arg)) *
  0.5 — the FSUBR consumes the 64-bit-significand FCOS ST0 un-rounded
  (PC=53 rounds the exact difference once; FMUL 0.5 exact), same model
  as FUN_00441690 (cycle-21 evidence validation/debug/
  panel2_rot_20261126/).
- Normalise loop: span = table[count-1] - table[0] (denominator,
  FDIV per element, count iterations via the do-while).  Both loops are
  skipped entirely when count <= 0.
- The tail slot repacks (local_34 = CONCAT44(local_34.hi, 8), local_38,
  local_40, local_3c) are stack-slot noise not consumed by either
  callee (the second FUN_00444f80 takes &local_44); translated
  literally for line mapping.
- float10 modelled as binary64.
- UNRESOLVED: _DAT_0047abc0 (0x47abc0) runtime value.


Moved from the flat ``port_sync/FUN_00441531.py`` to
``pansym/geometry/spacing_table_fill_fraction.py`` (deep-refactor step 20,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00441531.py``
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
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0 as trace_emit_record  # 0x4455e0
except ImportError:
    def trace_emit_record(*args):
        raise NotImplementedError(
            "FUN_004455e0 (0x4455e0) is a pending export")
from pansym.geometry.spacing_table_fill import _one_minus_fcos64_half  # shared 64-bit-FCOS chain

C_ZERO = 0.0             # double @ 0x47ab50 (hi dword 0x47ab54)
C_ONE = 1.0              # double @ 0x47ab40
C_HALF = 0.5             # double @ 0x47ab38 (banked in FUN_004338c5)
C_47ABC0 = 3.14159265389793    # double @ 0x47abc0 (image .rdata; verified via pe_image.read_va)

try:
    from pansym.runtime.forrtl.wseq_lis_acquire import _Ref  # shared opaque-address marker
except ImportError:  # pragma: no cover - raw module fallback
    class _Ref:
        __slots__ = ("addr", "note")

        def __init__(self, addr, note=""):
            self.addr = addr
            self.note = note

T_0047ABB8 = _Ref(0x0047abb8)    # forrtl format string @ 0x47abb8
T_0047AB18 = _Ref(0x0047ab18)    # forrtl format string @ 0x47ab18
T_0047ABA8 = _Ref(0x0047aba8)    # forrtl format string @ 0x47aba8
T_004836E4 = _Ref(0x004836e4)    # @ 0x4836e4
T_004836D0 = _Ref(0x004836d0)    # @ 0x4836d0


def _cell0(cell):
    """Read a by-reference scalar cell: callers pass either a one-element
    list ([0] convention) or a small object with a .value attribute
    (_Cell32/_F64 convention) — both are native &cell renderings."""
    try:
        return cell[0]
    except TypeError:
        return cell.value


def spacing_table_fill_fraction(table, fraction, count_cell) -> None:
    """Mirror of 0x441531..0x44168f (cdecl, RET 0xc).

    Fills table[0..count) with the (1 - f(i * C_47ABC0 * fraction /
    (count-1))) * 0.5 profile, then normalizes the filled range into
    [0, 1] by its endpoints, then emits two forrtl trace records.
    """
    count = _cell0(count_cell)
    count_m1 = count + -1                      # local_8 @ EBP-4 (FILD cell)
    rows_remain = 0 < count                    # bVar2
    saved_count = count                        # local_c
    if rows_remain:
        accumulator = C_ZERO                   # local_14 @ EBP-0x10
        for row in range(count):
            # 0x441590: FDIVR -> product / (count-1) is the ST0 arg
            st0_arg = (accumulator * C_47ABC0 * _cell0(fraction)) / count_m1
            math_wait_stub_op15(st0_arg)   # op-code slot side effects; the
            # native ST0 result is the 64-bit-significand FCOS consumed
            # un-rounded by the FSUBR (same defect class as FUN_00441690;
            # cycle-21 evidence validation/debug/panel2_rot_20261126/)
            table[row] = _one_minus_fcos64_half(st0_arg)
            accumulator += C_ONE
    first = table[0]                           # dVar1
    span = table[saved_count + -1] - first     # fVar5 (normal denominator)
    i = saved_count                            # iVar4
    slot = 0                                   # pdVar3
    # 0x4415c7..0x4415d3: do { i--; a[i] = (a[i]-first)/span;
    #                         rows_remain = 0 < i; slot++; } while (rows_remain)
    while rows_remain:
        i = i + -1
        table[slot] = (table[slot] - first) / span
        rows_remain = 0 < i
        slot = slot + 1
    packed = _cell0(fraction)                       # local_34
    unit = [0]                                 # local_2c (forrtl unit cell)
    # 0x4415e4: FUN_00444f80(unit, 0x42, 0x784ff00, 0x47abb8,
    #                        &packed, 0x4836e4)
    trace_open_record(unit, 0x42, 0x784ff00, T_0047ABB8, [packed],
                      T_004836E4, 0)
    # 0x441603: FUN_004455e0(unit, 0x47ab18, &packed)
    trace_emit_record(unit, T_0047AB18, [packed])
    clamped = saved_count                      # local_38
    if saved_count < 0:
        clamped = 0
    table_ptr = table                          # local_40
    unit[0] = 0
    record_flag = 1                            # local_44
    spare_flag = 1                             # local_3c
    # 0x44161c: local_34 = CONCAT44(local_34.hi, 8) (dead slot repack)
    packed = (packed, 8)
    # 0x44163c: FUN_00444f80(unit, 0x42, 0x784ff00, 0x47aba8,
    #                        &local_40, 0x4836d0)
    # Native arg5 is the 20-byte dope vector at EBP-0x40:
    #   {1, table_ptr, 1, clamped_count, 8}   (0x44163e-0x44166a)
    # NOT &record_flag — the printed value count and the data pointer both
    # come from this block (the iolist token 0x47aba8 item class 0x30
    # dereferences it), which is why the table previously echoed as zeros.
    table_base = getattr(table, "_base", 0)    # native [ebp+8] table pointer
    dope = [1, table_base, 1, clamped, 8]      # 20-byte dope vector
    trace_open_record(unit, 0x42, 0x784ff00, T_0047ABA8, [dope],
                      T_004836D0, 0)
    return


FUN_00441531 = spacing_table_fill_fraction  # legacy alias
