"""friction_drag_integral (FUN_0041bab2) — readable translation of Pansym98.exe
code at 0x41bab2.

Native address range: 0x41bab2 .. 0x41c703 (exclusive end), 3153 addresses,
112 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0041bab2(void)   [cdecl, plain RET]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x74; PUSH EBX/ESI/EDI
                   locals: local_74[2] @ EBP-0x70, local_6c..local_38 @
                   EBP-0x6c..-0x38, local_34 @ EBP-0x30, local_30 @ EBP-0x2c,
                   local_2c[8] @ EBP-0x28, local_c @ EBP-0x8, local_8 @
                   EBP-0x4 (Ghidra names)
Globals touched (native address in comment; float32 cells modelled as
_F32/_F32Arr, int32 cells as _I32):
  int32 scalars:
    primary_group_count @ 0xd88e84   count selector (==0/==1/>1 branches)
    secondary_group_count @ 0xd88e88 fallback row count
    element_work_count @ 0xd88ee0    element count (registry name)
    inner_iteration_count @ 0xd88ee4 inner loop count (divisor / +1 reload)
    trace_detail_level @ 0xd88f14    trace level (CMP 2; > 1 = verbose)
    gated_block_flag @ 0xd88f18      == 1 gates the friction-integral block
    trace_write_flag @ 0x26c5d80     == 1 gates each trace sub-block
  float32 scalars:
    floor_constant @ 0x47a538        lower-bound constant (0.0 modelled)
    drag_normalization_cell @ 0xd8955c   f32; fVar14 = fill_constant /
                                     (d8955c^2 * drag_normalization_aux)
    drag_normalization_aux @ 0x679e5c    f32; second normalization factor
    friction_drag_accumulator @ 0xd8b7bc f32 out (FST at 0x41bfef)
    round_divisor @ 0x47a52c         f32 constant (0.5f per FUN_00406af4
                                     evidence; registry name round_divisor)
    fill_constant @ 0x47a530         f32 constant (0.0 modelled; registry
                                     name fill_constant)
    profile_divisor @ 0x47a714       f32 divisor
    magnitude_scale @ 0x47a4b8       f32 scale constant (registry name)
    profile_offset @ 0x47a710        f32 offset constant
    quadratic_coeff_cell @ 0x1dc3aa8 f32 x^2 coefficient cell
    compressibility_arg_cell @ 0x1dc3ab8  f32; sole argument of
                                     FUN_004504ff (loaded negated before the
                                     CALL in both inner loops)
  float64 scalars:
    one_constant @ 0x47a6a8          double 1.0 (FLD double ptr)
    profile_coeff_a @ 0x47a718       f64 coefficient (FMUL double ptr)
    profile_coeff_b @ 0x47a708       f64 coefficient (FMUL double ptr)
  float32 arrays (index 0 = native base; sparse, BSS-zero):
    element_value_row @ 0xd88f20     registry name; f32 row (swapped with
                                     element_value_row_mirror, indexed with
                                     large strides)
    element_value_row_mirror @ 0x678880  swap partner of element_value_row
    arc_length_row @ 0x678ba0        f32 row dumped in trace block 1
    geometry_trace_row @ 0xd8b630    f32 row dumped in trace block 2
    viscous_coeff_row @ 0xd893d0     f32 row walked in the drag accumulation
    viscous_weight_row @ 0x679cd0    f32 weight row (accumulation)
    group_param_row @ 0xd89564       f32 per-group parameters (stride-10
                                     walker; +0x5DC companion stride)
    group_param_row_b @ 0x678544     f32 per-group parameters (same walker)
    inner_work_row @ 0xd89880        f32 inner-loop work row (stores at
                                     [k4] and [k4-100])
    spacing_ratio_row @ 0xd8ab3c     f32 row consumed by loop 2 (ratio
                                     row[k+100]/row[k])
  Address-only constants (format-string pointers; contents not exported;
  raw DAT_ names kept):
    DAT_0047a698/0x47a580/0x47a720/0x47a568/0x47a560/0x47a5b0 and the
    0x47f9b0..0x47fdcc message-text pointers.
Calls:
  FUN_00444f80 (0x444f80, trace open; pending export),
  FUN_004455e0 (0x4455e0, trace write; pending export),
  FUN_004504ff (0x4504ff, single-float10 ST0 evaluator; pending export),
  FUN_00420b8b (0x420b8b, indirect numerical-integration callback host),
  FUN_00420b41 (0x420b41, callback passed to FUN_00420b8b)
Caller:            FUN_00419cb9 (0x419cb9, viscous_closure_chain)
Ownership note:    this module defines local copies; same-address cells also
                   exist in other closure-chain modules — the completion
                   audit reconciles shared ownership.

Translation notes (preserved verbatim from the raw translation):
- The locals local_8/local_c/local_30/local_34/local_38 hold SMALL INTS in
  float slots (the pseudo's `2.8026e-45`/`1.4013e-45` literals are float
  renderings of the int bit patterns 2 and 1). They are modelled as ints.
- local_30 doubles as a pointer and an int in the native code
  (`local_30 = (float*)((((int)local_30 - (int)local_c) + 10) / 10)`); the
  pointer form is modelled as the ELEMENT INDEX into spacing_ratio_row.
- IDIV modelling: ((int)a + 8) / 10 and friends are signed truncating
  divisions (CDQ; IDIV) — _idiv helper.
- FUN_004455e0 value arguments are raw 32-bit dwords (MOV EAX,[slot]; MOV
  [EBP-0x38],EAX) — passed as int bit patterns (same convention as
  FUN_0041a821.py).
- The FUN_004504ff call sites have their x87 ST0 argument built by
  FLD float [0x01dc3ab8]; FCHS immediately before the CALL in both inner
  loops -> native ST0 arg = -compressibility_arg_cell (asm 0x41c207-0x41c217
  and 0x41c4a6-0x41c4b8). The per-iteration computed value (FSUBR/FADD chain,
  kept via the FSTP-ST1 idiom) stays in the x87 queue; the pseudo models it
  with in_ST2..in_ST6 rotation lines. RESOLVED (via adaptive_quadrature_driver
  at 0x420b8b, polished in the same batch): the driver consumes ZERO
  persistent caller x87 queue slots — its float arguments arrive via memory
  pointers, its internal FLD/FFREE traffic is self-contained, and its only
  x87 contract is the single ST0 result (fpu registers are caller-managed
  scratch). The caller's queued values stay underneath the returned ST0;
  the queue rotation is still mirrored with named locals below (queue
  contents themselves remain model-level artefacts).
- x87 float10 (80-bit) modelled as Python float (binary64); last-ulp
  differences possible (global note).


Moved from the flat ``port_sync/FUN_0041bab2.py`` to
``pansym/viscous/friction_drag_integral.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0041bab2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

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
try:
    from pansym.native.math_wait_stub_op24 import FUN_004504ff  # native 0x4504ff (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004504ff(*args):
        raise NotImplementedError("FUN_004504ff (0x4504ff) is a pending export")
from pansym.viscous.adaptive_quadrature_driver import FUN_00420b8b  # native 0x420b8b (this batch)
from pansym.viscous.friction_integrand_eval import FUN_00420b41  # native 0x420b41 (this batch)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x: float) -> float:
    """Round a Python float to binary32 (models FLD float / FSTP float)."""
    return struct.unpack('<f', struct.pack('<f', x))[0]


def _bits_of_f32(x: float) -> int:
    """Reinterpret a float32 value as int32 bit pattern (raw dword move)."""
    return _i32(struct.unpack("<I", struct.pack("<f", x))[0])


def _idiv(a: int, b: int) -> int:
    """Signed 32-bit truncating division (CDQ; IDIV)."""
    a = _i32(a)
    b = _i32(b)
    q = abs(a) // abs(b)
    return _i32(-q if (a < 0) != (b < 0) else q)


class _I32:
    """One int32 slot (dword)."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32:
    """One float32 slot."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = _f32(value)


class _F64:
    """One double slot (qword / double ptr)."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32Arr:
    """Sparse float32 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def get(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = _f32(v)


# ---- int32 scalar globals ----
primary_group_count = _SI32(0xD88E84)          # @ 0xd88e84 (arena-backed: shared native cell)
secondary_group_count = _SI32(0xD88E88)        # @ 0xd88e88 (arena-backed: shared native cell)
element_work_count = _SI32(0xD88EE0)           # @ 0xd88ee0 (arena-backed: shared native cell)
inner_iteration_count = _SI32(0xD88EE4)        # @ 0xd88ee4 (arena-backed: shared native cell)
trace_detail_level = _SI32(0xD88F14)           # @ 0xd88f14 (arena-backed: shared native cell)
gated_block_flag = _SI32(0xD88F18)             # @ 0xd88f18  block gate (== 1) (arena-backed: shared native cell)
trace_write_flag = _SI32(0x26C5D80)             # @ 0x26c5d80  trace flag (arena-backed: shared 0x26c5d block)
# ---- float32 scalar globals ----
drag_normalization_cell = _F32()      # @ 0xd8955c
drag_normalization_aux = _F32()       # @ 0x679e5c
friction_drag_accumulator = _F32()    # @ 0xd8b7bc  accumulator out
round_divisor = _F32()                # @ 0x47a52c  (0.5f per 0x406af4 evidence)
fill_constant = _F32(0.0)             # @ 0x47a530  (0.0 modelled)
floor_constant = _F32(0.0)            # @ 0x47a538  (0.0 modelled)
profile_divisor = _F32()              # @ 0x47a714
magnitude_scale = _F32()              # @ 0x47a4b8
profile_offset = _F32()               # @ 0x47a710
quadratic_coeff_cell = _F32()         # @ 0x1dc3aa8
compressibility_arg_cell = _F32()     # @ 0x1dc3ab8
# ---- float64 scalar globals ----
profile_coeff_a = _F64()              # @ 0x47a718  (FMUL double ptr)
profile_coeff_b = _F64()              # @ 0x47a708  (FMUL double ptr)
one_constant = _F64()                 # @ 0x47a6a8  (FLD double ptr; 1.0)
# ---- float32 arrays (index 0 = native base) ----
element_value_row = _SF32Arr(0xD88F20)          # @ 0xd88f20 (arena-backed: shared native array)
element_value_row_mirror = _SF32Arr(0x678880)  # @ 0x678880 (arena-backed: shared native array)
arc_length_row = _SF32Arr(0x678BA0)                # @ 0x678ba0 (arena-backed: shared native array)
geometry_trace_row = _SF32Arr(0xD8B630)        # @ 0xd8b630 (arena-backed: shared native array)
viscous_coeff_row = _SF32Arr(0xD893D0)          # @ 0xd893d0 (arena-backed: shared native array)
viscous_weight_row = _SF32Arr(0x679CD0)        # @ 0x679cd0 (arena-backed: shared native array)
group_param_row = _SF32Arr(0xD89564)              # @ 0xd89564 (arena-backed: shared native array)
group_param_row_b = _SF32Arr(0x678544)          # @ 0x678544 (arena-backed: shared native array)
inner_work_row = _SF32Arr(0xD89880)                # @ 0xd89880 (arena-backed: shared native array)
spacing_ratio_row = _SF32Arr(0xD8AB3C)          # @ 0xd8ab3c (arena-backed: shared native array)
# Address-only constants (format-string pointers; contents not exported).
DAT_0047a698 = object()    # @ 0x47a698
DAT_0047a580 = object()    # @ 0x47a580
DAT_0047a720 = object()    # @ 0x47a720
DAT_0047a568 = object()    # @ 0x47a568
DAT_0047a560 = object()    # @ 0x47a560
DAT_0047a5b0 = object()    # @ 0x47a5b0
DAT_00480324 = object()    # @ 0x480324
DAT_0047fdcc = object()    # @ 0x47fdcc
DAT_0047fd14 = object()    # @ 0x47fd14
DAT_0047fc64 = object()    # @ 0x47fc64
DAT_0047fc20 = object()    # @ 0x47fc20
DAT_0047fb5c = object()    # @ 0x47fb5c
DAT_0047fa04 = object()    # @ 0x47fa04
DAT_0047f9b0 = object()    # @ 0x47f9b0
DAT_0047fa6c = object()    # @ 0x47fa6c


def friction_drag_integral() -> None:
    """Mirror of 0x41bab2..0x41c702. No arguments, returns None."""
    # local_2c: native int[8] at EBP-0x28 (trace buffer; only [0] used).
    trace_buf = [0]

    # ---- 0x41babf-0x41bac6: if (trace_detail_level == 2) -> 1 ----
    if trace_detail_level.value == 2:
        trace_detail_level.value = 1
    # ---- 0x41bac7-0x41bb25: row_count selection (int-valued) ----
    # SETZ idiom: if (primary_group_count == 1 || == 0) row_count =
    #              secondary_group_count;
    #             if (row_count == 0) row_count = element_work_count;
    #             if (1 < primary_group_count) { row_count =
    #                 secondary_group_count; if (== 0) row_count =
    #                 element_work_count }
    row_count = _i32(primary_group_count.value + -1)
    if primary_group_count.value == 1 or primary_group_count.value == 0:
        row_count = secondary_group_count.value
    if row_count == 0:
        row_count = element_work_count.value
    if 1 < primary_group_count.value:
        row_count = secondary_group_count.value
        if secondary_group_count.value == 0:
            row_count = element_work_count.value
    # ---- 0x41bb25-0x41bb41: swap_gate = (uint)((int)row_count < 1) ----
    swap_gate = 1 if row_count < 1 else 0
    # ---- 0x41bb41-0x41bba8: swap row_count elements of element_value_row
    #      and element_value_row_mirror (4x unrolled + tail) ----
    if swap_gate == 0:
        remaining = row_count
        k = 0
        while 3 < remaining:
            tmp = element_value_row_mirror.get(k)
            remaining = remaining + -4
            element_value_row_mirror.set(k, element_value_row.get(k))
            element_value_row.set(k, tmp)
            tmp = element_value_row.get(k + 1)
            element_value_row.set(k + 1, element_value_row_mirror.get(k + 1))
            element_value_row_mirror.set(k + 1, tmp)
            tmp = element_value_row.get(k + 2)
            element_value_row.set(k + 2, element_value_row_mirror.get(k + 2))
            element_value_row_mirror.set(k + 2, tmp)
            tmp = element_value_row.get(k + 3)
            element_value_row.set(k + 3, element_value_row_mirror.get(k + 3))
            element_value_row_mirror.set(k + 3, tmp)
            k = k + 4
        while 0 < remaining:
            tmp = element_value_row.get(k)
            remaining = remaining + -1
            element_value_row.set(k, element_value_row_mirror.get(k))
            element_value_row_mirror.set(k, tmp)
            k = k + 1
    # ================= trace block (0x41bba8-0x41bf7f; gate f14 > 0) =====
    if 0 < trace_detail_level.value:
        # --- header (0x41bbb5-0x41bbd3) ---
        if trace_write_flag.value == 1:
            trace_buf[0] = 0
            FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                         0, DAT_00480324)
        # --- block 1 (0x41bbd3-0x41bd7a): per-row dump, 8 values/row ---
        if trace_write_flag.value == 1:
            FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a580,
                         0, DAT_0047fdcc)
            row_index = 1
            if swap_gate == 0:
                k_arc = 0          # element index into arc_length_row
                k_val = 0          # element index into element_value_row
                rows_left = row_count
                while True:
                    l3c = [row_index]
                    FUN_004455e0(trace_buf, DAT_0047a5b0, l3c)
                    l3c = [_bits_of_f32(element_value_row.get(k_val))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l3c)
                    l3c = [_bits_of_f32(arc_length_row.get(k_arc))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l3c)
                    l3c = [_bits_of_f32(element_value_row.get(k_val + 0x708))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l3c)
                    l3c = [_bits_of_f32(element_value_row.get(k_val + 0x6A4))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l3c)
                    l3c = [_bits_of_f32(element_value_row.get(k_val + 0x9C4))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l3c)
                    l3c = [_bits_of_f32(element_value_row.get(k_val + 2000))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l3c)
                    l3c = [_bits_of_f32(element_value_row.get(k_val + 0x834))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l3c)
                    row_index = row_index + 1
                    k_arc = k_arc + 1
                    k_val = k_val + 1
                    rows_left = rows_left + -1
                    if not (0 < rows_left):
                        break
            FUN_004455e0(trace_buf, DAT_0047a698, 0)
        # --- block 2 (0x41bd9d-0x41bf5c): UNGUARDED header + guarded rows --
        if 1 < trace_detail_level.value:
            FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                         0, DAT_0047fd14)
            if trace_write_flag.value == 1:
                FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a580,
                             0, DAT_0047fc64)
                row_index2 = 1
                if swap_gate == 0:
                    k_geo = 0          # element index into geometry_trace_row
                    rows_left2 = row_count
                    while True:
                        l34 = [row_index2]
                        FUN_004455e0(trace_buf, DAT_0047a5b0, l34)
                        l34 = [_bits_of_f32(geometry_trace_row.get(k_geo))]
                        FUN_004455e0(trace_buf, DAT_0047a568, l34)
                        l34 = [_bits_of_f32(geometry_trace_row.get(k_geo + 100))]
                        FUN_004455e0(trace_buf, DAT_0047a568, l34)
                        l34 = [_bits_of_f32(geometry_trace_row.get(k_geo + -200))]
                        FUN_004455e0(trace_buf, DAT_0047a568, l34)
                        l34 = [_bits_of_f32(geometry_trace_row.get(k_geo + 300))]
                        FUN_004455e0(trace_buf, DAT_0047a568, l34)
                        l34 = [_bits_of_f32(geometry_trace_row.get(k_geo + 200))]
                        FUN_004455e0(trace_buf, DAT_0047a568, l34)
                        l34 = [_bits_of_f32(geometry_trace_row.get(k_geo + 400))]
                        FUN_004455e0(trace_buf, DAT_0047a568, l34)
                        l34 = [_bits_of_f32(geometry_trace_row.get(k_geo + 500))]
                        FUN_004455e0(trace_buf, DAT_0047a568, l34)
                        row_index2 = row_index2 + 1
                        k_geo = k_geo + 1
                        rows_left2 = rows_left2 + -1
                        if not (0 < rows_left2):
                            break
                FUN_004455e0(trace_buf, DAT_0047a698, 0)
    # ================= accumulation (0x41bf7f-0x41c001) ==================
    # acc = floor_constant; norm = fill_constant / (d8955c^2 * 679e5c)
    acc = floor_constant.value
    norm = (fill_constant.value
            / (drag_normalization_cell.value * drag_normalization_cell.value
               * drag_normalization_aux.value))
    remaining = _i32(row_count + -1)
    if 0 < remaining:
        k_coef = 0                # walker offset (viscous_coeff_row / weight)
        while True:
            remaining = remaining + -1
            coef1 = viscous_coeff_row.get(k_coef + 1)
            in_ST3 = (coef1 * coef1 * viscous_weight_row.get(k_coef + 1)
                      * norm * viscous_coeff_row.get(k_coef + 0x899))
            in_ST2 = (viscous_coeff_row.get(k_coef)
                      * viscous_coeff_row.get(k_coef)
                      * viscous_weight_row.get(k_coef) * norm
                      * viscous_coeff_row.get(k_coef + 0x898)) + in_ST3
            acc = ((viscous_coeff_row.get(k_coef + -299)
                    - viscous_coeff_row.get(k_coef + -300))
                   * round_divisor.value * in_ST2) + acc
            k_coef = k_coef + 1
            if not (0 < remaining):
                break
    # 0x41bfef: FST float [friction_drag_accumulator]
    friction_drag_accumulator.value = _f32(acc)
    # ================= gated block (0x41c001-...; gate gated_block_flag) =
    if gated_block_flag.value == 1:
        if trace_write_flag.value == 1:
            trace_buf[0] = 0
            FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                         0, DAT_0047fc20)
        # ---- 0x41c053-0x41c0a0: swap_gate / loop2_start / rows setup ----
        if primary_group_count.value == 0:
            swap_gate = 0
            loop2_start = 0
            rows_total = row_count
        else:
            rows_total = _i32(primary_group_count.value + -1)
            loop2_start = row_count
            swap_gate = 2               # bits of 2.8026e-45
            if primary_group_count.value != 1:
                swap_gate = primary_group_count.value
        inner_count = _i32(inner_iteration_count.value + 1)
        # ================= loop 1 (0x41c0a0-0x41c3ca) ==================
        if 1 < rows_total:
            group_index = 2
            ten_row_blocks = _idiv(_i32(rows_total + 8), 10)
            if 0 < ten_row_blocks:
                kp = 0                # element walker (group_param_row pair)
                while True:
                    if trace_write_flag.value == 1:
                        l44 = [group_index]
                        trace_buf[0] = 0
                        FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                     DAT_0047a720, l44, DAT_0047fb5c)
                    # 0x41c120-0x41c19e: coefficient block
                    coef_sq = _f32(_f32(group_param_row.get(kp)
                                        * group_param_row.get(kp))
                                   * quadratic_coeff_cell.value)
                    denom = _f32(coef_sq + fill_constant.value)
                    blend = _f32((coef_sq * profile_coeff_a.value)
                                 / denom)
                    prof_a = _f32(group_param_row_b.get(kp)
                                  / profile_divisor.value
                                  + magnitude_scale.value)
                    prof_b = _f32(-(group_param_row_b.get(kp)
                                    * round_divisor.value))
                    prof_c = _f32(profile_offset.value - prof_b)
                    prof_d = _f32(prof_a - fill_constant.value)
                    spacing = _f32(-(group_param_row.get(kp + 0x5DC)
                                     / float(inner_iteration_count.value)))
                    # x87 queue slots carried across the inner loop
                    # (pseudo in_ST2..in_ST6; contents remain model-level
                    # artefacts — see the RESOLVED note in the docstring)
                    in_ST6 = None
                    in_ST5 = None
                    in_ST4 = None
                    in_ST3 = None
                    in_ST2 = None
                    if 0 < inner_count:
                        k_inner = 0       # element walker (inner_work_row)
                        while True:
                            spacing_local = _f32(spacing
                                                 / group_param_row.get(kp + 0x5DC))
                            ratio_local = _f32(
                                spacing
                                / element_value_row.get(element_work_count.value - 1))
                            poly = _f32(
                                (((prof_d * spacing_local + prof_c)
                                  * spacing_local + prof_b) * spacing_local
                                 + prof_a) * spacing_local)
                            poly_blend = _f32(
                                one_constant.value
                                - (one_constant.value
                                   - poly * poly) * blend)
                            # FLD/FMUL/FSUBR/FDIV/FMUL/FADD chain builds the
                            # queued value; FLD [compressibility_arg_cell];
                            # FCHS gives the ST0 arg for FUN_004504ff =
                            # -compressibility_arg_cell.
                            ret = FUN_004504ff(
                                -compressibility_arg_cell.value)  # native ST0
                            poly_blend = _f32(ret)
                            trace_row = trace_write_flag.value == 1
                            inner_work_row.set(k_inner, spacing_local)
                            inner_work_row.set(k_inner + -100, poly_blend)
                            if trace_row:
                                l74 = [_bits_of_f32(spacing_local)]
                                trace_buf[0] = 0
                                FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                             DAT_0047a568, l74,
                                             DAT_0047fa04)
                                l74 = [_bits_of_f32(spacing)]
                                FUN_004455e0(trace_buf, DAT_0047a568, l74)
                                l74 = [_bits_of_f32(ratio_local)]
                                FUN_004455e0(trace_buf, DAT_0047a568, l74)
                                l74 = [_bits_of_f32(poly_blend)]
                                FUN_004455e0(trace_buf, DAT_0047a568, l74)
                                l6c = [_bits_of_f32(poly)]
                                FUN_004455e0(trace_buf, DAT_0047a560, l6c)
                            inner_count = inner_count + -1
                            k_inner = k_inner + 1
                            if not (0 < inner_count):
                                break
                        inner_count = _i32(inner_iteration_count.value + 1)
                    # 0x41c30b-0x41c3a4: x87 queue rotation + FUN_00420b8b
                    out_bits = 0          # raw dword bits (int* out slot)
                    fVar14 = in_ST2
                    in_ST2 = in_ST3
                    in_ST3 = in_ST4
                    in_ST4 = in_ST5
                    in_ST5 = in_ST6
                    in_ST6 = None
                    out_bits_ref = [out_bits]
                    ret = FUN_00420b8b(floor_constant, fill_constant,
                                       FUN_00420b41, out_bits_ref)
                    out_bits = out_bits_ref[0]
                    group_scale = _f32(ret * group_param_row.get(kp + 0x5DC))
                    if trace_write_flag.value == 1:
                        l4c = [_bits_of_f32(ret)]
                        trace_buf[0] = 0
                        FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                     DAT_0047a568, l4c, DAT_0047f9b0)
                        l4c = [_bits_of_f32(group_scale)]
                        FUN_004455e0(trace_buf, DAT_0047a560, l4c)
                    group_index = _i32(group_index + 10)
                    kp = kp + 10
                    ten_row_blocks = ten_row_blocks + -1
                    if not (0 < ten_row_blocks):
                        break
        # ================= loop 2 (0x41c3ca-0x41c6f4) ==================
        if swap_gate != 0:
            loop2_blocks = _idiv(_i32(_i32(loop2_start - swap_gate) + 10), 10)
            group_index = swap_gate
            if 0 < loop2_blocks:
                kp = loop2_start      # element walker (spacing_ratio_row base)
                while True:
                    ratio = _f32(
                        spacing_ratio_row.get(kp + 100) / spacing_ratio_row.get(kp)
                        - fill_constant.value)
                    if trace_write_flag.value == 1:
                        l4c = [group_index]
                        trace_buf[0] = 0
                        FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                     DAT_0047a5b0, l4c, DAT_0047fa6c)
                        l4c = [_bits_of_f32(ratio)]
                        FUN_004455e0(trace_buf, DAT_0047a560, l4c)
                    coef_sq2 = _f32(
                        _f32(spacing_ratio_row.get(kp + -0x578)
                             * spacing_ratio_row.get(kp + -0x578))
                        * quadratic_coeff_cell.value)
                    denom2 = _f32(coef_sq2 + fill_constant.value)
                    blend2 = _f32((coef_sq2 * profile_coeff_b.value)
                                  / denom2)
                    step_base = _f32(spacing_ratio_row.get(kp + 100)
                                     / float(inner_iteration_count.value))
                    step_neg = _f32(-step_base)
                    in_ST6 = None
                    in_ST5 = None
                    in_ST4 = None
                    in_ST3 = None
                    in_ST2 = None
                    if 0 < inner_count:
                        k_inner = 0       # element walker (inner_work_row)
                        ratio = _f32(fill_constant.value / ratio)
                        while True:
                            step_neg = _f32(step_neg + step_base)
                            spacing_local = _f32(step_neg
                                                 / spacing_ratio_row.get(kp + 100))
                            ratio_local = _f32(
                                step_neg
                                / element_value_row.get(element_work_count.value - 1))
                            # first FUN_004504ff: native ST0 arg is
                            # ratio (FLD [EBP-0x4] right before CALL)
                            ret = FUN_004504ff(ratio)
                            blend_first = _f32(ret)
                            poly_blend2 = _f32(
                                one_constant.value
                                - (one_constant.value
                                   - blend_first * blend_first) * blend2)
                            # second FUN_004504ff: native ST0 arg =
                            # -compressibility_arg_cell (FLD/FCHS before CALL)
                            ret = FUN_004504ff(
                                -compressibility_arg_cell.value)
                            poly_blend2 = _f32(ret)
                            trace_row = trace_write_flag.value == 1
                            inner_work_row.set(k_inner, spacing_local)
                            inner_work_row.set(k_inner + -100, poly_blend2)
                            if trace_row:
                                l64 = [_bits_of_f32(spacing_local)]
                                trace_buf[0] = 0
                                FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                             DAT_0047a568, l64,
                                             DAT_0047fa04)
                                l64 = [_bits_of_f32(step_neg)]
                                FUN_004455e0(trace_buf, DAT_0047a568, l64)
                                l64 = [_bits_of_f32(ratio_local)]
                                FUN_004455e0(trace_buf, DAT_0047a568, l64)
                                l64 = [_bits_of_f32(poly_blend2)]
                                FUN_004455e0(trace_buf, DAT_0047a568, l64)
                                l5c = [_bits_of_f32(blend_first)]
                                FUN_004455e0(trace_buf, DAT_0047a560, l5c)
                            inner_count = inner_count + -1
                            k_inner = k_inner + 1
                            if not (0 < inner_count):
                                break
                        inner_count = _i32(inner_iteration_count.value + 1)
                    # 0x41c642-0x41c6d9: queue rotation + FUN_00420b8b
                    out_bits = 0          # raw dword bits (int* out slot)
                    fVar14 = in_ST2
                    in_ST2 = in_ST3
                    in_ST3 = in_ST4
                    in_ST4 = in_ST5
                    in_ST5 = in_ST6
                    in_ST6 = None
                    out_bits_ref = [out_bits]
                    ret = FUN_00420b8b(floor_constant, fill_constant,
                                       FUN_00420b41, out_bits_ref)
                    out_bits = out_bits_ref[0]
                    ratio = _f32(ret * spacing_ratio_row.get(kp + 100))
                    if trace_write_flag.value == 1:
                        l44 = [_bits_of_f32(ret)]
                        trace_buf[0] = 0
                        FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                     DAT_0047a568, l44, DAT_0047f9b0)
                        l44 = [_bits_of_f32(ratio)]
                        FUN_004455e0(trace_buf, DAT_0047a560, l44)
                    group_index = _i32(group_index + 10)
                    kp = kp + 10
                    loop2_blocks = loop2_blocks + -1
                    if not (0 < loop2_blocks):
                        break
    # 0x41c6f4-0x41c702: FFREEs; POP EDI/ESI/EBX; leave; RET
    return


# Legacy alias: callers import the native name.
FUN_0041bab2 = friction_drag_integral
