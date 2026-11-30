"""viscous_station_table_build (FUN_0041c703) — readable translation of
Pansym98.exe code at 0x41c703.

Native address range: 0x41c703 .. 0x41ef0e (exclusive end), 10251 addresses,
351 basic blocks (Ghidra 12.2).
Native signature:  float10 viscous_station_table_build(void)   [cdecl, plain
                   RET; returns station_result (0x678538) in x87 ST0]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x74; PUSH EBX/ESI/EDI
                   locals: local_44/40/3c @ EBP-0x44..-0x3c, local_38[5] @
                   EBP-0x38, local_24 @ EBP-0x24, local_20 @ EBP-0x1c,
                   local_1c @ EBP-0x18, local_14 @ EBP-0x14, local_10 @
                   EBP-0x10, local_c @ EBP-0x8, local_8 @ EBP-0x4,
                   local_44(int copy of station_count) @ EBP-0x40, bVar20 @
                   EBP-0x44 (Ghidra names; several slots are reused)
Semantics:         viscous station-table setup: scales the station arrays by
                   bank_b_tail (0xd8cbdc), inserts the new station into
                   element_value_row (0xd88f20) keeping it ordered, rebuilds
                   cumulative_length (0x678ba0), runs the FUN_0042155e curve
                   fits, dispatches the station_mode_selector (0xd88eec) 1..5
                   per-element blocks, then generates the per-element
                   coefficient row station_coeff_row (0x679b40).
Globals touched (native address in comment): the 0x6785xx station constant
                   cells, friction_scale_factor @ 0x679e5c, the 0x6784xx
                   boundary/scan cells, bank A/B constant families
                   (0xd89ba0/0xd8a050 arrays, 0xd8cb64..0xd8cbdc cells),
                   station control cells 0xd88ee0..0xd88f18 (station_count,
                   station_mode_selector, station_pass_flag, trace gates),
                   viscous_path_flag @ 0xd88ec0, trace_write_flag @ 0x26c5d80,
                   entry flags @ 0x67ae00/04, group counts @ 0x68ca80/84/88,
                   .data constants 0x47a4b8..0x47a718, 0x1dc3aa8..ab8,
                   0x48d820/24, 0x481ab4..ae4, and the element rows
                   0xd88f20/0xd890b0/0xd8923c/0xd89240/0xd893d0/0xd89560/
                   0xd896f0/0xd89880/0xd8a370/0xd89a10 plus 0x6787xx/0x679xxx
                   work rows.
Calls:             FUN_0044c058 (0x44c058), FUN_004504ff (0x4504ff),
                   FUN_00444f80 (0x444f80), FUN_004455e0 (0x455e0),
                   FUN_004214c2 (0x4214c2), FUN_0042155e (0x42155e),
                   FUN_00421876 (0x421876), FUN_0042173e (0x42173e),
                   FUN_0042112f (0x42112f), FUN_0042101d (0x42101d)
                   — all pending export in other slices
Caller:            FUN_00419cb9 (0x419cb9, viscous_closure_chain)
Ownership note:    this module defines local copies; same-address cells also
                   exist in FUN_0041aede.py / FUN_0041bab2.py — the
                   completion audit reconciles shared ownership.

Translation notes (preserved verbatim from the raw translation):
- x87 float10 (80-bit) modelled as Python float (binary64); each step
  rounds one ulp earlier than the binary (global ROUNDING note).
- FUN_0044c058(x) / FUN_004504ff(x): sole float10 argument in ST0.
  Arguments below are ASM-RESOLVED from the instructions preceding each
  CALL (the pseudo's ffree(...) renderings drop or misplace them); sites
  whose argument could not be determined from the listing are called with
  no argument and marked UNRESOLVED inline.
- FUN_00421876 args 4/5 are native float* (a global cell or an interior
  array pointer). UNRESOLVED calling convention: modelled as the cell
  object, or as an (array, element_index) pair; fixed when FUN_00421876 is
  translated. FUN_0042173e/FUN_0042112f/FUN_0042155e/FUN_0042101d take
  address arguments; by-reference locals use 1-element list holders.
- NaN semantics of the FCOMP/FNSTSW idioms modelled explicitly (AND 0x5
  tests C0|C2; AND 0x41 tests C0|C3 with JZ/JNP parity tricks). Sites where
  Python's native comparison differs carry an inline NOTE.
- DISCREPANCY (asm used): the eec==1 dispatch block is CONDITIONAL in the
  listing — the elem == cb88 path stores only mode1_value_row[300] =
  zero_const_b and skips the rest of the body; Ghidra renders the body
  unconditionally.
- DISCREPANCY (asm used): first FUN_0044c058 in the 68ca80 block takes
  cb80*cb84*station_ratio (pseudo shows `cb80 - A`); the 0x41cbdc pair
  takes station_ratio*local_18 and cb8c*local_18; the 0x41e16f call takes
  fit_arg_30; the 0x41e17c FUN_004504ff takes trig_coeff_b8 (pseudo
  renders all without args).
- The polynomial accumulator at 0x41e6c0-0x41e735 is mirrored as an FADDP
  chain of += steps (the pseudo's single expression has a different
  association but identical terms).
- station_work_row (0x678880) / mode4_value_row (0xd896f0) are each a
  scalar cell for early stores and an array base later (one native address
  space); modelled as one _F32Arr with index 0 = the native base.
- Counter locals (fVar12 etc.) hold small ints in float slots; the pseudo's
  1.4013e-45 / 2.8026e-45 literals are the int bit patterns 1 / 2.
- extraout_ST*/ffree(in_ST*) pseudo variables are Ghidra x87-state
  artifacts; noted, not modelled.
- Naming: DAT_ names were renamed to semantic names; native addresses are
  kept in comments at each declaration. Address-only constants
  (format-string pointers) keep their raw DAT_ names.


Moved from the flat ``port_sync/FUN_0041c703.py`` to
``pansym/viscous/viscous_station_table_build.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0041c703.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store
try:
    from pansym.native.crtmath import FUN_0044c058  # native 0x44c058 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0044c058(*args):
        raise NotImplementedError("FUN_0044c058 (0x44c058) is a pending export")
try:
    from pansym.native.math_wait_stub_op24 import FUN_004504ff  # native 0x4504ff (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004504ff(*args):
        raise NotImplementedError("FUN_004504ff (0x4504ff) is a pending export")
try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00444f80(*args):
        raise NotImplementedError("FUN_00444f80 (0x444f80) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x445e0 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004455e0(*args):
        raise NotImplementedError("FUN_004455e0 (0x445e0) is a pending export")
try:
    from pansym.viscous.table_lookup_distance_scale import FUN_004214c2  # native 0x4214c2 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004214c2(*args):
        raise NotImplementedError("FUN_004214c2 (0x4214c2) is a pending export")
try:
    from pansym.viscous.monomial_series_accumulate import FUN_0042155e  # native 0x42155e (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042155e(*args):
        raise NotImplementedError("FUN_0042155e (0x42155e) is a pending export")
try:
    from pansym.viscous.sorted_table_lookup_interpolate import FUN_00421876  # native 0x421876 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00421876(*args):
        raise NotImplementedError("FUN_00421876 (0x421876) is a pending export")
try:
    from pansym.viscous.sorted_table_insert_aux import FUN_0042173e  # native 0x42173e (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042173e(*args):
        raise NotImplementedError("FUN_0042173e (0x42173e) is a pending export")
try:
    from pansym.viscous.bisection_root_solve import FUN_0042112f  # native 0x42112f (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042112f(*args):
        raise NotImplementedError("FUN_0042112f (0x42112f) is a pending export")
try:
    from pansym.viscous.weighted_station_smooth import FUN_0042101d  # native 0x42101d (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042101d(*args):
        raise NotImplementedError("FUN_0042101d (0x42101d) is a pending export")

def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32 (models FLD float / FSTP float)."""
    return struct.unpack('<f', struct.pack('<f', x))[0]


def _bits_of_f32(x):
    """Reinterpret a float32 value as int32 bit pattern (raw dword move)."""
    return _i32(struct.unpack("<I", struct.pack("<f", x))[0])


class _I32:
    """One int32 slot (dword)."""
    __slots__ = ("value",)

    def __init__(self, value=0):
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

    def __init__(self, value=0.0):
        self.value = _f32(value)


class _F64:
    """One double slot (qword / double ptr)."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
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

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _f32(v)


# ---- float32 scalar globals ----
station_ratio = _F32()      # @ 0x678504
bank_b_product_a = _F32()      # @ 0x67850c
bank_b_product_b = _F32()      # @ 0x678510
station_scale_a = _F32()      # @ 0x678514
station_scale_b = _F32()      # @ 0x678518
fit_mult_1c = _F32()      # @ 0x67851c
fit_mult_20 = _F32()      # @ 0x678520
fit_ratio_24 = _F32()      # @ 0x678524
fit_ratio_28 = _F32()      # @ 0x678528
visc_product_2c = _F32()      # @ 0x67852c
fit_arg_30 = _F32()      # @ 0x678530
fit_mult_34 = _F32()      # @ 0x678534
station_result = _F32()      # @ 0x678538  (also the ST0 return value)
mu_product = _F32()      # @ 0x678500
station_gate_value = _F32()      # @ 0x678508
friction_scale_factor = _F32()      # @ 0x679e5c
boundary_left = _F32()      # @ 0x6784e0
boundary_right = _F32()      # @ 0x6784e4
aux_boundary_a = _F32()      # @ 0x6784e8
aux_boundary_b = _F32()      # @ 0x6784ec
delta_left = _F32()      # @ 0x6784f0
delta_right = _F32()      # @ 0x6784f4
boundary_span = _F32()      # @ 0x6784f8
interp_value = _F32()      # @ 0x48d820
fit_multiplier = _F32()      # @ 0x481ab4
sweep_length = _F32()      # @ 0xd8955c
bank_b_header_copy = _F32()      # @ 0xd8cb80
bank_b_const_0 = _F32()      # @ 0xd8cb84
bank_b_const_1 = _F32()      # @ 0xd8cb88
bank_b_const_2 = _F32()      # @ 0xd8cb8c
bank_b_const_3 = _F32()      # @ 0xd8cb90
bank_b_tail = _F32()      # @ 0xd8cbdc
bank_b_extra_0 = _F32()      # @ 0xd8cbc0
bank_b_extra_1 = _F32()      # @ 0xd8cbc4
bank_b_result = _F32()      # @ 0xd8cbd8
bank_b_slot_0 = _F32()      # @ 0xd8cb64
bank_b_slot_1 = _F32()      # @ 0xd8cb68
bank_b_slot_2 = _F32()      # @ 0xd8cb6c
bank_b_const_5 = _F32()      # @ 0xd8cb98
bank_b_const_6 = _F32()      # @ 0xd8cb9c
bank_b_const_7 = _F32()      # @ 0xd8cba0
bank_b_const_8 = _F32()      # @ 0xd8cba4
visc_const_4b8 = _F32()      # @ 0x47a4b8
integrate_seed = _F32()      # @ 0x47a4ec
visc_const_510 = _F32()      # @ 0x47a510
visc_const_52c = _F32()      # @ 0x47a52c
zero_const = _F32(0.0)   # @ 0x47a530
zero_const_b = _F32(0.0)   # @ 0x47a538
fit_control_68c = _F32()      # @ 0x47a68c
fit_control_700 = _F32()      # @ 0x47a700
variant_const_f0 = _F32()      # @ 0x47a6f0
variant_const_f4 = _F32()      # @ 0x47a6f4
variant_const_f8 = _F32()      # @ 0x47a6f8
fit_divisor = _F32()      # @ 0x47a704
variant_mult = _F32()      # @ 0x47a6fc
variant_mult_e4 = _F32()      # @ 0x47a6e4
variant_mult_e8 = _F32()      # @ 0x47a6e8
variant_mult_ec = _F32()      # @ 0x47a6ec
fit_coeff_e0 = _F32()      # @ 0x47a6e0
trig_coeff_b8 = _F32()      # @ 0x47a6b8
poly_coeff_bc = _F32()      # @ 0x47a6bc
poly_coeff_c0 = _F32()      # @ 0x47a6c0
poly_coeff_c4 = _F32()      # @ 0x47a6c4
poly_coeff_c8 = _F32()      # @ 0x47a6c8
poly_coeff_cc = _F32()      # @ 0x47a6cc
poly_coeff_d0 = _F32()      # @ 0x47a6d0
poly_coeff_d4 = _F32()      # @ 0x47a6d4
poly_coeff_d8 = _F32()      # @ 0x47a6d8
trig_coeff_dc = _F32()      # @ 0x47a6dc
fit_control_82c = _F32()      # @ 0x48d82c
fit_table_c = _F32()      # @ 0x481ae4
fit_table_a = _F32()      # @ 0x481ad0
fit_table_b = _F32()      # @ 0x481abc
ratio_divisor_const = _F32()      # @ 0x1dc3aac
trig_arg_const = _F32()      # @ 0x1dc3ab8
square_coeff_const = _F32()      # @ 0x1dc3aa8
# ---- float64 scalar globals ----
one_const = _F64()      # @ 0x47a6a8
f64_const_718 = _F64()      # @ 0x47a718
f64_const_708 = _F64()      # @ 0x47a708
# ---- int32 scalar globals ----
entry_zero_a = _SI32(0x67AE00)      # @ 0x67ae00 (arena-backed: shared native cell)
negated_mode_flag = _SI32(0x67AE04)      # @ 0x67ae04 (arena-backed: shared native cell)
station_scan_c0 = _SI32(0x6784C0)      # @ 0x6784c0 (arena-backed: shared native cell)
station_scan_bc = _SI32(0x6784BC)      # @ 0x6784bc (arena-backed: shared native cell)
station_scan_c4 = _SI32(0x6784C4)      # @ 0x6784c4 (arena-backed: shared native cell)
station_scan_c8 = _SI32(0x6784C8)      # @ 0x6784c8 (arena-backed: shared native cell)
interp_index = _I32()      # @ 0x48d824 (int32 index)
group_flag_a = _SI32(0x68CA80)      # @ 0x68ca80 (arena-backed: shared native cell)
group_count_a = _SI32(0x68CA84)      # @ 0x68ca84 (arena-backed: shared native cell)
group_count_b = _SI32(0x68CA88)      # @ 0x68ca88 (arena-backed: shared native cell)
station_count = _SI32(0xD88EE0)      # @ 0xd88ee0 (arena-backed: shared native cell)
station_scan_ee4 = _SI32(0xD88EE4)      # @ 0xd88ee4 (arena-backed: shared native cell)
station_marker = _SI32(0xD88EE8)      # @ 0xd88ee8 (arena-backed: shared native cell)
station_mode_selector = _SI32(0xD88EEC)      # @ 0xd88eec (arena-backed: shared native cell)
station_variant = _SI32(0xD88EF0)      # @ 0xd88ef0 (arena-backed: shared native cell)
station_pass_flag = _SI32(0xD88EFC)      # @ 0xd88efc (arena-backed: shared native cell)
trace_gate_f04 = _SI32(0xD88F04)      # @ 0xd88f04 (arena-backed: shared native cell)
trace_gate_f08 = _SI32(0xD88F08)      # @ 0xd88f08 (arena-backed: shared native cell)
trace_detail_level = _SI32(0xD88F14)      # @ 0xd88f14 (arena-backed: shared native cell)
viscous_path_flag = _SI32(0xD88EC0)      # @ 0xd88ec0 (arena-backed: shared native cell)
trace_write_flag = _SI32(0x26C5D80)      # @ 0x26c5d80 (arena-backed: shared 0x26c5d block)
# ---- float32 arrays (index 0 = native base) ----
element_value_row = _SF32Arr(0xD88F20)   # @ 0xd88f20 (elem -1 = 0xd88f1c) (arena-backed: shared native array)
element_aux_row = _SF32Arr(0xD890B0)   # @ 0xd890b0 (elem -1 = 0xd890ac) (arena-backed: shared native array)
boundary_table = _SF32Arr(0xD8923C)   # @ 0xd8923c (arena-backed: shared native array)
mode1_value_row = _SF32Arr(0xD89240)   # @ 0xd89240 (arena-backed: shared native array)
mode2_value_row = _SF32Arr(0xD893D0)   # @ 0xd893d0 (arena-backed: shared native array)
mode3_value_row = _SF32Arr(0xD89560)   # @ 0xd89560 (arena-backed: shared native array)
mode4_value_row = _SF32Arr(0xD896F0)   # @ 0xd896f0 (scalar+array) (arena-backed: shared native array)
mode5_value_row = _SF32Arr(0xD89880)   # @ 0xd89880 (arena-backed: shared native array)
bank_b_constants = _SF32Arr(0xD8A050)   # @ 0xd8a050 (arena-backed: shared native array)
bank_b_fill = _SF32Arr(0xD8A1E0)   # @ 0xd8a1e0 (arena-backed: shared native array)
bank_a_constants = _SF32Arr(0xD89BA0)   # @ 0xd89ba0 (arena-backed: shared native array)
bank_a_fill = _SF32Arr(0xD89D30)   # @ 0xd89d30 (arena-backed: shared native array)
transformed_length_row = _SF32Arr(0xD8A370)   # @ 0xd8a370 (arena-backed: shared native array)
trace_aux_row = _SF32Arr(0xD89A10)   # @ 0xd89a10 (arena-backed: shared native array)
insert_scratch = _SF32Arr(0x67887C)   # @ 0x67887c (arena-backed: shared native array)
station_work_row = _SF32Arr(0x678880)   # @ 0x678880 (scalar+array) (arena-backed: shared native array)
cumulative_length = _SF32Arr(0x678BA0)   # @ 0x678ba0 (elem -1 = 0x678b9c) (arena-backed: shared native array)
bank_b_weight_row = _SF32Arr(0x679050)   # @ 0x679050 (arena-backed: shared native array)
station_coeff_row = _SF32Arr(0x679B40)   # @ 0x679b40 (arena-backed: shared native array)
integral_divisor_row = _SF32Arr(0x67A180)   # @ 0x67a180 (arena-backed: shared native array)
integral_row_a = _SF32Arr(0x67A950)   # @ 0x67a950 (arena-backed: shared native array)
integral_row_b = _SF32Arr(0x67AAE0)   # @ 0x67aae0 (arena-backed: shared native array)
trace_final_row = _SF32Arr(0x678EC0)   # @ 0x678ec0 (arena-backed: shared native array)
trace_coeff_row = _SF32Arr(0x679690)   # @ 0x679690 (arena-backed: shared native array)
# Address-only constants (format-string pointers; contents not exported).
DAT_0047a698 = object()    # @ 0x47a698
DAT_0047a580 = object()    # @ 0x47a580
DAT_0047a568 = object()    # @ 0x47a568
DAT_0047a560 = object()    # @ 0x47a560
DAT_0047a5b0 = object()    # @ 0x47a5b0
DAT_0048d828 = object()    # @ 0x48d828
DAT_004803dc = object()    # @ 0x4803dc
DAT_00480414 = object()    # @ 0x480414
DAT_004804b8 = object()    # @ 0x4804b8
DAT_00480e78 = object()    # @ 0x480e78
DAT_00480bc0 = object()    # @ 0x480bc0
DAT_00480a94 = object()    # @ 0x480a94
DAT_0048093c = object()    # @ 0x48093c
DAT_0048083c = object()    # @ 0x48083c
DAT_00480650 = object()    # @ 0x480650
DAT_00480604 = object()    # @ 0x480604
DAT_0048053c = object()    # @ 0x48053c


def _raise_station_error(puVar27):
    """LAB_0041eee3 shared tail: ec0 = -1; trace message (no return)."""
    viscous_path_flag.value = -1          # MOV dword [0xd88ec0], 0xffffffff
    l38 = [0]
    FUN_00444f80(l38, 0x12, 0x784ff00, DAT_0047a698, 0, puVar27)


def _mode1_element_block(fVar12, bVar20, local_10, local_14):
    """0x41dd8d-0x41de0f: eec==1 per-element block.

    Returns (fVar12, err_flag). CONDITIONAL per the listing: the
    elem >= cb88 path (which here means elem == cb88, since elem > cb88
    errored above) stores only pfVar19[300] = 0x47a538; Ghidra renders the
    body unconditionally (DISCREPANCY, asm used).
    """
    if not bVar20:
        return fVar12, False
    k = 0
    while 0 < fVar12:
        elem = mode1_value_row.get(k)
        # error iff elem < 0x47a538 (C0=1) or unordered (AND 0x5; JNP)
        if (elem < zero_const_b.value or math.isnan(elem)
                or math.isnan(zero_const_b.value)):
            return fVar12, True
        # error iff elem > cb88 (AND 0x41; JZ on result==0); NaN: no error
        if (elem > bank_b_const_1.value
                and not math.isnan(elem)
                and not math.isnan(bank_b_const_1.value)):
            return fVar12, True
        # JZ 0x41de44 iff elem >= cb88 ordered (here: elem == cb88)
        if not (elem < bank_b_const_1.value
                or math.isnan(elem)
                or math.isnan(bank_b_const_1.value)):
            mode1_value_row.set(k + 300, zero_const_b.value)
        else:
            # full body: elem < cb88 (or NaN)
            # 0x41de44 fall-through... (504ff arg = local_10 @ [EBP-0xc])
            fVar21 = FUN_004504ff(local_10)
            # 44c058 arg = (A - ret) * (0x1dc3ab8*0x47a4b8) * (cb88/678518)
            fVar21 = FUN_0044c058(
                (one_const.value - fVar21)
                * (trig_arg_const.value * visc_const_4b8.value)
                * (bank_b_const_1.value / station_scale_b.value))
            mode1_value_row.set(k + 100, _f32(fVar21))
            local_3c = mode1_value_row.get(k + 100)
            fVar21 = FUN_0044c058(
                bank_b_const_2.value
                - (local_3c * local_3c)
                / (visc_product_2c.value * visc_const_4b8.value))
            bank_b_weight_row.set(k, _f32(fVar21))
            # 44c058 arg = cb80*cb84*<queued *pfVar14 value> (asm-resolved)
            fVar21b = FUN_0044c058(
                bank_b_header_copy.value * bank_b_const_0.value * fVar21)
            bank_b_weight_row.set(k - 100, _f32(fVar21b))
            mode1_value_row.set(k + 200, _f32(local_3c / fVar21b))
            mode1_value_row.set(k + 300, _f32(elem / bank_b_const_1.value))
            mode1_value_row.set(k + 400, zero_const_b.value)
            # AND 0x5 JZ: enter iff elem < cb88 OR NaN
            if (elem < bank_b_const_1.value or math.isnan(elem)
                    or math.isnan(bank_b_const_1.value)):
                fVar21c = FUN_004504ff(local_10)   # arg local_10
                fVar21c = FUN_0044c058(fVar21c * local_14)  # * local_14
                mode1_value_row.set(k + 400, _f32(fVar21c))
        fVar12 = fVar12 + -1
        k = k + 1
    return fVar12, False


def _mode2_element_block(fVar12, bVar20, local_44, local_3c, local_40):
    """0x41dc4d-0x41dd43: eec==2 per-element block. Returns err_flag."""
    if not bVar20:
        return False
    k = 0
    while 0 < fVar12:
        local_3c = mode2_value_row.get(k)
        if (local_3c < zero_const_b.value or math.isnan(local_3c)
                or math.isnan(zero_const_b.value)):
            return True
        local_40 = local_3c * local_3c
        fVar21 = FUN_004504ff(trig_arg_const.value)
        local_44 = _f32(fVar21 * bank_b_const_1.value)
        mode2_value_row.set(k - 100, local_44)
        fVar21 = FUN_0044c058(
            bank_b_const_2.value
            - local_40 / (visc_product_2c.value * visc_const_4b8.value))
        bank_b_weight_row.set(k, _f32(fVar21))
        fVar21b = FUN_0044c058(
            bank_b_header_copy.value * bank_b_const_0.value * fVar21)
        bank_b_weight_row.set(k - 100, _f32(fVar21b))
        mode2_value_row.set(k + 100, _f32(local_3c / fVar21b))
        mode2_value_row.set(k + 200, _f32(local_44 / bank_b_const_1.value))
        fVar21c = zero_const.value - local_44 / bank_b_const_1.value
        # AND 0x41 JNP: enter iff fVar21c > 0x47a538 ordered OR NaN(0x41)
        if (math.isnan(fVar21c) or math.isnan(zero_const_b.value)
                or (fVar21c > zero_const_b.value
                    and not math.isnan(fVar21c)
                    and not math.isnan(zero_const_b.value))):
            FUN_004504ff(trig_arg_const.value)
            fVar21c = FUN_0044c058()   # UNRESOLVED: ST0 arg (queue head)
            mode2_value_row.set(k + 300, _f32(fVar21c))
        else:
            mode2_value_row.set(k + 300, zero_const_b.value)
        fVar12 = fVar12 + -1
        k = k + 1
    return False


def _mode3_element_block(fVar12, bVar20, local_3c, local_10, local_14):
    """0x41db2f-0x41dc3a: eec==3 per-element block. Returns err_flag."""
    if not bVar20:
        return False
    k = 0
    while 0 < fVar12:
        elem = mode3_value_row.get(k)
        if (elem < zero_const_b.value or math.isnan(elem)
                or math.isnan(zero_const_b.value)):
            return True
        local_3c = bank_b_const_2.value / (
            elem * elem * square_coeff_const.value + one_const.value)
        bank_b_weight_row.set(k, local_3c)
        fVar21 = FUN_0044c058(
            bank_b_header_copy.value * bank_b_const_0.value * local_3c)
        bank_b_weight_row.set(k - 100, _f32(fVar21))
        mode3_value_row.set(k - 100, _f32(elem * fVar21))
        fVar21 = FUN_004504ff(trig_arg_const.value)
        local_3c = _f32(fVar21 * bank_b_const_1.value)
        mode3_value_row.set(k - 200, local_3c)
        mode3_value_row.set(k + 100, _f32(local_3c / bank_b_const_1.value))
        # 504ff arg = local_10; 44c058 arg = ret * local_14 (asm shape)
        fVar21 = FUN_004504ff(local_10)
        fVar21 = FUN_0044c058(fVar21 * local_14)
        mode3_value_row.set(k + 200, _f32(fVar21))
        fVar12 = fVar12 + -1
        k = k + 1
    return False


def _mode4_element_block(fVar12, bVar20, local_3c, local_40, local_10, local_14):
    """0x41d9ff-0x41dae9: eec==4 per-element block. Returns err_flag."""
    if not bVar20:
        return False
    k = 0
    while 0 < fVar12:
        elem = mode4_value_row.get(k)
        if (elem < zero_const_b.value or math.isnan(elem)
                or math.isnan(zero_const_b.value)):
            return True
        if (elem > zero_const.value
                and not math.isnan(elem)
                and not math.isnan(zero_const.value)):
            return True
        local_3c = _f32(bank_b_const_1.value * elem)
        mode4_value_row.set(k - 300, local_3c)
        local_3c = _f32(local_3c / bank_b_const_1.value)
        fVar21 = FUN_004504ff(local_10)
        # 44c058 arg = (A - ret) * (0x1dc3ab8*0x47a4b8) * (cb88/678518)
        fVar21 = FUN_0044c058(
            (one_const.value - fVar21)
            * (trig_arg_const.value * visc_const_4b8.value)
            * (bank_b_const_1.value / station_scale_b.value))
        local_40 = _f32(fVar21)
        mode4_value_row.set(k - 200, local_40)
        fVar21 = FUN_0044c058(
            bank_b_const_2.value
            - (local_40 * local_40)
            / (visc_product_2c.value * visc_const_4b8.value))
        bank_b_weight_row.set(k, _f32(fVar21))
        fVar21b = FUN_0044c058(
            bank_b_header_copy.value * bank_b_const_0.value * fVar21)
        bank_b_weight_row.set(k - 100, _f32(fVar21b))
        mode4_value_row.set(k - 100, _f32(local_40 / fVar21b))
        fVar21 = FUN_004504ff(local_10)
        fVar21 = FUN_0044c058(fVar21 * local_14)
        mode4_value_row.set(k + 100, _f32(fVar21))
        fVar12 = fVar12 + -1
        k = k + 1
    return False


def _mode5_element_block(fVar12, bVar20, local_3c, local_40, local_10, local_14):
    """0x41d884-0x41d97e: eec==5 per-element block. Returns err_flag."""
    if not bVar20:
        return False
    k = 0
    while 0 < fVar12:
        elem = mode5_value_row.get(k)
        if (elem < zero_const_b.value or math.isnan(elem)
                or math.isnan(zero_const_b.value)):
            return True
        # 44c058 arg = local_14 (FLD [EBP-0x10] immediately before CALL)
        fVar24 = FUN_0044c058(local_14)
        if (fVar24 < elem or math.isnan(fVar24) or math.isnan(elem)):
            return True
        fVar21 = FUN_004504ff(trig_arg_const.value)
        local_3c = _f32((one_const.value - fVar21) * bank_b_const_1.value)
        mode5_value_row.set(k - 400, local_3c)
        local_3c = _f32(local_3c / bank_b_const_1.value)
        fVar21 = FUN_004504ff(local_10)
        # 44c058 arg = ret * (0x1dc3ab8*0x47a4b8*cb88) / 678518
        fVar21 = FUN_0044c058(
            fVar21
            * ((trig_arg_const.value * visc_const_4b8.value
                * bank_b_const_1.value) / station_scale_b.value))
        local_40 = _f32(fVar21)
        mode5_value_row.set(k - 300, local_40)
        fVar21 = FUN_0044c058(
            bank_b_const_2.value
            - (local_40 * local_40)
            / (visc_product_2c.value * visc_const_4b8.value))
        bank_b_weight_row.set(k, _f32(fVar21))
        fVar21b = FUN_0044c058(
            bank_b_header_copy.value * bank_b_const_0.value * fVar21)
        bank_b_weight_row.set(k - 100, _f32(fVar21b))
        mode5_value_row.set(k - 100, local_3c)
        mode5_value_row.set(k - 200, _f32(local_40 / fVar21b))
        fVar12 = fVar12 + -1
        k = k + 1
    return False


def viscous_station_table_build():
    """Mirror of 0x41c703..0x41ef0d. Returns station_result (ST0)."""
    local_38 = [0]                     # EBP-0x38 int buffer
    # ---- 0x41c703-0x41c720: header computes ----
    station_ratio.value = _f32(bank_b_const_2.value / ratio_divisor_const.value)
    local_10 = _f32(zero_const.value / trig_arg_const.value)   # EBP-0xc
    local_14 = _f32((bank_b_header_copy.value + one_const.value)
                    / (bank_b_header_copy.value - one_const.value))  # EBP-0x10
    # ---- 0x41c723-0x41c8b5: gate group_flag_a != 0 ----
    if group_flag_a.value != 0:
        # 0x41c735: FUN_0044c058(cb80*cb84*678504) -> 67850c
        fVar21 = FUN_0044c058(bank_b_header_copy.value * bank_b_const_0.value
                              * station_ratio.value)
        bank_b_product_a.value = _f32(fVar21)
        local_8 = _f32(station_ratio.value / fit_divisor.value)  # EBP-0x4
        l8 = [local_8]
        FUN_0042155e(fit_table_c, fit_mult_1c, l8, fit_control_82c,
                     fit_control_700, fit_control_68c)
        local_8 = l8[0]
        fit_mult_1c.value = _f32(fit_multiplier.value * fit_mult_1c.value)
        fVar21 = FUN_004504ff(bank_b_const_1.value)      # arg = cb88
        in_ST1 = fVar21 * fit_mult_1c.value
        in_ST3 = bank_b_product_a.value
        in_ST2 = (in_ST1 / bank_b_const_3.value) / in_ST3
        if group_flag_a.value != 1:
            in_ST2 = variant_mult.value
            if (bank_b_tail.value == zero_const_b.value
                    and not math.isnan(bank_b_tail.value)
                    and not math.isnan(zero_const_b.value)):
                # 0x41c84f equal branch (TEST 0x44; JP skips on unequal/NaN)
                bank_b_tail.value = _f32(
                    in_ST1 / (bank_b_const_3.value * in_ST3
                              * variant_mult.value))
            else:
                in_ST4 = in_ST3 * variant_mult.value * bank_b_const_3.value
                fit_multiplier.value = _f32(
                    (((fit_multiplier.value / fit_mult_1c.value) * in_ST4)
                     / fVar21) * bank_b_tail.value)
        local_18 = _f32(bank_b_const_0.value * in_ST2 * station_ratio.value)
        fVar21 = FUN_004504ff(trig_arg_const.value)      # arg = 0x1dc3ab8
        bank_b_const_1.value = _f32(local_18 / fVar21)
    # ---- 0x41c8b8-0x41cb86: cbdc == 0x47a538? ----
    # TEST AH,0x44; JNP -> equal branch iff EQUAL (ordered); NaN (0x44,
    # even parity) falls into the multiply branch.
    if (bank_b_tail.value == zero_const_b.value
            and not math.isnan(bank_b_tail.value)
            and not math.isnan(zero_const_b.value)):
        # 0x41cb71: cbdc = f20[ee0-1]  (0xd88f1c + ee0*4)
        bank_b_tail.value = element_value_row.get(station_count.value - 1)
    else:
        # 0x41cbbc-0x41cb71: multiply cells and arrays by cbdc
        bank_b_extra_0.value = _f32(bank_b_extra_0.value * bank_b_tail.value)
        bank_b_slot_0.value = _f32(bank_b_slot_0.value * bank_b_tail.value)
        bank_b_slot_1.value = _f32(bank_b_slot_1.value * bank_b_tail.value)
        bank_b_slot_2.value = _f32(bank_b_slot_2.value * bank_b_tail.value)
        bank_b_const_5.value = _f32(bank_b_const_5.value * bank_b_tail.value)
        bank_b_const_6.value = _f32(bank_b_const_6.value * bank_b_tail.value)
        bank_b_const_7.value = _f32(bank_b_const_7.value * bank_b_tail.value)
        bank_b_const_8.value = _f32(bank_b_const_8.value * bank_b_tail.value)
        if 0 < station_count.value:
            k = 0
            n = station_count.value
            while 3 < n:
                element_value_row.set(k, bank_b_tail.value * element_value_row.get(k))
                element_value_row.set(k + 100, bank_b_tail.value * element_value_row.get(k + 100))
                element_value_row.set(k + 1, bank_b_tail.value * element_value_row.get(k + 1))
                element_value_row.set(k + 101, bank_b_tail.value * element_value_row.get(k + 101))
                element_value_row.set(k + 2, bank_b_tail.value * element_value_row.get(k + 2))
                element_value_row.set(k + 102, bank_b_tail.value * element_value_row.get(k + 102))
                element_value_row.set(k + 3, bank_b_tail.value * element_value_row.get(k + 3))
                element_value_row.set(k + 103, bank_b_tail.value * element_value_row.get(k + 103))
                k = k + 4
                n = n + -4
            while 0 < n:
                element_value_row.set(k, bank_b_tail.value * element_value_row.get(k))
                element_value_row.set(k + 100, bank_b_tail.value * element_value_row.get(k + 100))
                k = k + 1
                n = n + -1
    # LAB_0041ca30 -- 0x41ca30-0x41ca96: scale bank_b_constants block
    if 0 < group_count_b.value:
        k = 0
        n = group_count_b.value
        while 3 < n:
            bank_b_constants.set(k, bank_b_tail.value * bank_b_constants.get(k))
            bank_b_constants.set(k + 1, bank_b_tail.value * bank_b_constants.get(k + 1))
            bank_b_constants.set(k + 2, bank_b_tail.value * bank_b_constants.get(k + 2))
            bank_b_constants.set(k + 3, bank_b_tail.value * bank_b_constants.get(k + 3))
            k = k + 4
            n = n + -4
        while 0 < n:
            bank_b_constants.set(k, bank_b_tail.value * bank_b_constants.get(k))
            k = k + 1
            n = n + -1
    # LAB_0041ca96 -- 0x41ca96-0x41cb86: scale bank_a_constants block
    if 1 < group_count_a.value and 0 < group_count_a.value:
        k = 0
        n = group_count_a.value
        while 3 < n:
            bank_a_constants.set(k, bank_b_tail.value * bank_a_constants.get(k))
            bank_a_constants.set(k + 100, bank_b_tail.value * bank_a_constants.get(k + 100))
            bank_a_constants.set(k + 1, bank_b_tail.value * bank_a_constants.get(k + 1))
            bank_a_constants.set(k + 101, bank_b_tail.value * bank_a_constants.get(k + 101))
            bank_a_constants.set(k + 2, bank_b_tail.value * bank_a_constants.get(k + 2))
            bank_a_constants.set(k + 102, bank_b_tail.value * bank_a_constants.get(k + 102))
            bank_a_constants.set(k + 3, bank_b_tail.value * bank_a_constants.get(k + 3))
            bank_a_constants.set(k + 103, bank_b_tail.value * bank_a_constants.get(k + 103))
            k = k + 4
            n = n + -4
        while 0 < n:
            bank_a_constants.set(k, bank_b_tail.value * bank_a_constants.get(k))
            bank_a_constants.set(k + 100, bank_b_tail.value * bank_a_constants.get(k + 100))
            k = k + 1
            n = n + -1
    # LAB_0041cb86 -- 0x41cb86-0x41cc48: second compute block
    fVar21 = FUN_004504ff(trig_arg_const.value)          # arg = 0x1dc3ab8
    mu_product.value = _f32(fVar21 * bank_b_const_1.value)
    station_scale_a.value = _f32(mu_product.value
                              / (bank_b_const_0.value * station_ratio.value))
    station_scale_b.value = _f32(bank_b_const_1.value
                              / (bank_b_const_0.value * bank_b_const_2.value))
    local_18 = _f32(bank_b_header_copy.value * bank_b_const_0.value)   # EBP-0x14
    fVar21 = FUN_0044c058(station_ratio.value * local_18)   # -> 67850c
    bank_b_product_a.value = _f32(fVar21)
    fVar21 = FUN_0044c058(bank_b_const_2.value * local_18)   # -> 678510
    bank_b_product_b.value = _f32(fVar21)
    friction_scale_factor.value = station_scale_a.value
    fVar21 = bank_b_const_3.value * bank_b_product_a.value
    sweep_length.value = _f32(fVar21)
    visc_product_2c.value = _f32(bank_b_const_0.value * trig_arg_const.value)
    # ---- 0x41cc48-0x41cca1: ef0 branch ----
    if station_variant.value == 1:
        fVar22 = station_ratio.value / fit_divisor.value
        local_18 = variant_const_f0.value
        local_c = fit_divisor.value
    else:
        fVar22 = station_ratio.value / variant_const_f4.value
        local_18 = variant_const_f8.value
        local_c = variant_const_f4.value
    local_c = _f32(bank_b_const_2.value / local_c)               # EBP-0x8
    local_8 = _f32(fVar22)                                     # EBP-0x4
    station_gate_value.value = _f32(fVar21)
    # ---- 0x41cca1-0x41cd6b: four FUN_0042155e fits ----
    l8 = [local_8]
    FUN_0042155e(fit_table_a, fit_arg_30, l8, fit_control_82c,
                 fit_control_700, fit_control_68c)
    local_8 = l8[0]
    l8 = [local_8]
    FUN_0042155e(fit_table_b, fit_mult_34, l8, fit_control_82c,
                 fit_control_700, fit_control_68c)
    local_8 = l8[0]
    l8 = [local_8]
    FUN_0042155e(fit_table_c, fit_mult_1c, l8, fit_control_82c,
                 fit_control_700, fit_control_68c)
    local_8 = l8[0]
    lc = [local_c]
    FUN_0042155e(fit_table_c, fit_mult_20, lc, fit_control_82c,
                 fit_control_700, fit_control_68c)
    local_c = lc[0]
    # ---- 0x41cd6b-0x41cde2: multiplier selects + ratios ----
    fVar21 = fit_mult_20.value
    fVar22 = fit_mult_34.value
    fVar23 = fit_mult_1c.value
    fVar12 = fit_multiplier.value
    fVar11 = variant_mult_e4.value
    if station_variant.value != 1:
        fVar12 = variant_mult_e8.value
        fVar11 = variant_mult_ec.value
    fit_mult_34.value = _f32(fVar22 * fVar11)
    fit_mult_1c.value = _f32(fVar23 * fVar12)
    fit_mult_20.value = _f32(fVar21 * fVar12)
    fit_ratio_24.value = _f32(fit_mult_1c.value / station_scale_a.value)
    fit_ratio_28.value = _f32(fit_mult_20.value / station_scale_b.value)
    # ---- 0x41cde2-0x41d10f: gate (67ae00&1)==0 && efc==2 ----
    if (entry_zero_a.value & 1) == 0 and station_pass_flag.value == 2:
        local_1c = zero_const_b.value              # EBP-0x18
        if station_mode_selector.value == 1:
            local_1c = _f32(
                ((bank_b_const_1.value - mu_product.value)
                 * visc_const_4b8.value)
                / (station_gate_value.value * station_gate_value.value
                   * station_scale_a.value))
        if station_mode_selector.value == 4:
            local_1c = zero_const.value
        # 0x41ce7b-0x41cf14: first-index search over f20[1..ee0]
        # (exit iff cb64 < f20[k], strictly ordered; NaN continues)
        iVar13 = 1
        if 0 < station_count.value:
            k = 1
            n = station_count.value
            while True:
                if bank_b_slot_0.value < element_value_row.get(k):
                    break
                iVar13 = iVar13 + 1
                k = k + 1
                n = n + -1
                if not (0 < n):
                    break
        # LAB_0041cf14 -- 0x41cf14-0x41cf9e: boundary values + fixes
        fVar21 = boundary_table.get(iVar13)          # 0xd8923c + iVar13*4
        boundary_left.value = element_value_row.get(iVar13 - 1)  # 0xd88f1c+i*4
        boundary_right.value = element_value_row.get(iVar13)
        # FCOMP equal test (TEST 0x44; JP skips iff unequal or NaN)
        if local_1c == fVar21 and not math.isnan(local_1c):
            bank_b_slot_0.value = boundary_left.value
        local_20 = boundary_table.get(iVar13 + 1)    # EBP-0x1c (float here)
        if local_1c == local_20:
            bank_b_slot_0.value = boundary_right.value
        # enter iff cb64 != e0 AND != e4 (native equal tests skip NaN)
        if (not (bank_b_slot_0.value == boundary_left.value)
                and not (bank_b_slot_0.value == boundary_right.value)):
            delta_left.value = _f32(-fVar21)
            delta_right.value = local_20
            if (station_mode_selector.value == 1 or station_mode_selector.value == 4):
                # error iff local_1c < fVar21 or local_1c < local_20
                # (AND 0x41; JZ per compare; NaN: 0x41 -> no error)
                if ((local_1c < fVar21
                     and not math.isnan(local_1c)
                     and not math.isnan(fVar21))
                        or (local_1c < local_20
                            and not math.isnan(local_1c)
                            and not math.isnan(local_20))):
                    _raise_station_error(DAT_00480414)
                    return station_result.value
                fVar21b = FUN_0044c058(local_1c - fVar21)
                delta_left.value = _f32(-fVar21b)
                fVar21b = FUN_0044c058(local_1c - local_20)
                delta_right.value = _f32(fVar21b)
            # 0x41d03f-0x41d0c3: 21876 pair + 44c058((e4-e0)^2+(ec-e8)^2)
            FUN_00421876(element_value_row, element_aux_row, station_count,
                         boundary_left, aux_boundary_a)
            FUN_00421876(element_value_row, element_aux_row, station_count,
                         boundary_right, aux_boundary_b)
            fVar21b = FUN_0044c058(
                (boundary_right.value - boundary_left.value)
                * (boundary_right.value - boundary_left.value)
                + (aux_boundary_b.value - aux_boundary_a.value)
                * (aux_boundary_b.value - aux_boundary_a.value))
            boundary_span.value = _f32(fVar21b)
            local_1c = integrate_seed.value
            l1c = [local_1c]
            fVar21b = FUN_0042112f(boundary_left, boundary_right, zero_const_b,
                                   FUN_004214c2, l1c, bank_b_slot_0,
                                   DAT_0048d828)
            local_1c = l1c[0]
    # ---- 0x41d10f-0x41d133: 678880 = cb64; ee8/cb68 fix ----
    station_work_row.set(0, bank_b_slot_0.value)
    fVar12 = 2                    # int bits of 2.8026e-45
    if (station_marker.value != 0
            and bank_b_slot_1.value == bank_b_slot_0.value):
        station_marker.value = 1    # int bits of 1.4013e-45
    # ---- 0x41d133-0x41d261: main insert loop over f20[0..ee0) ----
    if 0 < station_count.value:
        k = 0
        iVar13 = 0
        n = station_count.value
        while True:
            fVar1 = element_value_row.get(k)
            fVar21 = fVar1
            # AND 0x5 JZ: enter iff cb64 < elem OR unordered(NaN)
            if (bank_b_slot_0.value < fVar21 or math.isnan(bank_b_slot_0.value)
                    or math.isnan(fVar21)):
                fVar15 = fVar12
                if 1 < station_marker.value:
                    # FCOMP equal (TEST 0x44; JP skips iff unequal/NaN):
                    # ee8 = fVar12 iff cb68 == elem exactly
                    if (bank_b_slot_1.value == fVar21
                            and not math.isnan(bank_b_slot_1.value)
                            and not math.isnan(fVar21)):
                        station_marker.value = fVar12
                    station_scan_c0.value = iVar13 if iVar13 != 0 else 1
                    fVar2 = element_value_row.get(station_scan_c0.value - 1)
                    # AND 0x41 JNP: enter iff cb68 > fVar2 OR NaN
                    _c1a = (math.isnan(bank_b_slot_1.value)
                            or math.isnan(fVar2)
                            or (bank_b_slot_1.value > fVar2
                                and not math.isnan(bank_b_slot_1.value)
                                and not math.isnan(fVar2)))
                    # AND 0x5 JZ: enter iff cb68 < elem OR NaN
                    _c1b = (bank_b_slot_1.value < fVar21
                            or math.isnan(bank_b_slot_1.value)
                            or math.isnan(fVar21))
                    if _c1a and _c1b:
                        insert_scratch.set(fVar12, bank_b_slot_1.value)
                        fVar15 = fVar12 + 1
                        station_marker.value = fVar12
                # AND 0x5 JZ 0x41d22d: FCOMP compares elem vs cb6c;
                # break iff NOT(elem < cb6c) ordered, i.e. cb6c <= elem
                if not (fVar21 < bank_b_slot_2.value
                        or math.isnan(bank_b_slot_2.value)
                        or math.isnan(fVar21)):
                    bVar20 = station_marker.value != 0
                    insert_scratch.set(fVar15, bank_b_slot_2.value)
                    fVar12 = fVar15
                    if bVar20 and bank_b_slot_1.value == bank_b_slot_2.value:
                        station_marker.value = fVar15
                    break
                insert_scratch.set(fVar15, fVar1)
                fVar12 = fVar15 + 1
            iVar13 = iVar13 + 1
            k = k + 1
            n = n + -1
            if not (0 < n):
                break
    # ---- 0x41d261-0x41d2f4: local_20/local_1c + 21876 triple loop ----
    local_20 = 1 if fVar12 < 1 else 0              # EBP-0x1c (int)
    local_1c = fVar12                              # EBP-0x18 (int)
    if local_20 == 0:
        k = 0
        n = fVar12
        while True:
            FUN_00421876(element_value_row, element_aux_row, station_count,
                         (station_work_row, k), (station_work_row, k + 100))
            FUN_00421876(element_value_row, mode1_value_row, station_count,
                         (station_work_row, k), (mode4_value_row, k))
            FUN_00421876(bank_b_constants, bank_b_fill, group_count_b,
                         (station_work_row, k), (mode4_value_row, k + 200))
            k = k + 1
            n = n + -1
            if not (0 < n):
                break
    # ---- 0x41d2f4-0x41d33f: local_24; ee0 = local_1c ----
    fVar21 = station_scale_a.value * visc_const_52c.value
    fVar22 = station_gate_value.value
    local_24 = _f32(fVar22 * fVar22 * fVar21)      # EBP-0x20
    station_count.value = local_1c
    if local_20 == 0:
        k = 0
        n = local_1c
        while True:
            uVar6 = station_work_row.get(k + 100)
            bVar20 = station_mode_selector.value == 1
            element_value_row.set(k, station_work_row.get(k))
            element_value_row.set(k + 100, uVar6)
            if bVar20:
                element_value_row.set(k + 200, _f32(
                    local_24 * element_value_row.get(k + 500)
                    + mu_product.value))
            if station_mode_selector.value == 2:
                element_value_row.set(k + 300, element_value_row.get(k + 500))
            if station_mode_selector.value == 3:
                element_value_row.set(k + 400, element_value_row.get(k + 500))
            if station_mode_selector.value == 4:
                element_value_row.set(k + 500, element_value_row.get(k + 500))
            if station_mode_selector.value == 5:
                element_value_row.set(k + 600, element_value_row.get(k + 500))
            k = k + 1
            n = n + -1
            if not (0 < n):
                break
    # ---- 0x41d3d0-0x41d429: efc==2 init block (raw dword moves) ----
    station_scan_c8.value = station_pass_flag.value
    if station_pass_flag.value == 2:
        mode1_value_row.set(0, bank_b_const_1.value)
        mode2_value_row.set(0, zero_const_b.value)
        mode3_value_row.set(0, zero_const_b.value)
        mode4_value_row.set(0, zero_const_b.value)
        mode5_value_row.set(0, zero_const_b.value)
        station_pass_flag.value = 0
    # ---- 0x41d429-0x41d509: cbc0 scan (0x41d456 loop) ----
    iVar13 = _i32(local_1c + -1)
    cumulative_length.set(0, zero_const_b.value)
    if 0 < iVar13:
        k = 1                     # pfVar19 = 0xd88f24 = f20[1]
        local_20b = 1             # EBP-0x1c counter (int)
        while True:
            fVar21 = element_value_row.get(k - 1)   # pfVar19[-1]
            # outer AND 0x5 JNZ: skip iff *pfVar19 < cbc0 OR NaN
            if not (element_value_row.get(k) < bank_b_extra_0.value
                    or math.isnan(element_value_row.get(k))
                    or math.isnan(bank_b_extra_0.value)):
                # inner AND 0x5 JP: assign iff prev < cbc0 (C0=1, PF=0);
                # prev >= cbc0 (result 0) and NaN (0x05, even) keep
                if (element_value_row.get(k - 1) < bank_b_extra_0.value
                        and not math.isnan(element_value_row.get(k - 1))
                        and not math.isnan(bank_b_extra_0.value)):
                    interp_index.value = local_20b
            d1 = element_value_row.get(k + 100) - element_value_row.get(k + 99)
            fVar22 = d1 * d1
            fVar23 = element_value_row.get(k)
            in_ST3 = fVar23 - fVar21
            fVar21b = FUN_0044c058(fVar22 + in_ST3 * in_ST3)
            cumulative_length.set(k, _f32(fVar21b + cumulative_length.get(k - 1)))
            local_20b = local_20b + 1
            k = k + 1
            iVar13 = iVar13 + -1
            if not (0 < iVar13):
                break
    # ---- 0x41d509-0x41d81c: big gated block ----
    if ((_i32(negated_mode_flag.value ^ 1) | entry_zero_a.value) & 1) == 0:
        # error iff f20[0] >= cbc0 OR f20[local_1c-1] <= cbc0 (ordered;
        # NaN: JP not taken (0x04, odd parity) -> no error)
        if (element_value_row.get(0) >= bank_b_extra_0.value
                or element_value_row.get(local_1c - 1) <= bank_b_extra_0.value):
            if not (math.isnan(element_value_row.get(0))
                    or math.isnan(bank_b_extra_0.value)
                    or math.isnan(element_value_row.get(local_1c - 1))):
                _raise_station_error(DAT_004803dc)
                return station_result.value
        FUN_00421876(element_value_row, element_aux_row, station_count,
                     bank_b_extra_0, interp_value)
        j = interp_index.value
        fVar21 = element_aux_row.get(j - 1)          # 0xd890ac + j*4
        fVar23 = bank_b_extra_0.value
        in_ST3 = fVar23 - element_value_row.get(j - 1)  # 0xd88f1c + j*4
        fVar21b = FUN_0044c058(
            in_ST3 * in_ST3
            + (interp_value.value - fVar21) * (interp_value.value - fVar21))
        bank_b_result.value = _f32(
            fVar21b + cumulative_length.get(j - 1))     # 0x678b9c + j*4
        local_1c = _f32(local_24 * bank_b_extra_1.value + mu_product.value)
        local_20 = station_count.value             # EBP-0x1c out-slot
        l20 = [local_20]
        FUN_0042173e(l20, station_scan_c0, interp_value, bank_b_extra_0,
                     element_value_row, element_aux_row)
        local_20 = l20[0]
        if local_20 == station_count.value:
            cumulative_length.set(station_scan_c0.value, bank_b_result.value)
        l1c = [local_1c]
        FUN_0042173e(station_count, station_scan_c0, l1c, bank_b_result,
                     cumulative_length, mode1_value_row)
        local_1c = l1c[0]
        bank_b_slot_0.value = zero_const_b.value
        if station_marker.value != 0:
            # FCOMP equal (TEST AH,0x40; JNZ): INC iff NOT equal; NaN
            # counts as equal here (C3=0 -> JNZ taken -> no INC)
            _e = element_value_row.get(station_marker.value - 1)
            if not (bank_b_slot_1.value == _e):
                if not (math.isnan(bank_b_slot_1.value) or math.isnan(_e)):
                    station_marker.value = station_marker.value + 1
                # NOTE: NaN -> native skips the INC (misrendered in pseudo)
            bank_b_slot_1.value = cumulative_length.get(station_marker.value)
        bank_b_slot_2.value = cumulative_length.get(station_count.value)
        if 0 < station_count.value:
            k = 0
            n = station_count.value
            while True:
                fVar11 = _f32(transformed_length_row.get(k - 0x44C)
                              - mu_product.value)
                transformed_length_row.set(k, cumulative_length.get(k))
                transformed_length_row.set(k + 100, _f32(fVar11 / local_24))
                k = k + 1
                n = n + -1
                if not (0 < n):
                    break
        fVar12 = _i32(station_scan_c0.value + -1)
        station_scan_bc.value = station_count.value
        station_scan_c4.value = station_marker.value
        station_count.value = fVar12
        if 1 < group_count_a.value and 0 < group_count_a.value:
            k = 0
            n = group_count_a.value
            while 3 < n:
                bank_a_constants.set(k + 700, bank_a_constants.get(k))
                bank_a_constants.set(k + 800, bank_a_constants.get(k + 100))
                bank_a_constants.set(k + 0x2BD, bank_a_constants.get(k + 1))
                bank_a_constants.set(k + 0x321, bank_a_constants.get(k + 0x65))
                bank_a_constants.set(k + 0x2BE, bank_a_constants.get(k + 2))
                bank_a_constants.set(k + 0x322, bank_a_constants.get(k + 0x66))
                bank_a_constants.set(k + 0x2BF, bank_a_constants.get(k + 3))
                bank_a_constants.set(k + 0x323, bank_a_constants.get(k + 0x67))
                k = k + 4
                n = n + -4
            while 0 < n:
                bank_a_constants.set(k + 700, bank_a_constants.get(k))
                bank_a_constants.set(k + 800, bank_a_constants.get(k + 100))
                k = k + 1
                n = n + -1
    # LAB_0041d81c -- 0x41d81c-0x41d848: 678538 + divide loop ----
    fVar12 = station_count.value
    station_result.value = cumulative_length.get(station_count.value)
    bVar20 = 0 < station_count.value
    if bVar20:
        k = 0
        n = station_count.value
        while True:
            denom = element_value_row.get(fVar12 - 1)      # 0xd88f1c + fVar12*4
            station_work_row.set(k, _f32(element_value_row.get(k) / denom))
            station_work_row.set(k + 100, _f32(element_value_row.get(k + 100) / denom))
            station_work_row.set(k + 300, _f32(station_work_row.get(k + 200)
                                           / station_result.value))
            k = k + 1
            n = n + -1
            if not (0 < n):
                break
    # ---- 0x41d848-0x41df2f: eec dispatch ----
    if station_mode_selector.value == 1:
        fVar12, err = _mode1_element_block(fVar12, bVar20, local_10, local_14)
    elif station_mode_selector.value == 2:
        err = _mode2_element_block(fVar12, bVar20, 0.0, 0.0, 0.0)
    elif station_mode_selector.value == 3:
        err = _mode3_element_block(fVar12, bVar20, 0.0, local_10, local_14)
    elif station_mode_selector.value == 4:
        err = _mode4_element_block(fVar12, bVar20, 0.0, 0.0, local_10, local_14)
    elif station_mode_selector.value == 5:
        err = _mode5_element_block(fVar12, bVar20, 0.0, 0.0, local_10, local_14)
    else:
        fVar12, err = _mode1_element_block(fVar12, bVar20, local_10, local_14)
    if err:
        _raise_station_error(DAT_00480414)
        return station_result.value
    # ---- 0x41df2f-0x41e15c: trace block (f14 > 0) ----
    if 0 < trace_detail_level.value:
        if trace_write_flag.value == 1:
            local_38[0] = 0
            FUN_00444f80(local_38, 0x12, 0x784ff00, DAT_0047a698,
                         0, DAT_00480e78)
        if trace_write_flag.value == 1:
            l44 = [_bits_of_f32(mu_product.value)]
            local_38[0] = 0
            FUN_00444f80(local_38, 0x12, 0x784ff00, DAT_0047a568,
                         l44, DAT_00480bc0)
            for _cell in (station_ratio, station_gate_value, bank_b_product_a,
                          bank_b_product_b, station_scale_a, station_scale_b,
                          fit_mult_1c, fit_mult_20, fit_ratio_24,
                          fit_ratio_28, visc_product_2c, fit_arg_30,
                          fit_mult_34):
                l44 = [_bits_of_f32(_cell.value)]
                FUN_004455e0(local_38, DAT_0047a568, l44)
            l44 = [_bits_of_f32(station_result.value)]
            FUN_004455e0(local_38, DAT_0047a560, l44)
        if trace_write_flag.value == 1:
            local_38[0] = 0
            FUN_00444f80(local_38, 0x12, 0x784ff00, DAT_0047a580,
                         0, DAT_00480a94)
            if 0 < station_count.value:
                k = 0
                cnt = 1                   # int counter
                n = station_count.value
                while True:
                    l44 = [cnt]
                    FUN_004455e0(local_38, DAT_0047a5b0, l44)
                    for off in (0, 100, 200, 300, 400):
                        l44 = [_bits_of_f32(mode1_value_row.get(k + off))]
                        FUN_004455e0(local_38, DAT_0047a568, l44)
                    cnt = cnt + 1
                    k = k + 1
                    n = n + -1
                    if not (0 < n):
                        break
            FUN_004455e0(local_38, DAT_0047a698, 0)
    if trace_write_flag.value == 1 and trace_gate_f04.value == 1:
        local_38[0] = 0
        FUN_00444f80(local_38, 0x12, 0x784ff00, DAT_0047a580,
                     0, DAT_0048093c)
        if 0 < station_count.value:
            k = 0
            cnt = 1
            n = station_count.value
            while True:
                l44 = [cnt]
                FUN_004455e0(local_38, DAT_0047a5b0, l44)
                for src in (element_value_row.get(k), element_value_row.get(k + 100),
                            cumulative_length.get(k), cumulative_length.get(k - 200),
                            cumulative_length.get(k - 100),
                            cumulative_length.get(k + 100)):
                    l44 = [_bits_of_f32(src)]
                    FUN_004455e0(local_38, DAT_0047a568, l44)
                cnt = cnt + 1
                k = k + 1
                n = n + -1
                if not (0 < n):
                    break
        FUN_004455e0(local_38, DAT_0047a698, 0)
    # ---- 0x41e15c-0x41e318: final compute ----
    fVar21 = FUN_0044c058(fit_arg_30.value)      # arg = 678530
    local_10 = _f32(fVar21)
    fVar21 = FUN_004504ff(trig_coeff_b8.value)      # arg = 0x47a6b8
    local_3c = _f32(fVar21)
    local_40 = _f32(zero_const.value / bank_b_const_2.value)   # EBP-0x3c
    bVar20 = 0 < station_count.value
    local_44 = station_count.value                  # EBP-0x40 (int copy)
    if bVar20:
        k = 0
        n = station_count.value
        while True:
            fVar11 = mode3_value_row.get(k)
            fVar7 = fVar11 * fVar11
            fVar8 = _f32(square_coeff_const.value * fVar7 + zero_const.value)
            fVar1 = mode3_value_row.get(k + 300)
            fVar21 = mode3_value_row.get(k - 200) / (bank_b_const_0.value * fVar1)
            station_coeff_row.set(k, _f32(fVar21))
            fVar15 = station_coeff_row.get(k - 700)
            fVar22 = mode3_value_row.get(k - 200) / (bank_b_const_0.value * fVar15)
            station_coeff_row.set(k + 100, _f32(fVar22))
            fVar2 = mode3_value_row.get(k - 100)
            fVar23 = fVar2 * fVar2
            station_coeff_row.set(k + 200, _f32(fVar21 * visc_const_52c.value * fVar23))
            station_coeff_row.set(k + 300, _f32(fVar22 * visc_const_52c.value * fVar23))
            fVar3 = _f32(local_40 * fVar1 - zero_const.value)
            station_coeff_row.set(k - 200, fVar3)
            fVar4 = local_18 + fVar1
            # 44c058 arg = local_40 * fVar1 (ffree rendering)
            fVar21b = FUN_0044c058(local_40 * fVar1)
            fVar4 = _f32(((local_18 + bank_b_const_2.value) * fVar21b) / fVar4)
            station_coeff_row.set(k - 100, fVar4)
            fVar10 = one_const.value
            fVar9 = one_const.value
            fVar5 = fit_ratio_28.value * fVar4
            fVar21c = FUN_004504ff(trig_arg_const.value)
            fVar5 = _f32(fVar21c * (fVar5 * (fVar3 + fVar9) * (fVar3 + fVar10)))
            station_coeff_row.set(k + 400, fVar5)
            station_coeff_row.set(k - 300, _f32(
                (fVar2 * station_coeff_row.get(k - 1000)) / fVar5))
            station_coeff_row.set(k - 600, _f32(
                ((fVar8 - one_const.value) * local_10
                 + one_const.value) * fVar15))
            station_coeff_row.set(k - 500, _f32(
                ((fVar8 - one_const.value) * local_3c
                 + one_const.value) * fVar15))
            fVar2 = fit_mult_20.value
            fVar1 = _f32(local_3c * fit_coeff_e0.value
                         * (bank_b_const_2.value - fVar15)
                         + (fVar1 + fVar15) * visc_const_52c.value)
            station_coeff_row.set(k - 400, fVar1)
            station_coeff_row.set(k + 500, _f32(fVar2 * fVar4 * fVar1 * local_40))
            fVar21d = FUN_004504ff(local_14 * visc_const_52c.value)
            fVar21d = ((bank_b_product_b.value * fVar11) / fit_ratio_28.value) \
                * fVar21d
            station_coeff_row.set(k + 700, _f32(fVar21d))
            fVar22e = FUN_004504ff(trig_coeff_dc.value)   # arg = 0x47a6dc
            station_coeff_row.set(k + 600, _f32(
                fVar22e * _f32((fVar21d * fVar15) / fVar1)))
            fVar22e = fVar7 * fVar7
            fVar23e = fVar3 * fVar3
            # FADDP chain order (0x41e6c0-0x41e735)
            acc = fVar3 * poly_coeff_d8.value * fVar7
            acc = acc + (fVar7 * poly_coeff_d0.value
                         + one_const.value
                         + fVar3 * poly_coeff_d4.value)
            acc = acc + fVar22e * poly_coeff_cc.value
            acc = acc + fVar3 * poly_coeff_c8.value * fVar22e
            acc = acc + fVar23e * poly_coeff_c4.value
            acc = acc + fVar22e * poly_coeff_c0.value * fVar7
            fVar21e = acc + fVar23e * poly_coeff_bc.value * fVar22e
            station_coeff_row.set(k + 800, _f32(fVar21e))
            k = k + 1
            n = n + -1
            if not (0 < n):
                break
    if 1 < group_count_a.value and bVar20:
        k = 0
        n = local_44
        while True:
            fVar21 = FUN_00421876(bank_a_constants, bank_a_fill, group_count_a,
                                  (element_value_row, k), (element_value_row, k + 1000))
            fVar11 = integral_divisor_row.get(k)
            element_value_row.set(k + 1000, _f32(
                element_value_row.get(k + 1000) * element_value_row.get(k + 300)
                / fVar11))
            k = k + 1
            n = n + -1
            if not (0 < n):
                break
    # ---- 0x41e841-0x41e8f6: 2101d pair + scale ----
    FUN_0042101d(cumulative_length, mode2_value_row, station_count, integral_row_a)
    FUN_0042101d(cumulative_length, mode3_value_row, station_count, integral_row_b)
    fVar21 = station_result.value
    if 0 < station_count.value:
        k = 0
        n = station_count.value
        while 3 < n:
            integral_row_b.set(k + 100, _f32(fVar21 * integral_row_b.get(k)))
            integral_row_b.set(k + 101, _f32(fVar21 * integral_row_b.get(k + 1)))
            integral_row_b.set(k + 102, _f32(fVar21 * integral_row_b.get(k + 2)))
            integral_row_b.set(k + 103, _f32(fVar21 * integral_row_b.get(k + 3)))
            k = k + 4
            n = n + -4
        while 0 < n:
            integral_row_b.set(k + 100, _f32(fVar21 * integral_row_b.get(k)))
            k = k + 1
            n = n + -1
    # ---- 0x41e8f6-0x41ec9a: f04==1 trace (two dumps) ----
    if trace_gate_f04.value == 1:
        if trace_write_flag.value == 1:
            local_38[0] = 0
            FUN_00444f80(local_38, 0x12, 0x784ff00, DAT_0047a580,
                         0, DAT_0048083c)
            if 0 < station_count.value:
                k = 0
                cnt = 1
                n = station_count.value
                while True:
                    l44 = [cnt]
                    FUN_004455e0(local_38, DAT_0047a5b0, l44)
                    for src in (trace_final_row.get(k),
                                trace_final_row.get(k + 100),
                                trace_aux_row.get(k),
                                trace_final_row.get(k + 200),
                                trace_final_row.get(k + 300),
                                trace_final_row.get(k + 400)):
                        l44 = [_bits_of_f32(src)]
                        FUN_004455e0(local_38, DAT_0047a568, l44)
                    cnt = cnt + 1
                    k = k + 1
                    n = n + -1
                    if not (0 < n):
                        break
            FUN_004455e0(local_38, DAT_0047a698, 0)
        if trace_write_flag.value == 1:
            local_38[0] = 0
            FUN_00444f80(local_38, 0x12, 0x784ff00, DAT_0047a580,
                         0, DAT_00480650)
            if 0 < station_count.value:
                k = 0
                cnt = 1
                n = station_count.value
                while True:
                    l14 = [cnt]
                    FUN_004455e0(local_38, DAT_0047a5b0, l14)
                    for off in (0, 100, 200, 300, 400, 500, 600, 700, 800):
                        l14 = [_bits_of_f32(trace_coeff_row.get(k + off))]
                        FUN_004455e0(local_38, DAT_0047a568, l14)
                    cnt = cnt + 1
                    k = k + 1
                    n = n + -1
                    if not (0 < n):
                        break
            FUN_004455e0(local_38, DAT_0047a698, 0)
    # ---- 0x41ec9a-0x41ee32: f08==1 trace ----
    if trace_gate_f08.value == 1:
        if trace_write_flag.value == 1:
            local_38[0] = 0
            FUN_00444f80(local_38, 0x12, 0x784ff00, DAT_0047a698,
                         0, DAT_00480604)
        if trace_write_flag.value == 1:
            local_38[0] = 0
            FUN_00444f80(local_38, 0x12, 0x784ff00, DAT_0047a580,
                         0, DAT_0048053c)
            if 0 < station_count.value:
                k = 0
                cnt = 1
                n = station_count.value
                while True:
                    l14 = [cnt]
                    FUN_004455e0(local_38, DAT_0047a5b0, l14)
                    for off in (0, 100, 200):
                        l14 = [_bits_of_f32(integral_row_a.get(k + off))]
                        FUN_004455e0(local_38, DAT_0047a568, l14)
                    cnt = cnt + 1
                    k = k + 1
                    n = n + -1
                    if not (0 < n):
                        break
            FUN_004455e0(local_38, DAT_0047a698, 0)
    # ---- 0x41ee32-0x41eefd: zero scan over 0xd893d4[0..ee0-2] ----
    iVar13 = _i32(station_count.value + -1)
    if 0 < iVar13:
        k = 0                     # pfVar14 = 0xd893d4 = 0xd893d0 elem 1
        while True:
            # FCOMP equal (TEST AH,0x40; JNZ): match iff EQUAL, NaN never
            if mode2_value_row.get(k + 1) == zero_const_b.value:
                _raise_station_error(DAT_004804b8)
                return station_result.value
            k = k + 1
            iVar13 = iVar13 + -1
            if not (0 < iVar13):
                break
    # LAB_0041eefd: return station_result in ST0
    return station_result.value

# Legacy export: callers written against the raw FUN_ name keep working.
FUN_0041c703 = viscous_station_table_build
