"""viscous_limit_growth_solve (FUN_0041ef0e) — readable translation of
Pansym98.exe code at 0x41ef0e.

Native address range: 0x41ef0e .. 0x420ab5 (exclusive end), 7079 addresses,
198 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0041ef0e(void)   [cdecl, plain RET]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x7c; PUSH EBX/ESI/EDI
                   locals (Ghidra names): local_74 (CONCAT44 pair: lo @
                   EBP-0x70, hi @ EBP-0x6c), local_6c @ EBP-0x68, local_68 @
                   EBP-0x64, local_64 @ EBP-0x60, local_60 @ EBP-0x5c,
                   local_5c @ EBP-0x58, local_58..local_44 @ EBP-0x54..-0x44,
                   local_44[8] @ EBP-0x40, local_24 @ EBP-0x20, local_20 @
                   EBP-0x1c, local_1c @ EBP-0x18, local_18 @ EBP-0x14,
                   local_14 @ EBP-0x10, local_10 @ EBP-0xc, local_c @
                   EBP-0x8, local_8 @ EBP-0x4
Caller:            FUN_00419cb9 (0x419cb9, viscous_closure_chain) — third
                   stage of the chain FUN_0041aede -> FUN_0041c703 ->
                   FUN_0041ef0e -> FUN_00421942, gated on the low bit of
                   viscous_path_flag; zero executions on the captured runs
                   (optional closure path never entered).

Semantics: iterative limit-state / growth solve. A limit-state branch tree
(ee8 != 1 vs ee8 == 1) seeds growth cells (0x48d4c8 / 0x48d658 / 0x6771b4 /
0x677b28) from the sweep-rate cell and bank-B constants, then runs an outer
pass loop (pass counter vs element_work_count) of inner marching iterations
with polynomial coefficient blocks, x87-wait-op evaluations and
interpolation helpers (FUN_00421876), growing per-element scratch rows and
breaking on limit-window tests; per-pass limit values are written through
element_*_store arrays indexed by the raw status bits.

Globals touched (native address in comments):
  int32/status cells (registry names reused from viscous_closure_setup):
    viscous_path_flag @ 0xd88ec0   error flag (set -1 on message paths;
                                   low bit gates the chain in the caller)
    sort_chain_carry @ 0xd88ec8    set -1 on the f00==0 abort path
    element_work_count @ 0xd88ee0  element count (loop bound)
    range_check_gate @ 0xd88ee8    == 1 selects the short ee8==1 path
    header_mirror @ 0xd88efc       (raw DAT_00d88efc cell)
    scan_cell_5 @ 0xd88f00         == 0 abort test
    scan_cell_9 @ 0xd88f0c         trace dump gate
    scan_cell_10 @ 0xd88f10        per-pass trace gate
    negated_mode_flag @ 0x67ae04   low bit read as uVar3 mode bit
    entry_zero_b @ 0x67ae08        set -1 at the last-pass marker
    group_count_a @ 0x68ca84       bank-A entry count (carries across)
    trace_write_flag @ 0x26c5d80   == 1 gates each trace sub-block
    growth_iteration_count @ 0x48d810  inner-loop iteration counter
    closure_status_bits @ 0xd88e84 raw dword status (-2/-1/1/pass bits);
                                   doubles as the element store index
    growth_abort_flag @ 0xd88e88   set 1 on the f00==0 abort
    limit_tail_flag @ 0xd88ec4     set -1 in the 2066d tail block
  float32 runtime cells:
    limit_init_cell @ 0xd8b630     header init (stored only in this function)
    growth_converged_index @ 0xd88e80  0.0 until convergence; then the
                                   winning pass index (read as (int))
    viscous_scale_cell @ 0xd893d0  <= 0.0 tested in the ee8!=1 tree
    viscous_step_cell @ 0xd89560   squared into the seed polynomial
    limit_denominator_cell @ 0xd8ae60  computed formula denominator
    limit_ratio_cell @ 0xd8a9b0    cb98/denominator ratio (local_8 seed)
    sweep_rate_cell @ 0x67ac70     |x| vs 0x47a690 selects fit vs formula
    element_limit_base @ 0x679820  FUN_0042155e by-ref target
    bank_b_mode_copy @ 0xd8cb60    passed by address to FUN_00421876
    bank_b_header_copy @ 0xd8cb80  reference-temperature cell (formula core)
    bank_b_fill_value @ 0xd8cb8c   limit-value cell (formula core)
    bank_b_const_bits_4..8 @ 0xd8cb94..0xd8cba4  the cb98..cba4 limit-state
                                   cells (any < 0.0 aborts; cba0/cba4 <= 0.0
                                   aborts on the ee8==1 path)
    viscous_denominator @ 0x678510 common formula divisor
    viscous_gain @ 0x678528        common formula multiplier
    viscous_fit_coeff @ 0x678530   sqrt-wait input (fit coefficient)
    viscous_fit_scale @ 0x678534   multiplies the 0x709 chain value
    viscous_fit_result @ 0x678538  scale base (product seed)
    viscous_unit_factor @ 0x6799b0 unit factor in the local_48 product
    growth_seed_a @ 0x6771b4       = growth_seed_cell
    growth_seed_b @ 0x677b28       = growth_limit_cell
    quadratic_term_coeff @ 0x1dc3aa8  x*x*C + 0.0 polynomial shape
    linear_term_coeff @ 0x1dc39e4  * viscous_fit_result product seed
    viscous_queue_value @ 0x678860 negated x87-wait argument
    limit_output_a @ 0x676820      tail-block output cell
    limit_output_b @ 0x676824      tail-block output cell
    limit_output_pass @ 0x676828   set to the current pass index
    growth slots @ 0x48d7e8..0x48d81c (iteration workspace; see comments)
    growth_seed_cell @ 0x48d4c8 / growth_limit_cell @ 0x48d658 (seeds)
  float32 arrays (element-indexed; index 0 = native base):
    growth_history_row @ 0x6771b0  (d810-indexed history)
    growth_limit_hi_row @ 0x676838
    growth_limit_lo_row @ 0x677b20
    element_scratch_row @ 0xd89ebc (puVar19 walker)
    element_limit_row @ 0x67981c   (pfVar6 walker)
    streamwise_arc_length @ 0x678ba0
    element_limit_scratch @ 0x67853c
    limit_curve_lo @ 0x678d2c / limit_curve_hi @ 0x678d30
    element_limit_store @ 0xd8a9ac / element_ratio_store @ 0xd8ae5c /
    element_result_store @ 0xd8afec   ((int)closure_status_bits indexed)
    element_weight_row @ 0xd8955c
    limit_output_row @ 0x676840    ([0] stored)
  .data float constants (raw DAT_ names kept; native values UNRESOLVED —
  zero-initialised placeholders, same convention as FUN_00419a85.py):
    DAT_0047a538/DAT_0047a530 (0.0 / 0.0 pivots), 0x47a674/0x47a518/
    0x47a670/0x47a66c/0x47a688/0x47a68c/0x47a554/0x47a4b8/0x47a544/
    0x47a54c/0x47a550/0x47a55c/0x47a5c8/0x47a5c4/0x47a5d4/0x47a5d0/
    0x47a5e8/0x47a5a4/0x47a5a0/0x47a5a8/0x47a5ac/0x47a584/0x47a6b8/
    0x47a5c0/0x47a5bc/0x47a5b8 (float32), 0x47a690/0x47a6a8/0x47a6b0/
    0x47a6a0/0x47a678/0x47a680/0x47a5e0/0x47a5d8/0x47a598/0x47a590/
    0x47a588 (float64) and the 0x47a5f0..0x47a668 polynomial block.
  Address-only constants (format-string pointers; contents not exported):
    the DAT_0047a5xx/DAT_00480xxx/DAT_00481xxx message-text pointers.
Calls:
  sqrt_wait_stub (0x44c058), x87_wait_op24 (0x4504ff),
  math_wait_stub_op19 (0x44c076), math_wait_stub_op22 (0x44c1c9)
  (polished WAIT stubs),
  FUN_00444f80 (0x444f80) / FUN_004455e0 (0x4455e0) (trace sinks; pending),
  FUN_0042155e (0x42155e) / FUN_0042112f (0x42112f) / FUN_00421876
  (0x421876) (interpolation/fit helpers; pending),
  FUN_00420b8b (0x420b8b) / FUN_00420e49 (0x420e49) (integration/root-find
  driver + callback, this batch; pending),
  FUN_0042131e (0x42131e) / FUN_00420f04 (0x420f04) (passed as code
  pointers; pending)

Translation notes (preserved verbatim from the raw translation):
- CONCAT44 locals: Ghidra's `local_74 = CONCAT44(hi, lo)` maps to the
  register pair hi @ EBP-0x6c / lo @ EBP-0x70 (verified against the listing:
  0x41f7xx stores). `local_74._4_4_` is the HI half, `(int)local_74` the LO
  half as raw int32 bits. Modelled as the pair (l74_hi, l74_lo).
- sqrt_wait_stub / x87_wait_op24 call sites: the pseudo shows bare calls;
  the listing builds each ST0 argument immediately before the CALL
  (e.g. 0x41ef30: arg = viscous_fit_coeff; 0x41ef39: arg = DAT_0047a6b8;
  the in-loop pairs take local_1c and -viscous_queue_value).
  Translated with explicit args; each site noted inline.
- NaN semantics of the FCOMP/FNSTSW idioms (AND AH,0x5 / 0x41 + SETx):
  modelled with explicit math.isnan clauses; the idioms were verified
  against the listing one by one. In particular line "~301": the break
  conditions are plain ordered comparisons (NaN does NOT break), matching
  `fVar11 < 5e0 or 5d8 < fVar11` under Python semantics.
- puVar19 is an `undefined *` walker: the pseudo's byte offsets (+0x1f44,
  -0x95c, ...) are all multiples of 4; the arrays below are element-indexed
  and the walker is an element index.
- pfVar6/pfVar8 walk element_limit_row; the pseudo's indices ([-799],
  [0x25d], ...) are relative to the CURRENT walker (already incremented at
  the top of the outer loop) — kept as a walker index walker_limit.
- The `local_5c` / `range_check_gate` style counters are small ints in
  float slots (1.4013e-45 = bit pattern 1); modelled as ints where
  int-valued.
- closure_status_bits is a raw-dword status cell (float NaN bit patterns
  0xfffffffe/0xffffffff, int 1, or float local_5c bits); modelled as _I32
  bit container and compared bitwise / as uint per the listing.
- x87 float10 (80-bit) modelled as Python float (binary64); ROUNDING note.
- extraout_ST1_* / in_ST* / ffree(...) lines are Ghidra x87-state
  artifacts; noted, not modelled.
- NOTE (0x41f8a1 guard): the raw pseudo rendered the guard as
  `d810 < 2 == 0`, a Python chained comparison that is always False (dead
  block). The listing comment and the module docstring ("the in-loop pairs
  take local_1c and -0x678860") show the intended test is `d810 >= 2`;
  translated as such. Flagged for the completion audit.
- The always-taken Ghidra branches (`if goto_fa34 or True:`, the single
  trip `while True` modelling `goto LAB_0041fe09`) are written as plain
  blocks; control flow is identical.


Moved from the flat ``port_sync/FUN_0041ef0e.py`` to
``pansym/viscous/viscous_limit_growth_solve.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0041ef0e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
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
    from pansym.viscous.monomial_series_accumulate import FUN_0042155e  # native 0x42155e (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042155e(*args):
        raise NotImplementedError("FUN_0042155e (0x42155e) is a pending export")
try:
    from pansym.viscous.bisection_root_solve import FUN_0042112f  # native 0x42112f (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042112f(*args):
        raise NotImplementedError("FUN_0042112f (0x42112f) is a pending export")
try:
    from pansym.viscous.sorted_table_lookup_interpolate import FUN_00421876  # native 0x421876 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00421876(*args):
        raise NotImplementedError("FUN_00421876 (0x421876) is a pending export")
try:
    from pansym.viscous.viscous_limit_eval_callback import FUN_0042131e  # native 0x42131e (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042131e(*args):
        raise NotImplementedError("FUN_0042131e (0x42131e) is a pending export")
try:
    from pansym.viscous.lookup_x_table_interpolate import FUN_00420f04  # native 0x420f04 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00420f04(*args):
        raise NotImplementedError("FUN_00420f04 (0x420f04) is a pending export")
try:
    from pansym.viscous.adaptive_quadrature_driver import FUN_00420b8b  # native 0x420b8b (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00420b8b(*args):
        raise NotImplementedError("FUN_00420b8b (0x420b8b) is a pending export")
try:
    from pansym.viscous.worker_function_ratio import FUN_00420e49  # native 0x420e49 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00420e49(*args):
        raise NotImplementedError("FUN_00420e49 (0x420e49) is a pending export")

from pansym.native.crtmath import sqrt_wait_stub        # native 0x44c058 (polished)
from pansym.native.math_wait_stub_op24 import math_wait_stub_op24 as x87_wait_op24  # native 0x4504ff
from pansym.native.crtmath import math_wait_stub_op19   # native 0x44c076 (polished)
from pansym.native.crtmath import math_wait_stub_op22   # native 0x44c1c9 (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    """Unsigned 32-bit view of a dword."""
    return x & 0xFFFFFFFF


def _f32(x: float) -> float:
    """Round a Python float to binary32 (models FLD float / FSTP float)."""
    return struct.unpack('<f', struct.pack('<f', x))[0]


def _bits_of_f32(x: float) -> int:
    """Reinterpret a float32 value as int32 bit pattern (raw dword move)."""
    return _i32(struct.unpack("<I", struct.pack("<f", x))[0])


class _I32:
    """One int32 slot (dword); also serves as a float32 bit container."""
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
    """Sparse float32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def get(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = _f32(v)


# ---- int32 / status cells (registry names; see module docstring) ----
growth_converged_index = _F32()   # @ 0xd88e80 (float; also read as (int) index)
closure_status_bits = _SI32(0xD88E84)      # @ 0xd88e84 status bits (0xfffffffe/-1/1/...) (arena-backed: shared native cell)
growth_abort_flag = _SI32(0xD88E88)        # @ 0xd88e88 (arena-backed: shared native cell)
viscous_path_flag = _SI32(0xD88EC0)        # @ 0xd88ec0 (registry) (arena-backed: shared native cell)
limit_tail_flag = _SI32(0xD88EC4)          # @ 0xd88ec4 (arena-backed: shared native cell)
sort_chain_carry = _SI32(0xD88EC8)         # @ 0xd88ec8 (registry) (arena-backed: shared native cell)
element_work_count = _SI32(0xD88EE0)       # @ 0xd88ee0 (registry) (arena-backed: shared native cell)
range_check_gate = _SI32(0xD88EE8)         # @ 0xd88ee8 (registry) (arena-backed: shared native cell)
header_mirror = _SI32(0xD88EFC)            # @ 0xd88efc (registry) (arena-backed: shared native cell)
scan_cell_5 = _SI32(0xD88F00)              # @ 0xd88f00 (registry) (arena-backed: shared native cell)
scan_cell_9 = _SI32(0xD88F0C)              # @ 0xd88f0c (registry) (arena-backed: shared native cell)
scan_cell_10 = _SI32(0xD88F10)             # @ 0xd88f10 (registry) (arena-backed: shared native cell)
negated_mode_flag = _SI32(0x67AE04)        # @ 0x67ae04 (registry) (arena-backed: shared native cell)
entry_zero_b = _SI32(0x67AE08)             # @ 0x67ae08 (registry) (arena-backed: shared native cell)
group_count_a = _SI32(0x68CA84)            # @ 0x68ca84 (registry) (arena-backed: shared native cell)
trace_write_flag = _SI32(0x26C5D80)         # @ 0x26c5d80 (registry) (arena-backed: shared 0x26c5d block)
growth_iteration_count = _I32()   # @ 0x48d810 iteration counter
# ---- float32 runtime cells ----
limit_init_cell = _F32()          # @ 0xd8b630 header init (stored only here)
viscous_scale_cell = _F32()       # @ 0xd893d0
viscous_step_cell = _F32()        # @ 0xd89560
limit_denominator_cell = _F32()   # @ 0xd8ae60 computed denominator store
limit_ratio_cell = _F32()         # @ 0xd8a9b0 cb98/denominator ratio store
bank_b_mode_copy = _F32()         # @ 0xd8cb60 (registry)
bank_b_header_copy = _F32()       # @ 0xd8cb80 (registry)
bank_b_fill_value = _F32()        # @ 0xd8cb8c (registry)
bank_b_const_bits_4 = _F32()      # @ 0xd8cb94 (registry)
bank_b_const_bits_5 = _F32()      # @ 0xd8cb98 (registry)
bank_b_const_bits_6 = _F32()      # @ 0xd8cb9c (registry)
bank_b_const_bits_7 = _F32()      # @ 0xd8cba0 (registry)
bank_b_const_bits_8 = _F32()      # @ 0xd8cba4 (registry)
sweep_rate_cell = _F32()          # @ 0x67ac70
element_limit_base = _F32()       # @ 0x679820
viscous_denominator = _F32()      # @ 0x678510
viscous_gain = _F32()             # @ 0x678528
viscous_fit_coeff = _F32()        # @ 0x678530
viscous_fit_scale = _F32()        # @ 0x678534
viscous_fit_result = _F32()       # @ 0x678538
viscous_unit_factor = _F32()      # @ 0x6799b0
growth_seed_a = _F32()            # @ 0x6771b4
growth_seed_b = _F32()            # @ 0x677b28
quadratic_term_coeff = _F32()     # @ 0x1dc3aa8
linear_term_coeff = _F32()        # @ 0x1dc39e4
viscous_queue_value = _F32()      # @ 0x678860
limit_output_a = _F32()           # @ 0x676820
limit_output_b = _F32()           # @ 0x676824
limit_output_pass = _F32()        # @ 0x676828
# growth/iteration slots (0x48d4c4..0x48d81c block)
growth_slot_d4c8 = _F32()         # @ 0x48d4c8 seed cell
growth_slot_d658 = _F32()         # @ 0x48d658 limit cell
growth_slot_d800 = _F32()         # @ 0x48d800 interpolated value
growth_slot_d804 = _F32()         # @ 0x48d804 interpolation target
growth_slot_d808 = _F32()         # @ 0x48d808 polynomial input
growth_slot_d80c = _F32()         # @ 0x48d80c ratio seed
growth_slot_d7f0 = _F32()         # @ 0x48d7f0 accumulator
growth_slot_d7ec = _F32()         # @ 0x48d7ec
growth_slot_d7e8 = _F32()         # @ 0x48d7e8
growth_slot_d7f4 = _F32()         # @ 0x48d7f4
growth_slot_d7f8 = _F32()         # @ 0x48d7f8
growth_slot_d7fc = _F32()         # @ 0x48d7fc interpolation result
growth_slot_d814 = _F32()         # @ 0x48d814 FUN_0042155e by-ref arg
growth_slot_d818 = _F32()         # @ 0x48d818 FUN_0042112f out cell
growth_slot_d81c = _F32()         # @ 0x48d81c ratio
# ---- float32 constant cells (raw dword moves / FLD float) ----
DAT_0047a538 = _F32(0.0)   # @ 0x47a538
DAT_0047a530 = _F32(0.0)   # @ 0x47a530
DAT_0047a674 = _F32()      # @ 0x47a674
DAT_0047a518 = _F32()      # @ 0x47a518
DAT_0047a670 = _F32()      # @ 0x47a670
DAT_0047a66c = _F32()      # @ 0x47a66c
DAT_0047a688 = _F32()      # @ 0x47a688
DAT_0047a68c = _F32()      # @ 0x47a68c
DAT_0047a554 = _F32()      # @ 0x47a554
DAT_0047a4b8 = _F32()      # @ 0x47a4b8
DAT_0047a544 = _F32()      # @ 0x47a544
DAT_0047a54c = _F32()      # @ 0x47a54c
DAT_0047a550 = _F32()      # @ 0x47a550
DAT_0047a55c = _F32()      # @ 0x47a55c
DAT_0047a5c8 = _F32()      # @ 0x47a5c8
DAT_0047a5c4 = _F32()      # @ 0x47a5c4
DAT_0047a5d4 = _F32()      # @ 0x47a5d4
DAT_0047a5d0 = _F32()      # @ 0x47a5d0
DAT_0047a5e8 = _F32()      # @ 0x47a5e8
DAT_0047a5a4 = _F32()      # @ 0x47a5a4
DAT_0047a5a0 = _F32()      # @ 0x47a5a0
DAT_0047a5a8 = _F32()      # @ 0x47a5a8
DAT_0047a5ac = _F32()      # @ 0x47a5ac
DAT_0047a584 = _F32()      # @ 0x47a584
DAT_0047a6b8 = _F32()      # @ 0x47a6b8
DAT_0047a5c0 = _F32()      # @ 0x47a5c0 (passed by address)
DAT_0047a5bc = _F32()      # @ 0x47a5bc (passed by address)
DAT_0047a5b8 = _F32()      # @ 0x47a5b8 (passed by address)
# float64 constants (FLD/FCOMP/FMUL double ptr)
DAT_0047a690 = _F64()      # @ 0x47a690
DAT_0047a6a8 = _F64()      # @ 0x47a6a8
DAT_0047a6b0 = _F64()      # @ 0x47a6b0
DAT_0047a6a0 = _F64()      # @ 0x47a6a0
DAT_0047a678 = _F64()      # @ 0x47a678
DAT_0047a680 = _F64()      # @ 0x47a680
DAT_0047a5e0 = _F64()      # @ 0x47a5e0
DAT_0047a5d8 = _F64()      # @ 0x47a5d8
DAT_0047a598 = _F64()      # @ 0x47a598
DAT_0047a590 = _F64()      # @ 0x47a590
DAT_0047a588 = _F64()      # @ 0x47a588
for _a in (0x47a628, 0x47a620, 0x47a618, 0x47a610, 0x47a608, 0x47a600,
           0x47a5f8, 0x47a5f0, 0x47a668, 0x47a660, 0x47a658, 0x47a650,
           0x47a648, 0x47a640, 0x47a638, 0x47a630):
    globals()["DAT_%08x" % _a] = _F64()   # @ each address (double constants)
# ---- arrays ----
growth_history_row = _SF32Arr(0x6771B0)     # @ 0x6771b0 (d810-indexed) (arena-backed: shared native array)
growth_limit_hi_row = _SF32Arr(0x676838)   # @ 0x676838 (arena-backed: shared native array)
growth_limit_lo_row = _SF32Arr(0x677B20)   # @ 0x677b20 (arena-backed: shared native array)
element_scratch_row = _SF32Arr(0xD89EBC)   # @ 0xd89ebc (walker) (arena-backed: shared native array)
element_limit_row = _SF32Arr(0x67981C)       # @ 0x67981c (walker) (arena-backed: shared native array)
streamwise_arc_length = _SF32Arr(0x678BA0)  # @ 0x678ba0 (arena-backed: shared native array)
element_limit_scratch = _SF32Arr(0x67853C)  # @ 0x67853c (arena-backed: shared native array)
limit_curve_lo = _SF32Arr(0x678D2C)             # @ 0x678d2c (arena-backed: shared native array)
limit_curve_hi = _SF32Arr(0x678D30)             # @ 0x678d30 (arena-backed: shared native array)
element_limit_store = _SF32Arr(0xD8A9AC)   # @ 0xd8a9ac (arena-backed: shared native array)
element_ratio_store = _SF32Arr(0xD8AE5C)   # @ 0xd8ae5c (arena-backed: shared native array)
element_result_store = _SF32Arr(0xD8AFEC)  # @ 0xd8afec (arena-backed: shared native array)
element_weight_row = _SF32Arr(0xD8955C)     # @ 0xd8955c (arena-backed: shared native array)
limit_output_row = _SF32Arr(0x676840)         # @ 0x676840 ([0] stored) (arena-backed: shared native array)
# ---- address-only constants (format strings / arg blocks) ----
DAT_0047a698 = object()    # @ 0x47a698
DAT_0047a5b0 = object()    # @ 0x47a5b0
DAT_0047a580 = object()    # @ 0x47a580
DAT_0047a568 = object()    # @ 0x47a568
DAT_0047a560 = object()    # @ 0x47a560
DAT_004816d0 = object()    # @ 0x4816d0
DAT_004813d4 = object()    # @ 0x4813d4
DAT_00481550 = object()    # @ 0x481550
DAT_00481658 = object()    # @ 0x481658
DAT_004815dc = object()    # @ 0x4815dc
DAT_00481384 = object()    # @ 0x481384
DAT_004810c0 = object()    # @ 0x4810c0
DAT_004812f0 = object()    # @ 0x4812f0
DAT_004812a8 = object()    # @ 0x4812a8
DAT_00481010 = object()    # @ 0x481010
DAT_0048112c = object()    # @ 0x48112c
DAT_00480f9c = object()    # @ 0x480f9c
DAT_00480f34 = object()    # @ 0x480f34
DAT_00480eb8 = object()    # @ 0x480eb8
DAT_004819d8 = object()    # @ 0x4819d8
DAT_00481968 = object()    # @ 0x481968
DAT_00481928 = object()    # @ 0x481928
DAT_004818e8 = object()    # @ 0x4818e8
DAT_004819c0 = object()    # @ 0x4819c0
DAT_004819a8 = object()    # @ 0x4819a8
DAT_00481a10 = object()    # @ 0x481a10
DAT_004819f0 = object()    # @ 0x4819f0
DAT_00481a68 = object()    # @ 0x481a68
DAT_00481a30 = object()    # @ 0x481a30
DAT_004818ac = object()    # @ 0x4818ac
DAT_00481870 = object()    # @ 0x481870


def viscous_limit_growth_solve() -> None:
    """Mirror of 0x41ef0e..0x420ab4. No arguments, returns None."""
    # trace buffer: native int[8] at EBP-0x40 (only [0] used).
    trace_buf = [0]
    # ================= 0x41ef2d-0x41ef4d: header stores ===============
    growth_converged_index.value = 0.0
    closure_status_bits.value = 0
    limit_init_cell.value = DAT_0047a538.value   # float slot (raw dword copy)
    growth_abort_flag.value = 0
    bank_b_mode_copy.value = DAT_0047a538.value
    bank_b_header_copy.value = DAT_0047a538.value
    bank_b_fill_value.value = DAT_0047a538.value
    bank_b_const_bits_4.value = DAT_0047a538.value
    bank_b_const_bits_5.value = DAT_0047a538.value
    bank_b_const_bits_6.value = DAT_0047a538.value
    local_14 = DAT_0047a538.value
    # 0x41ef30: FLD [0x678530] -> sqrt_wait_stub(viscous_fit_coeff)
    fVar11 = sqrt_wait_stub(viscous_fit_coeff.value)
    local_18 = _f32(fVar11)
    # 0x41ef39: FLD [0x47a6b8] -> x87_wait_op24(DAT_0047a6b8)
    fVar11 = x87_wait_op24(DAT_0047a6b8.value)
    local_1c = _f32(fVar11)
    # 0x41ef46-0x41ef61: fVar11 = cb80*0x47a4b8 - (double)0x47a6b0
    fVar11 = _f32(bank_b_header_copy.value * DAT_0047a4b8.value
                  - DAT_0047a6b0.value)
    local_20 = _f32((bank_b_header_copy.value * DAT_0047a554.value
                     - DAT_0047a6a8.value) / fVar11)
    local_24 = _f32((DAT_0047a6a0.value - bank_b_header_copy.value) / fVar11)
    local_8 = local_24
    # ============ 0x41ef61-0x41f0a1: limit-state branch tree ============
    # SETZ idiom on AND AH,0x5 (C0|C2): "x >= 538" is false (message path)
    # when x < 538 OR unordered(NaN).
    if (bank_b_const_bits_5.value < DAT_0047a538.value
            or math.isnan(bank_b_const_bits_5.value)
            or bank_b_const_bits_6.value < DAT_0047a538.value
            or math.isnan(bank_b_const_bits_6.value)
            or bank_b_const_bits_7.value < DAT_0047a538.value
            or math.isnan(bank_b_const_bits_7.value)
            or bank_b_const_bits_8.value < DAT_0047a538.value
            or math.isnan(bank_b_const_bits_8.value)):
        # -> LAB_00420a92 (message + return)
        trace_buf[0] = 0
        viscous_path_flag.value = -1
        FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698, 0,
                     DAT_004816d0)
        return
    if range_check_gate.value != 1:
        # ---- 0x41f11b-0x41f4b2: ee8 != 1 tree ----
        if (bank_b_const_bits_5.value == DAT_0047a538.value
                and bank_b_const_bits_6.value == DAT_0047a538.value):
            if (header_mirror.value == 1
                    or abs(sweep_rate_cell.value) < DAT_0047a690.value
                    or math.isnan(sweep_rate_cell.value)):
                growth_slot_d4c8.value = DAT_0047a538.value
                growth_slot_d658.value = DAT_0047a538.value
            else:
                FUN_0042155e(DAT_004819d8, growth_slot_d4c8,
                             element_limit_base,
                             growth_slot_d814, DAT_0047a688, DAT_0047a68c)
                growth_slot_d658.value = _f32(growth_slot_d4c8.value
                                              / sweep_rate_cell.value)
                if (DAT_0047a538.value <= growth_slot_d658.value
                        or math.isnan(growth_slot_d658.value)):
                    # -> LAB_00420a92
                    trace_buf[0] = 0
                    viscous_path_flag.value = -1
                    FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_004813d4)
                    return
        else:
            if viscous_scale_cell.value <= DAT_0047a538.value:
                # -> LAB_00420a92
                trace_buf[0] = 0
                viscous_path_flag.value = -1
                FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                             0, DAT_00481550)
                return
            if bank_b_const_bits_6.value == DAT_0047a538.value:
                fVar11 = sweep_rate_cell.value
                if DAT_0047a690.value <= abs(fVar11):
                    if DAT_0047a538.value < sweep_rate_cell.value:
                        local_4c = DAT_0047a674.value
                        FUN_0042112f(local_4c, DAT_0047a538,
                                     bank_b_const_bits_5,
                                     FUN_0042131e, DAT_0047a670,
                                     growth_slot_d4c8, growth_slot_d818)
                    if sweep_rate_cell.value < DAT_0047a538.value:
                        FUN_0042112f(DAT_0047a538, DAT_0047a518,
                                     bank_b_const_bits_5, FUN_0042131e,
                                     DAT_0047a670, growth_slot_d4c8,
                                     growth_slot_d818)
                    fVar11 = growth_slot_d4c8.value / sweep_rate_cell.value
                else:
                    growth_slot_d4c8.value = DAT_0047a538.value
                    fVar11 = (viscous_step_cell.value * viscous_step_cell.value
                              * quadratic_term_coeff.value
                              + DAT_0047a530.value)
                    in_ST1 = ((fVar11 - DAT_0047a6a8.value)
                              * (local_1c * DAT_0047a544.value
                                 - local_18 * DAT_0047a54c.value)
                              * local_18)
                    in_ST2 = ((element_limit_base.value
                               + DAT_0047a6a8.value)
                              * fVar11 - DAT_0047a6a8.value)
                    limit_denominator_cell.value = _f32(
                        (((DAT_0047a680.value
                           - local_18 * DAT_0047a55c.value) * in_ST2
                          + DAT_0047a6a8.value) * DAT_0047a678.value
                         + in_ST1))
                    limit_ratio_cell.value = (
                        bank_b_const_bits_5.value
                        / limit_denominator_cell.value)
                    local_48 = (viscous_gain.value * viscous_unit_factor.value
                                * viscous_fit_result.value)
                    local_8 = limit_ratio_cell.value
                    # 0x41f3d5: x87_wait_op24 arg = local_8 ([EBP-0x4])
                    fVar11 = x87_wait_op24(local_8)
                    fVar11 = -((local_8 * local_8 * viscous_denominator.value)
                               / (fVar11 * local_48))
                growth_slot_d658.value = _f32(fVar11)
            else:
                local_8 = (viscous_gain.value * viscous_unit_factor.value
                           * viscous_fit_result.value)
                fVar11 = x87_wait_op24()   # native ST0 = 0.0 default
                in_ST1 = bank_b_const_bits_6.value
                growth_slot_d658.value = _f32(
                    -((in_ST1 * in_ST1 * viscous_denominator.value)
                      / (fVar11 * local_8)))
                growth_slot_d4c8.value = (growth_slot_d658.value
                                          * sweep_rate_cell.value)
        # ---- 0x41f4b2-0x41f5b6: common tail of the ee8 != 1 tree ----
        growth_iteration_count.value = 1
        local_48 = (viscous_step_cell.value * viscous_step_cell.value
                    * quadratic_term_coeff.value + DAT_0047a530.value)
        growth_seed_a.value = growth_slot_d4c8.value
        growth_seed_b.value = growth_slot_d658.value
        local_50 = linear_term_coeff.value * viscous_fit_result.value
        local_c = -local_50
        limit_output_row.set(0, DAT_0047a538.value)
        local_54 = DAT_0047a66c.value
        local_58 = _f32(DAT_0047a6a8.value
                        / (bank_b_header_copy.value - DAT_0047a6a8.value))
        fVar11 = _f32(bank_b_header_copy.value * DAT_0047a4b8.value
                      - DAT_0047a6b0.value)
        growth_slot_d80c.value = _f32(
            (bank_b_header_copy.value + DAT_0047a6a8.value) / fVar11)
        local_4c = local_50
        local_8 = growth_slot_d80c.value
        if trace_write_flag.value == 1 and scan_cell_10.value == 1:
            trace_buf[0] = 0
            FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                         0, DAT_0048112c)
        # ============ 0x41f5b6-0x41f609: main iteration loops =============
        pass_index = 0               # int counter (float slot, bit pattern)
        walker_coef = 0              # local_60 element walker (0x48d4c4 base)
        walker_scratch = 0           # local_64 element walker (0x67853c base)
        walker_elem = 0              # puVar19 element walker (0xd89ebc base)
        walker_limit = 0             # pfVar6 element walker (0x67981c base)
        local_coef_block = _F32Arr("local_coef_block")  # @ 0x48d4c4
        while True:                 # outer do-while (exit: pass_index == ee0)
            pass_index = pass_index + 1
            walker_limit = walker_limit + 1   # pfVar8 = pfVar6 + 1 (tail)
            walker_coef = walker_coef + 1
            walker_scratch = walker_scratch + 1
            walker_elem_next = walker_elem + 1   # puVar7 = puVar19 + 4
            d810 = growth_iteration_count.value
            goto_fa34 = False
            while True:             # inner while (0x41f609)
                # 0x41f622-0x41f63a: local_c += local_4c; local_10 = +local_4c
                fVar11 = local_c + local_4c
                local_c = _f32(fVar11)
                local_10 = _f32(fVar11 + local_4c)
                local_c_ref = [local_c]
                FUN_00421876(streamwise_arc_length, element_limit_base,
                             element_work_count,
                             local_c_ref, growth_slot_d808)
                local_c = local_c_ref[0]
                if local_c == local_54:
                    growth_slot_d804.value = growth_slot_d800.value
                else:
                    local_c_ref = [local_c]
                    FUN_00421876(streamwise_arc_length, viscous_step_cell,
                                 element_work_count,
                                 local_c_ref, growth_slot_d804)
                    local_c = local_c_ref[0]
                local_10_ref = [local_10]
                FUN_00421876(streamwise_arc_length, viscous_step_cell,
                             element_work_count,
                             local_10_ref, growth_slot_d800)
                local_10 = local_10_ref[0]
                FUN_00421876(streamwise_arc_length, sweep_rate_cell,
                             element_work_count,
                             local_10_ref, growth_slot_d7fc)
                # 0x41f6a4-0x41f744: polynomial coefficient block
                d808 = growth_slot_d808.value
                fVar11 = (((-d808 * DAT_0047a628.value - DAT_0047a620.value)
                           * d808 - DAT_0047a618.value) * d808
                          + DAT_0047a610.value)
                fVar17 = (((d808 * DAT_0047a608.value + DAT_0047a600.value)
                           * d808 + DAT_0047a5f8.value) * d808
                          + DAT_0047a5f0.value)
                in_ST1 = growth_history_row.get(d810)
                in_ST2 = in_ST1 * in_ST1
                local_68 = _f32((-(fVar17 * DAT_0047a4b8.value * in_ST1)
                                 - fVar11) * in_ST2
                                + (((d808 * DAT_0047a668.value
                                     + DAT_0047a660.value) * d808
                                    - DAT_0047a658.value) * d808
                                   + DAT_0047a650.value))
                fVar17 = fVar17 * DAT_0047a554.value * in_ST1
                local_6c = 0.0
                viscous_queue_value.value = _f32(
                    (fVar11 * DAT_0047a4b8.value + fVar17) * in_ST1
                    + (((-d808 * DAT_0047a648.value - DAT_0047a640.value)
                        * d808 + DAT_0047a638.value) * d808
                       + DAT_0047a630.value))
                # local_74 = CONCAT44(local_c/0x678538, local_10/0x678538):
                # hi = local_c/x, lo = local_10/x
                l74_hi = _f32(local_c / viscous_fit_result.value)
                l74_lo = _f32(local_10 / viscous_fit_result.value)
                # 0x41f758-0x41f776: FUN_00420b8b(&local_74+4, &local_74,
                #                                FUN_00420e49, &local_6c)
                fVar11 = FUN_00420b8b(_F32(l74_hi), _F32(l74_lo),
                                      FUN_00420e49, [local_6c])
                fVar2 = _f32(fVar11)
                # line 264: local_74 = CONCAT44(fVar2, (int)local_74)
                l74_hi = fVar2
                if local_6c != 0.0 and fVar2 != DAT_0047a538.value:
                    # -> LAB_00420a92
                    trace_buf[0] = 0
                    viscous_path_flag.value = -1
                    FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_00481384)
                    return
                # line 270: local_74 = CONCAT44(fVar2, (uint)(d810 < 2))
                l74_lo = _f32(1 if growth_iteration_count.value < 2 else 0)
                # 0x41f8a1 guard (raw pseudo `d810 < 2 == 0` was a chained
                # comparison; the listing test is d810 >= 2 — see docstring):
                if growth_iteration_count.value >= 2:
                    # 0x41f8a1-0x41f8b9: x87_wait_op24 args local_1c and
                    # -viscous_queue_value
                    fVar11 = x87_wait_op24(local_1c)
                    fVar17 = x87_wait_op24(-viscous_queue_value.value)
                    growth_slot_d7f8.value = _f32(fVar17 * fVar11)
                local_48 = (growth_slot_d800.value * growth_slot_d800.value
                            * quadratic_term_coeff.value
                            + DAT_0047a530.value)
                fVar11 = x87_wait_op24(local_1c)
                fVar17 = x87_wait_op24(-viscous_queue_value.value)
                in_ST1 = -(local_68 * fVar17 * fVar11 * l74_hi)
                in_ST2 = DAT_0047a538.value
                if _bits_of_f32(l74_lo) == 0:   # (int)local_74 (LO half bits)
                    in_ST2 = (fVar17 * fVar11
                              * growth_history_row.get(d810 + 0x25D)
                              / growth_slot_d7f8.value)
                growth_iteration_count.value = growth_iteration_count.value + 1
                d810 = d810 + 1
                growth_history_row.set(d810 - 0x25C, local_10)
                uVar3 = entry_zero_b.value
                local_4c = local_50
                growth_history_row.set(d810 + 0x25E, _f32(in_ST1 + in_ST2))
                fVar11 = growth_slot_d7fc.value * (in_ST1 + in_ST2)
                growth_history_row.set(d810 + 1, _f32(fVar11))
                iVar4 = growth_iteration_count.value
                if ((uVar3 & 1) != 0
                        and (bank_b_const_bits_4.value < local_c + local_50
                             and local_c - local_50
                             < bank_b_const_bits_5.value)):
                    local_4c = (bank_b_const_bits_5.value
                                - bank_b_const_bits_4.value
                                ) * DAT_0047a5e8.value
                local_54 = local_10
                if (fVar11 < DAT_0047a5e0.value
                        or DAT_0047a5d8.value < fVar11):
                    break
                if element_limit_row.get(walker_limit - 800) < local_10:
                    goto_fa34 = True
                    break
                if viscous_fit_result.value <= local_c:
                    # -> LAB_00420949 -> return
                    viscous_growth_dump_exit(trace_buf)
                    return
            # ----- normal inner-loop exit (0x41fa07 block, lines 305-311) ----
            if not goto_fa34:
                fVar2 = growth_history_row.get(d810)
                fVar1 = _f32(DAT_0047a5d8.value)
                if (not math.isnan(fVar2) and not math.isnan(fVar1)
                        and fVar2 > fVar1):
                    # -> LAB_00420937: message then LAB_00420949
                    trace_buf[0] = 0
                    viscous_path_flag.value = -1
                    FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_004810c0)
                    viscous_growth_dump_exit(trace_buf)
                    return
                closure_status_bits.value = -2      # 0xfffffffe (-NAN)
            # ----- LAB_0041fa34 (lines 312-560); always reached (both
            #       inner-loop exit paths converge here) -----
            if pass_index == range_check_gate.value:
                closure_status_bits.value = -1      # 0xffffffff (-NAN)
            fVar11 = ((element_limit_row.get(walker_limit - 800)
                       - growth_limit_hi_row.get(d810))
                      / (local_10 - growth_limit_hi_row.get(d810)))
            local_coef_block.set(walker_coef, _f32(
                (growth_history_row.get(d810)
                 - growth_history_row.get(d810 - 1))
                * fVar11 + growth_history_row.get(d810 - 1)))
            local_8 = _f32(
                (growth_limit_lo_row.get(d810 + 1)
                 - growth_limit_lo_row.get(d810))
                * fVar11 + growth_limit_lo_row.get(d810))
            local_coef_block.set(walker_coef + 100, local_8)
            FUN_0042155e(DAT_00481968,
                         (local_coef_block, walker_coef - 200),
                         (local_coef_block, walker_coef),
                         (element_limit_row, walker_limit + 1),
                         DAT_0047a5d4, DAT_0047a5d4)
            FUN_0042155e(DAT_00481928,
                         (element_scratch_row, walker_elem + 0x7D1),
                         (local_coef_block, walker_coef),
                         (element_limit_row, walker_limit + 1),
                         DAT_0047a5d4, DAT_0047a5d4)
            FUN_0042155e(DAT_004818e8,
                         (local_coef_block, walker_coef - 100),
                         (local_coef_block, walker_coef),
                         (element_limit_row, walker_limit + 1),
                         DAT_0047a5d4, DAT_0047a5d4)
            local_48 = (element_scratch_row.get(walker_elem - 0x257)
                        * element_scratch_row.get(walker_elem - 0x257)
                        * quadratic_term_coeff.value + DAT_0047a530.value)
            local_68 = _f32(
                (viscous_gain.value * local_8
                 * element_limit_row.get(walker_limit + 0x65)
                 * viscous_fit_result.value) / viscous_denominator.value)
            # 0x41fb9d-0x41fba5: x87_wait_op24 arg = local_24
            fVar11 = x87_wait_op24(local_24)
            local_68 = _f32(-(fVar11 * local_68))
            if DAT_0047a538.value < local_68:
                # 0x41fbb6: sqrt_wait_stub arg = local_68 ([EBP-0x64])
                fVar11 = sqrt_wait_stub(local_68)
                element_scratch_row.set(walker_elem + 0x2BD, _f32(fVar11))
            if (not math.isnan(local_68)
                    and local_68 < DAT_0047a538.value):
                element_scratch_row.set(walker_elem + 0x2BD,
                                        DAT_0047a5d0.value)
            fVar1 = _f32(element_limit_row.get(walker_limit + 1)
                         + DAT_0047a6a8.value)
            l74d = float(fVar1)            # local_74 as double
            in_ST2 = ((local_1c * DAT_0047a544.value
                       - local_18 * DAT_0047a54c.value) * local_18)
            fVar2 = _f32(
                (local_48 - DAT_0047a6a8.value) * in_ST2
                + ((-(local_coef_block.get(walker_coef)
                      * DAT_0047a550.value)
                    + DAT_0047a5c8.value)
                   * ((DAT_0047a680.value - local_18 * DAT_0047a55c.value)
                      * (local_48 * fVar1 - DAT_0047a6a8.value)
                      + DAT_0047a6a8.value)))
            in_ST1 = fVar2
            element_scratch_row.set(walker_elem + 0x3E9, fVar2)
            element_scratch_row.set(
                walker_elem + 0x321,
                _f32(element_scratch_row.get(walker_elem + 0x2BD) * in_ST1))
            element_scratch_row.set(
                walker_elem + 0x515,
                (element_scratch_row.get(walker_elem - 0x2BB)
                 * element_scratch_row.get(walker_elem + 0x2BD))
                / element_limit_row.get(walker_limit + 0x259))
            fVar2 = _f32(((in_ST1 - local_18 * local_48) + local_18)
                         / (local_48 * fVar1))
            element_scratch_row.set(walker_elem + 0x44D, fVar2)
            fVar2 = _f32(fVar2 * fVar1)
            element_scratch_row.set(walker_elem + 0x4B1, fVar2)
            bVar10 = pass_index != 1
            local_68 = _f32(
                ((local_48 - DAT_0047a6a8.value)
                 * (fVar2 + DAT_0047a6a8.value)
                 + local_coef_block.get(walker_coef - 100))
                * element_scratch_row.get(walker_elem + 0x2BD))
            element_scratch_row.set(walker_elem + 0x385, local_68)
            element_limit_scratch.set(
                walker_scratch,
                (local_68 * local_68
                 * element_limit_row.get(walker_limit + 0x44D))
                / element_limit_row.get(walker_limit + 0x259))
            if bVar10:
                fVar17 = -(element_limit_row.get(walker_limit - 700)
                           / (element_scratch_row.get(walker_elem - 0x257)
                              * local_8))
                fVar11 = DAT_0047a538.value
                if (not math.isnan(fVar17)
                        and fVar17 < fVar11):
                    fVar17 = DAT_0047a5d0.value
                if DAT_0047a538.value < fVar17:
                    local_8 = _f32(local_coef_block.get(walker_coef - 200)
                                   * DAT_0047a4b8.value)
                    # 0x41fd50/0x41fd70: sqrt_wait_stub arg = head of the
                    # kept x87 stack (UNRESOLVED carried value per
                    # FUN_004165c0 precedent); the result scales local_8:
                    fVar11 = sqrt_wait_stub(None)  # UNRESOLVED ST0 arg
                    growth_slot_d7f4.value = _f32(fVar11 * local_8)
                fVar11 = sqrt_wait_stub(None)      # UNRESOLVED ST0 arg
                fVar17 = growth_slot_d7f4.value
                element_scratch_row.set(walker_elem + 0x5DD,
                                        _f32(fVar17 / fVar11))
                in_ST1 = (fVar17 / fVar11) * element_limit_row.get(
                    walker_limit + 0x191)
                element_scratch_row.set(walker_elem + 0x641, _f32(in_ST1))
                fVar11 = (((growth_slot_d7f4.value * local_1c)
                           / element_scratch_row.get(walker_elem + 0x7D1))
                          * fVar11)
                element_scratch_row.set(walker_elem + 0x6A5, _f32(fVar11))
                fVar11 = (((element_limit_row.get(walker_limit - 400)
                            - element_scratch_row.get(walker_elem - 0x12B))
                           * fVar11)
                          / element_limit_row.get(walker_limit - 800))
                element_scratch_row.set(walker_elem + 0x709, _f32(fVar11))
                element_scratch_row.set(
                    walker_elem + 0x76D,
                    _f32(viscous_fit_scale.value * fVar11))
                if DAT_0047a538.value < in_ST1:
                    goto_fe09 = True
                elif scan_cell_5.value == 0:
                    growth_abort_flag.value = 1
                    sort_chain_carry.value = -1
                    # break outer do-while -> LAB_00420949
                    viscous_growth_dump_exit(trace_buf)
                    return
                else:
                    closure_status_bits.value = -2    # 0xfffffffe
                    goto_fe09 = False
            else:
                goto_fe09 = True
            # ---- LAB_0041fe09 block (lines 377-519); single trip (the raw
            #      `while True` re-entry model collapses to one if) ----
            if goto_fe09:
                if (bVar10 or viscous_scale_cell.value
                        != DAT_0047a538.value):
                    fVar12 = (element_scratch_row.get(walker_elem + 0x515)
                              * element_limit_row.get(walker_limit + 0x65)
                              * l74d * l74d)
                    fVar11 = viscous_gain.value
                    in_ST1 = element_scratch_row.get(walker_elem - 0x257)
                    fVar13 = in_ST1 * in_ST1
                    fVar17 = viscous_denominator.value
                    fVar2 = element_limit_row.get(walker_limit + 0x3E9)
                    fVar15 = viscous_fit_result.value
                    fVar1 = element_limit_row.get(walker_limit + 0x515)
                    # 0x41fe49: x87_wait_op24 arg = local_48
                    fVar14 = x87_wait_op24(local_48)
                    local_8 = _f32(
                        fVar14 * ((fVar12 * fVar12 * fVar11)
                                  / (fVar13 * fVar17 * fVar2
                                     * fVar15)) * fVar1)
                    element_limit_scratch.set(walker_scratch + 100, local_8)
                else:
                    element_limit_scratch.set(walker_scratch + 100,
                                              DAT_0047a5c4.value)
                fVar17 = l74d
                fVar11 = l74d
                l74d = (element_scratch_row.get(walker_elem + 0x515)
                        * element_limit_row.get(walker_limit + 0x65)
                        * fVar17 * fVar11)
                fVar15 = sqrt_wait_stub(None)  # UNRESOLVED ST0 arg
                bVar10 = growth_converged_index.value == 0.0
                local_8 = _f32(l74d / (fVar15
                                       * element_limit_row.get(
                                           walker_limit + 0x3E9)))
                element_scratch_row.set(walker_elem + 0x579, local_8)
                if bVar10:
                    local_8 = DAT_0047a530.value
                    FUN_0042155e(DAT_004819c0, growth_slot_d7f0,
                                 (element_limit_scratch,
                                  walker_scratch + 100),
                                 growth_slot_d814, DAT_0047a688,
                                 DAT_0047a68c)
                    fVar17 = math_wait_stub_op22()
                    growth_slot_d7f0.value = _f32(fVar17)
                    if group_count_a.value != 0:
                        fVar11 = element_scratch_row.get(
                            walker_elem + 0x2BD)
                        element_limit_scratch.set(
                            walker_scratch + 100,
                            (fVar11 * fVar11
                             * element_limit_row.get(walker_limit + 0x44D))
                            / element_limit_row.get(walker_limit + 0x259))
                    growth_slot_d7ec.value = element_scratch_row.get(
                        walker_elem + 0x579)
                    in_ST5 = element_scratch_row.get(walker_elem + 0x579)
                    if group_count_a.value != 0:
                        if 1 < group_count_a.value:
                            local_8_ref = [local_8]
                            FUN_00421876(DAT_00481a10, DAT_004819f0,
                                         DAT_0047a5c0,
                                         (element_scratch_row, walker_elem),
                                         local_8_ref)
                            local_8 = local_8_ref[0]
                        growth_slot_d7ec.value = element_scratch_row.get(
                            walker_elem + 0x515)
                    growth_slot_d7f0.value = (growth_slot_d7f0.value
                                              * local_8)
                    if growth_slot_d7f0.value <= in_ST5:
                        growth_converged_index.value = _f32(pass_index)
                    # goto LAB_00420220
                else:
                    # bVar10 False path (lines 453-519)
                    local_6c = 0.0
                    if group_count_a.value != 0:
                        fVar15 = element_scratch_row.get(
                            walker_elem + 0x2BD)
                        element_limit_scratch.set(
                            walker_scratch + 100,
                            (fVar15 * fVar15
                             * element_limit_row.get(walker_limit + 0x44D))
                            / element_limit_row.get(walker_limit + 0x259))
                    limit_output_pass.value = _f32(pass_index)
                    local_6c_ref = [local_6c]
                    fVar15 = FUN_00420b8b(
                        (limit_curve_lo, int(growth_converged_index.value)),
                        (element_limit_row, walker_limit - 700),
                        FUN_00420f04,
                        local_6c_ref)
                    local_6c = local_6c_ref[0]
                    local_68 = _f32(fVar15)
                    if (trace_write_flag.value == 1
                            and (local_6c != 0.0
                                 and local_68 != DAT_0047a538.value)):
                        trace_buf[0] = 0
                        FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                     DAT_0047a698, 0, DAT_00481078)
                    growth_slot_d81c.value = _f32(
                        local_68
                        / (element_limit_row.get(walker_limit - 700)
                           - limit_curve_lo.get(
                               int(growth_converged_index.value))))
                    local_8 = DAT_0047a530.value
                    local_68 = DAT_0047a530.value
                    if group_count_a.value == 0:
                        FUN_0042155e(DAT_004819a8, growth_slot_d7e8,
                                     growth_slot_d81c, growth_slot_d814,
                                     DAT_0047a688, DAT_0047a68c)
                        in_ST5 = element_scratch_row.get(
                            walker_elem + 0x579)
                    else:
                        FUN_00421876(DAT_004818ac, DAT_00481870,
                                     DAT_0047a5bc, growth_slot_d81c,
                                     growth_slot_d7e8)
                        in_ST5 = element_scratch_row.get(
                            walker_elem + 0x515)
                        if 1 < group_count_a.value:
                            local_68_ref = [local_68]
                            FUN_00421876(DAT_00481a68, DAT_00481a30,
                                         DAT_0047a5b8, bank_b_mode_copy,
                                         local_68_ref)
                            local_68 = local_68_ref[0]
                            local_8_ref = [local_8]
                            FUN_00421876(DAT_00481a10, DAT_004819f0,
                                         DAT_0047a5c0,
                                         (element_scratch_row, walker_elem),
                                         local_8_ref)
                            local_8 = local_8_ref[0]
                    local_14 = _f32(growth_slot_d7e8.value * local_68
                                    * local_8 + growth_slot_d7ec.value)
                    if (pass_index < range_check_gate.value
                            or in_ST5 < local_14):
                        pass    # -> LAB_00420220
                    else:
                        # LAB_00420664:
                        closure_status_bits.value = _bits_of_f32(
                            _f32(pass_index))
                        viscous_limit_state_tail(trace_buf, local_1c, local_14)
                        viscous_growth_dump_exit(trace_buf)
                        return
            # ---- LAB_00420220 (lines 563-637) ----
            if scan_cell_10.value == 1:
                if (growth_converged_index.value == 0.0
                        or (pass_index == int(growth_converged_index.value)
                            and trace_write_flag.value == 1)):
                    l6c = [_bits_of_f32(_f32(pass_index))]
                    trace_buf[0] = 0
                    FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                 DAT_0047a5b0, l6c, DAT_00480f9c)
                    l6c = [_bits_of_f32(local_coef_block.get(walker_coef))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        local_coef_block.get(walker_coef - 200))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        local_coef_block.get(walker_coef - 100))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        element_scratch_row.get(walker_elem + 0x4B1))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        element_limit_scratch.get(walker_scratch))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        element_scratch_row.get(walker_elem + 0x579))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        element_limit_scratch.get(walker_scratch + 100))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(growth_slot_d7f0.value)]
                    FUN_004455e0(trace_buf, DAT_0047a560, l6c)
                if (pass_index != int(growth_converged_index.value)
                        and (growth_converged_index.value != 0.0
                             and trace_write_flag.value == 1)):
                    l6c = [_bits_of_f32(_f32(pass_index))]
                    trace_buf[0] = 0
                    FUN_00444f80(trace_buf, 0x12, 0x784ff00,
                                 DAT_0047a5b0, l6c, DAT_00480f34)
                    l6c = [_bits_of_f32(local_coef_block.get(walker_coef))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        local_coef_block.get(walker_coef - 200))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        local_coef_block.get(walker_coef - 100))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        element_scratch_row.get(walker_elem + 0x4B1))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        element_limit_scratch.get(walker_scratch))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(
                        element_scratch_row.get(walker_elem + 0x579))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(growth_slot_d81c.value)]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(growth_slot_d7e8.value)]
                    FUN_004455e0(trace_buf, DAT_0047a568, l6c)
                    l6c = [_bits_of_f32(local_14)]
                    FUN_004455e0(trace_buf, DAT_0047a560, l6c)
                if (trace_write_flag.value == 1
                        and closure_status_bits.value == -1):  # == -NAN
                    trace_buf[0] = 0
                    FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_00480eb8)
            if 0xFFFFFFFD < _u32(closure_status_bits.value):
                # -> LAB_00420664 -> e84 = pass_index -> LAB_0042066d
                closure_status_bits.value = _bits_of_f32(_f32(pass_index))
                viscous_limit_state_tail(trace_buf, local_1c, local_14)
                viscous_growth_dump_exit(trace_buf)
                return
            if (pass_index == element_work_count.value
                    and negated_mode_flag.value & 1):
                entry_zero_b.value = -1
            walker_elem = walker_elem_next
            walker_limit = walker_limit + 1   # pfVar6 = pfVar8
            if pass_index == element_work_count.value:
                break
        # ---- fall out of outer do-while -> LAB_00420949 ----
        viscous_growth_dump_exit(trace_buf)
        return
    else:
        # ---- 0x41f100-0x41f11b: ee8 == 1 path ----
        closure_status_bits.value = 1
        # <= tests: AND AH,0x41 (C0|C3) — NaN also enters (noted).
        if (bank_b_const_bits_7.value <= DAT_0047a538.value
                or math.isnan(bank_b_const_bits_7.value)
                or bank_b_const_bits_8.value <= DAT_0047a538.value
                or math.isnan(bank_b_const_bits_8.value)):
            # -> LAB_00420a92 (message + return)
            trace_buf[0] = 0
            viscous_path_flag.value = -1
            FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698, 0,
                         DAT_00481658)
            return
        if DAT_0047a538.value < viscous_scale_cell.value:
            # ---- LAB_0042066d (via 0x41f17c JZ) ----
            viscous_limit_state_tail(trace_buf, local_1c, local_14)
            # -> LAB_00420949 -> return
            viscous_growth_dump_exit(trace_buf)
            return
        # -> LAB_00420a92
        trace_buf[0] = 0
        viscous_path_flag.value = -1
        FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698, 0,
                     DAT_004815dc)
        return


def viscous_limit_state_tail(trace_buf: list, local_1c: float,
                             local_14: float) -> None:
    """LAB_0042066d (0x42066d-0x4208f6): the ee8==1 / status-bits tail block.

    Reached from the ee8 == 1 path (0x41f17c), from LAB_00420664 inside the
    main loops, and at the 0x709 chain exit. Falls through to
    LAB_00420949 at its call sites (this helper models only the 2066d body;
    callers invoke viscous_growth_dump_exit afterwards, mirroring
    `goto LAB_00420949`).
    """
    # 0x42066d: limit_tail_flag = 0xffffffff
    limit_tail_flag.value = -1
    # TEST AH,0x44; JP idiom: "x == 538" tests are ORDERED equal; NaN and
    # ">" take the JP branch (verified against the listing).
    if (bank_b_const_bits_7.value > DAT_0047a538.value
            or math.isnan(bank_b_const_bits_7.value)):
        pass                       # -> 0x4206ab (stores region)
    elif bank_b_const_bits_8.value == DAT_0047a538.value:
        # -> 0x420758: message 0x481010 via LAB_00420937, then 20949
        trace_buf[0] = 0
        viscous_path_flag.value = -1
        FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698, 0,
                     DAT_00481010)
        viscous_growth_dump_exit(trace_buf)
        return
    elif (bank_b_const_bits_8.value < DAT_0047a538.value
          or math.isnan(bank_b_const_bits_8.value)):
        pass                       # fall through to the <= re-checks
    # 0x4206ab region: AND AH,0x41 re-checks (<= enters 0x4208cb)
    if (bank_b_const_bits_7.value <= DAT_0047a538.value
            or math.isnan(bank_b_const_bits_7.value)
            or bank_b_const_bits_8.value <= DAT_0047a538.value
            or math.isnan(bank_b_const_bits_8.value)):
        # 0x4208cb: limit_output_b = fVar2 (held in ST1); -> 20949
        limit_output_b.value = element_result_store.get(
            _i32(closure_status_bits.value))
        viscous_growth_dump_exit(trace_buf)
        return
    # 0x4206cb-0x42072c: per-element stores ((int)status_bits * 4 index)
    fVar17 = bank_b_const_bits_7.value
    fVar11 = bank_b_const_bits_8.value
    iVar4 = _i32(closure_status_bits.value)
    element_limit_store.set(iVar4, bank_b_const_bits_8.value)
    element_ratio_store.set(iVar4, _f32(fVar17 / fVar11))
    in_ST1 = (element_weight_row.get(iVar4) * element_weight_row.get(iVar4)
              * quadratic_term_coeff.value + DAT_0047a530.value)
    in_ST2 = ((element_limit_row.get(iVar4) + DAT_0047a6a8.value)
              * in_ST1)
    local_8 = _f32((fVar17 / fVar11
                    - (in_ST1 - DAT_0047a6a8.value) * local_1c
                    ) / in_ST2)
    element_result_store.set(iVar4, local_8)
    # 0x42072c-0x420775: x87_wait_op24 pair (args 0x48d80c / 0x47a5ac)
    x87_wait_op24(growth_slot_d80c.value)
    fVar11 = x87_wait_op24(DAT_0047a5ac.value)
    limit_output_a.value = _f32(fVar11)
    # 0x42077a-0x42079d: local_14 clamp (ordered <; NaN keeps value)
    if (not math.isnan(local_14) and local_14 < DAT_0047a538.value):
        local_14 = DAT_0047a5a8.value
    # 0x42079d-0x4207a8: math_wait_stub_op19 arg = local_14 ([EBP-0x10])
    fVar11 = math_wait_stub_op19(local_14)
    fVar2 = element_result_store.get(_i32(closure_status_bits.value))
    in_ST1 = fVar2
    local_8 = _f32((fVar11 * DAT_0047a5a4.value - DAT_0047a5a0.value)
                   * fVar11 + in_ST1 - DAT_0047a598.value)
    limit_output_b.value = local_8
    if bank_b_const_bits_4.value == DAT_0047a538.value:
        limit_output_b.value = fVar2
    if (bank_b_const_bits_4.value == DAT_0047a4b8.value):
        local_8 = _f32(in_ST1 - DAT_0047a590.value)
        limit_output_b.value = local_8
        if local_8 < DAT_0047a588.value:
            limit_output_b.value = DAT_0047a584.value
    if (DAT_0047a538.value < bank_b_const_bits_7.value
            and DAT_0047a538.value < bank_b_const_bits_8.value):
        limit_output_b.value = fVar2
    # goto LAB_00420949 (done by the caller)


def viscous_growth_dump_exit(trace_buf: list) -> None:
    """LAB_00420949 (0x420949-0x420a36): f0c-gated dump + return path."""
    if scan_cell_9.value == 1:
        if trace_write_flag.value == 1:
            trace_buf[0] = 0
            FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a698,
                         0, DAT_004812f0)
        if trace_write_flag.value == 1:
            trace_buf[0] = 0
            FUN_00444f80(trace_buf, 0x12, 0x784ff00, DAT_0047a580,
                         0, DAT_004812a8)
            if 0 < growth_iteration_count.value:
                k = 0
                iVar4 = growth_iteration_count.value
                while True:
                    l1c = [_bits_of_f32(limit_output_row.get(k))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l1c)
                    l1c = [_bits_of_f32(limit_output_row.get(k + 0x25D))]
                    FUN_004455e0(trace_buf, DAT_0047a568, l1c)
                    k = k + 1
                    iVar4 = iVar4 + -1
                    if not (0 < iVar4):
                        break
            FUN_004455e0(trace_buf, DAT_0047a698, 0)
    # LAB_00420aa4: return
    return


# Back-compat alias: polished caller FUN_00419cb9.py imports the legacy
# FUN_ name (`from FUN_0041ef0e import FUN_0041ef0e`).
FUN_0041ef0e = viscous_limit_growth_solve
