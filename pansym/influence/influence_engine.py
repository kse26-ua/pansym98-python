"""influence_engine (FUN_00416e41, a.k.a. assemble_network_influence_columns)
— readable translation of Pansym98.exe code at 0x416e41.

Native address range: 0x416e41 .. 0x419564 (exclusive end), 10019
addresses, 233 basic blocks (Ghidra 12.2, body range 0x416e41-0x419564).
Native signature:  undefined FUN_00416e41(int *param_1, double *param_2,
                   undefined8 *param_3, undefined8 *param_4, double *param_5,
                   double *param_6, double *param_7)
                   [stdcall; epilogue RET 0x20 (asm 2560) cleans EIGHT
                   4-byte stack args: the 8th arg (EBP+0x24) is never read
                   - UNRESOLVED unused argument, Ghidra dropped it]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0xac; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x20.
                  Ghidra pair local local_34 {lo @ EBP-0x38, hi @ EBP-0x34}
                  (lo = uint(N<2) flag; hi = int* walking +1 dword).
Callers:          FUN_0040598f (0x40598f, influence_column_average)
Callees:          FUN_00419564 (0x419564, wake_network_influence),
                  FUN_0044c058 (0x44c058, sqrt_wait_stub),
                  FUN_00408b00 (0x408b00, panel_induction_kernel),
                  FUN_00412b5e (0x412b5e, reduced_quadrilateral_influence)

Role: per-network influence-assembly driver.  For each segment of the
current network it fills the 100x100 assembled-influence matrix planes
(influence_matrix @ 0x1dcb178: i_x @ +0, i_y @ +10000, i_z @ +20000
element biases; second pass influence_matrix_pass2 @ 0x1dcb180; mirror
accumulation influence_mirror_matrix @ 0x1dcae60, same plane biases),
runs the near-field kernel (panel_induction_kernel) and the far-field
kernel (reduced_quadrilateral_influence), and accumulates the chord/span
result columns param_5/6/7 through result_stage_block @ 0x48f800.

Globals touched (native address; float64 unless noted; float32 where the
pseudo casts through (float *) / (float)):
  int32 scalars:
    DAT_01dc3ae8 @ 0x1dc3ae8  = 0xfffffff9 (sentinel store at entry;
                              shared cell owned by FUN_00408b00)
    mirror_config_a @ 0x24e2de8  = 0xfffffff7 (sentinel store at entry;
                              shared cell owned by FUN_00412b5e; that name
                              is FUN_00412b5e's, the sentinel role here is
                              per the raw translation)
    DAT_026080c0 @ 0x26080c0  also indexed (&)[DAT_004918f0] (near_field_pass_count
                              array below; scalar test = [0])
    segment_total_count @ 0x26c58e8  segment count (read)
    seg_scan_index @ 0x4918f0   scratch segment index (rw)
    seg_scan_start @ 0x4918f8   segment start (written)
    seg_scan_end @ 0x4918f4     segment end (written)
    pass_counter @ 0x4918fc     counter (rw; reset when N >= 2)
    mirror_elem_counter @ 0x4918ec  counter (rw)
    far_elem_counter @ 0x4918e8     counter (rw)
    DAT_01dc3aec @ 0x1dc3aec  running element index (rw; shared cell owned
                              by FUN_00408b00)
    DAT_01dc3ae4 @ 0x1dc3ae4  pass index (written; shared cell)
    DAT_01dc3ae0 @ 0x1dc3ae0  = 1 per element (written; shared cell)
    network_segment_count @ 0x24e2e00  segment count (read)
    scratch_init_flag @ 0x24e2de0  = 1 per element (written; shared cell
                              owned by FUN_00412b5e)
    mirror_config_b @ 0x24e2dec  = DAT_01dc3aec copy (written; shared cell)
    sign_flip_flag @ 0x24e2de4  zeroed in the *local_2c == 0 path (shared)
  int32 arrays (index 0 = native base, dword granularity):
    network_type_selectors @ 0x2608158  uVar18 selector reads (& + local_c*4)
    near_field_pass_count @ 0x26080c0   (&DAT_026080c0)[DAT_004918f0];
                              scalar test = [0]
    segment_bounds @ 0x26c5b4c  segment bounds (piVar9[0]/[1] reads)
    segment_records @ 0x24e2e00  per-segment records (walked +1; fields
                              [0x2d0], [0x168], [0x5a0], [0x4ec];
                              local_34.hi starts at index 1)
    segment_enable_flags @ 0x1e05b04  per-segment enable flags (*local_2c,
                              walked +1)
    element_records_a @ 0x1dc6fdc  per-element records ([1], [2000] dword reads)
    element_records_b @ 0x1dcae54  per-element records (walked +1; [1], [0x65])
  float64 scalars:
    inv_beta_compressibility @ 0x26735c0  scale (1/beta, compressibility)
    geom_scale_constant @ 0x47a758  scale (imported from FUN_00412b5e)
    distance_cap @ 0x47a7d0   cap (FCOMP decode: body runs iff ST0 < cap)
    blend_scale @ 0x4915b0    blend scale (UNRESOLVED)
    ZERO_CELL @ 0x47a730      (double)CONCAT44(DAT_0047a734,DAT_0047a730) = 0.0
    paired_cap_constant @ 0x47a7f0  (UNRESOLVED)
  float32 scalars:
    round_divisor @ 0x47a52c  ROUND divisor (UNRESOLVED)
  constants (verified in FUN_00412b5e, imported):
    _QUARTER = 0.25           # _DAT_0047a7c8 @ 0x47a7c8 (verified)
  shared cells IMPORTED from FUN_00408b00 (panel_induction_kernel; the
  write -> call -> read sequences are wired; see its module for per-cell
  notes):
    inputs  _DAT_01dc3b60/_DAT_01dc3b68 halves/_DAT_01dc3b70 halves
    outputs _DAT_01dc3b00.._DAT_01dc3b58, _DAT_01dc3b78.._DAT_01dc3ba0,
            _DAT_01dc3ba8.._DAT_01dc3bd0 (read both as f64 and as
            CONCAT44 dword pairs - the pair IS the f64 bit pattern),
            _DAT_01dc3bd8/_DAT_01dc3be0/_DAT_01dc3be8 (also written here),
            _DAT_01dc3bf0/_DAT_01dc3bf8/_DAT_01dc3c00,
            _DAT_024ea600.._DAT_024ea640 (the 0x24ea6xx set),
            DAT_024ea9dc @ 0x24ea9dc (first-hit flag)
  shared cells IMPORTED from FUN_00412b5e (reduced_quadrilateral_influence;
  far-field block wiring): quad_corners[0..11] @ 0x24e2ce0..,
            eval_point_a/b/c @ 0x24e2d40/48/50,
            influence_acc_x/y/z @ 0x24e2db8/c0/c8
  shared cell IMPORTED from FUN_0040d299 (compute_influence_a):
    running_element_index @ 0x24ea9d8  accumulated here and used as the
            element index into the 0x24ea640-family arrays
  float64 arrays (index 0 = native base element):
    network_geometry @ 0x2673900  walked by local_28 (+1/element); offsets
            [1999], [0xf9e], [0x176d], [0x1f3c], [0x270b], [0x2eda],
            [0x36a9], [0x3e78], [0x4647], [0x55e5], [0x4e16], [0x9c2c]
    element_scale_weights @ 0x261cd58  (local_18 / iVar26 / walk based)
    influence_matrix @ 0x1dcb178  (byte offsets local_54 etc.; element = /8;
            i_x @ +0, i_y @ +10000, i_z @ +20000)
    zero_scratch_block @ 0x490ac0  zero-init block ([-0xfa], [-500],
            [-600], [-800], [-700] biased writes; block 5 also [-0x1f2..])
    influence_mirror_matrix @ 0x1dcae60  accumulation block (BYTE-offset
            based: /8; [-200], [-100], [10000], [20000] element biases)
    influence_matrix_pass2 @ 0x1dcb180  (BYTE-offset local_7c/0x320 based;
            [10000], [20000] biases)
    weighted_matrix_block @ 0x1dcb498  (element local_88/local_84;
            [100]/[0x2774]/[0x4e84]/[200]/[0x27d8]/[0x4ee8]/[300]/[0x283c]/
            [0x4f4c])
    weight_source @ 0x491298  source block (walked +1)
    norm_distance_row @ 0x4915b0  norm row (walked +1; [-100], [-1] biased)
    result_stage_block @ 0x48f800  result block ([-200], [-100] biased)
    mirror_network_geometry @ 0x1dc3c18  element-based ([1],[0xc9],[0x191],
            [0x259], [0x321],[0x3e9]; block 4 reads +1..+0x44d)
    DAT_024ea640/770/8a0 @ 0x24ea640..  (element running_element_index;
            imported arrays from FUN_0040d299; element 0 aliases the
            imported scalar _DAT_024ea640 - noted, not merged)
    geometry_plane_00..11 @ 0x26738f8, 0x2677770, 0x267b5e8, 0x267f460,
            0x26832d8, 0x2687150, 0x268afc8, 0x268ee40, 0x2692cb8,
            0x2696b30, 0x269a9a8, 0x269e820 (element DAT_01dc3aec)
  float32 arrays (index 0 = native base element; addressed as
  (byte_iVar17orLocal50 + k*0x1f3c)/4, i.e. byte offset / 4):
    near_wake_x @ 0x68ab60   near_wake_y @ 0x7af888   near_wake_z @ 0x8d45b0
    far_wake_x @ 0x9f92d8    far_wake_y @ 0xb1e000    far_wake_z @ 0xc42d28

Calls:
  wake_network_influence(p1..p7 ptrs, i8, i9) - per-column wake influence;
            see its module (native FUN_00419564).
  x87_sqrt(x) - sqrt_wait_stub; sole float10 argument in ST0.
  panel_induction_kernel() / reduced_quadrilateral_influence() - no-arg
            kernels reading/writing the shared globals.

Translation notes:
- All integer arithmetic is signed 32-bit; _i32 wraps. Pointer-typed ints
  (local_1c/local_20/local_28/local_50/local_54 counters, local_74/
  local_7c byte offsets, iVar17 byte cursor) are modelled as plain ints.
- x87: float10 modelled as Python float (binary64); float32 stores via
  _f32; (float)(int) casts via _f32(float(x)). ROUND() is x87 FRNDINT:
  modelled with Python round() (round-half-even, the FRNDINT default);
  flagged inline.
- DISCREPANCY CLASS (all six x87_sqrt sites, assembly verified): the
  Ghidra `ffree(<expr>)` rendering drops ONE squared term. The compiler
  idiom (asm e.g. 877-898 for site 3; identical shape at sites 4-6 at
  1471-1497/1726-1752/2227-2253) forms THREE squares and adds them as
  (dC^2 + (dB^2 + dA^2)) where dA/dB/dC are the three differences computed
  just before the call. Site-by-site:
    site 1 (asm 122-150): arg = (network_geometry[0x4647]-network_geometry[0x3e78])^2 +
      ((C*network_geometry[1999]-C*network_geometry[0])^2 + (network_geometry[0x270b]-network_geometry[0x1f3c])^2);
      pseudo renders only (fVar32^2 + fVar34).
    site 2 (asm 156-183): arg = (network_geometry[0x55e5]-network_geometry[0x4e16])^2 +
      ((C*network_geometry[0x176d]-C*network_geometry[0xf9e])^2 + (network_geometry[0x36a9]-network_geometry[0x2eda])^2).
    sites 3-6: arg = (_DAT_01dc3b40-_DAT_01dc3b50)^2 +
      ((fVar32-fVar34)^2 + (_DAT_01dc3b20-_DAT_01dc3b30)^2); pseudo
      renders (fVar32-fVar34)*in_ST3 + in_ST2 only.
- The FCOMP/FNSTSW/AND AH,0x5/JP decode at 0x4170b2-0x4170bc: body runs
  iff ST0 < [0x47a7d0] (ordered less-than; equal/greater/NaN jump away),
  matching the pseudocode's `< distance_cap` tests.
- The 4x-unrolled zero/copy loops match their remainder loops per element
  (offsets verified); collapsed into single loops where noted inline.
- param_2..param_7 are walked as double arrays: this translation types
  them as sequences of _F64-like cells (indexed [k].value). param_1 is an
  int cell (.value).
- local_34 is Ghidra's pair local: modelled as local_34_lo (the uint(N<2)
  flag, read as `(uint)local_34`) and local_34_hi (the walking
  segment_records dword index).
- The wake_network_influence inputs at 0x1dc3b68/0x1dc3b70 are written as
  two dword halves per panel_induction_kernel's reading convention
  (_store_f64_halves); the wake_network_influence calls receive temporary
  _F64 views reassembled from the halves. wake_acc_x/y/z
  (0x4918e0/d8/d0) are this module's accumulator cells passed to
  wake_network_influence.
- NOTE: smoke tests with the REAL panel_induction_kernel /
  reduced_quadrilateral_influence callees reach ZeroDivisionError on the
  zero-initialised UNRESOLVED .data constants - the known
  placeholder-constant limitation shared by all modules; the structural
  paths were verified with stubbed callees instead.


Moved from the flat ``port_sync/FUN_00416e41.py`` to
``pansym/influence/influence_engine.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00416e41.py``
is now a module-alias transition shim resolving to this
module object."""
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

import struct

from pansym.influence.wake_network_influence import wake_network_influence  # native 0x419564
from pansym.native.crtmath import sqrt_wait_stub as x87_sqrt  # native 0x44c058
from pansym.influence.panel_induction_kernel import panel_induction_kernel  # native 0x408b00
# Shared cells owned by FUN_00408b00's module (wired state):
from pansym.influence.panel_induction_kernel import (  # noqa: F401
    _DAT_01dc3b00, _DAT_01dc3b08, _DAT_01dc3b10, _DAT_01dc3b18,
    _DAT_01dc3b20, _DAT_01dc3b28, _DAT_01dc3b30, _DAT_01dc3b38,
    _DAT_01dc3b40, _DAT_01dc3b48, _DAT_01dc3b50, _DAT_01dc3b58,
    _DAT_01dc3b60, DAT_01dc3b68, DAT_01dc3b6c, DAT_01dc3b70, DAT_01dc3b74,
    _DAT_01dc3b78, _DAT_01dc3b80, _DAT_01dc3b88,
    _DAT_01dc3b90, _DAT_01dc3b98, _DAT_01dc3ba0,
    _DAT_01dc3ba8, _DAT_01dc3bb0, _DAT_01dc3bb8, _DAT_01dc3bc0,
    _DAT_01dc3bc8, _DAT_01dc3bd0, _DAT_01dc3bd8, _DAT_01dc3be0,
    _DAT_01dc3be8, _DAT_01dc3bf0, _DAT_01dc3bf8, _DAT_01dc3c00,
    _DAT_024ea600, _DAT_024ea608, _DAT_024ea610, _DAT_024ea618,
    _DAT_024ea620, _DAT_024ea628, _DAT_024ea630, _DAT_024ea638,
    _DAT_024ea640, DAT_024ea9dc,
    # int32 control cells shared with this driver (single instances):
    DAT_01dc3ae0, DAT_01dc3ae4, DAT_01dc3ae8, DAT_01dc3aec,
)
from pansym.influence.reduced_quadrilateral_influence import reduced_quadrilateral_influence  # native 0x412b5e
# Shared cells owned by FUN_00412b5e's module (far-field block wiring):
from pansym.influence.reduced_quadrilateral_influence import (  # noqa: F401
    quad_corners,                       # 0x24e2ce0..0x24e2d38, 12 cells
    eval_point_a, eval_point_b, eval_point_c,  # 0x24e2d40/48/50
    influence_acc_x, influence_acc_y, influence_acc_z,  # 0x24e2db8/c0/c8
    scratch_init_flag,                  # 0x24e2de0 (this module stores 1
                                        # per element into it)
    sign_flip_flag,                     # 0x24e2de4
    mirror_config_a,                    # 0x24e2de8 (entry sentinel -9 store)
    mirror_config_b,                    # 0x24e2dec (running-index copy)
    geom_scale_constant,                # 0x47a758
    _QUARTER,                           # 0x47a7c8 = 0.25 (verified)
)
from pansym.influence.compute_influence_a import running_element_index  # native 0x40d299 owns the cell
from pansym.influence.compute_influence_a import (  # noqa: F401  (arrays element-indexed by it)
    DAT_024ea640, DAT_024ea770, DAT_024ea8a0,
)


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32, modelling an x87 float32 cell."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


def _frndint(x):
    """x87 FRNDINT (ROUND in the pseudo): round to integral, half-even."""
    return float(round(x))


def _store_f64_halves(lo_cell, hi_cell, v):
    """Store double v as two dword halves (panel_induction_kernel's
    convention for the 0x1dc3b68/0x1dc3b70 input doubles)."""
    lo, hi = struct.unpack("<II", struct.pack("<d", float(v)))
    lo_cell.value = _i32(lo)
    hi_cell.value = _i32(hi)


def _f64_from_halves(lo_cell, hi_cell):
    """Reassemble the double held as two dword halves."""
    return struct.unpack("<d", struct.pack(
        "<II", lo_cell.value & 0xFFFFFFFF,
        hi_cell.value & 0xFFFFFFFF))[0]


class _I32:
    """One int32 slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One float64 cell; models a qword global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32:
    """One float32 cell; models a dword-wide float global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = _f32(value)


class _I32Arr:
    """Sparse int32 array; index 0 is the native base (dword index)."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base element."""

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = float(v)


class _F32Arr:
    """Sparse float32 array; index 0 is the native base element."""

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _f32(v)


# --- int32 scalars ---------------------------------------------------------------
# DAT_01dc3ae8/ae4/ae0/aec and DAT_024ea9dc are NOT defined here: they are
# the shared cells imported from FUN_00408b00 (see imports above) so the
# entry sentinel store and the per-step control writes wire across modules.
segment_total_count = _SI32(0x26C58E8)      # @ 0x26c58e8 (arena-backed: shared native cell)
seg_scan_index = _SI32(0x4918F0)           # @ 0x4918f0 (arena-backed: shared native cell)
seg_scan_start = _SI32(0x4918F8)           # @ 0x4918f8 (arena-backed: shared native cell)
seg_scan_end = _SI32(0x4918F4)             # @ 0x4918f4 (arena-backed: shared native cell)
pass_counter = _SI32(0x4918FC)             # @ 0x4918fc (arena-backed: shared native cell)
mirror_elem_counter = _SI32(0x4918EC)      # @ 0x4918ec (arena-backed: shared native cell)
far_elem_counter = _SI32(0x4918E8)         # @ 0x4918e8 (arena-backed: shared native cell)
network_segment_count = _SI32(0x24E2E00)    # @ 0x24e2e00 (arena-backed: shared native cell)

# --- wake_network_influence output cells (passed to it as accumulators) ----------
wake_acc_x = _SF64(0x4918E0)               # @ 0x4918e0 (arena-backed: shared native cell)
wake_acc_y = _SF64(0x4918D8)               # @ 0x4918d8 (arena-backed: shared native cell)
wake_acc_z = _SF64(0x4918D0)               # @ 0x4918d0 (arena-backed: shared native cell)

# --- int32 arrays ------------------------------------------------------------------
network_type_selectors = _SI32Arr(0x2608158)   # @ 0x2608158 (arena-backed: shared native array)
near_field_pass_count = _SI32Arr(0x26080C0)     # @ 0x26080c0 (arena-backed: shared native array)
segment_bounds = _SI32Arr(0x26C5B4C)                   # @ 0x26c5b4c (arena-backed: shared native array)
segment_records = _SI32Arr(0x24E2E00)                 # @ 0x24e2e00 (arena-backed: shared native array)
segment_enable_flags = _SI32Arr(0x1E05B04)       # @ 0x1e05b04 (arena-backed: shared native array)
element_records_a = _SI32Arr(0x1DC6FDC)             # @ 0x1dc6fdc (arena-backed: shared native array)
element_records_b = _SI32Arr(0x1DCAE54)             # @ 0x1dcae54 (arena-backed: shared native array)

# --- float64 scalars ---------------------------------------------------------------
inv_beta_compressibility = _SF64(0x26735C0)   # @ 0x26735c0 (1/beta scale; same cell as (arena-backed: shared native cell)
                                    # FUN_0040d299's inv_beta_compressibility)
distance_cap = _F64()               # @ 0x47a7d0 (UNRESOLVED cap value)
blend_scale = _SF64(0x4915B0)                # @ 0x4915b0 (UNRESOLVED blend scale) (arena-backed: shared native cell)
ZERO_CELL = _F64(0.0)               # @ 0x47a730 0.0 constant (halves verified 0)
paired_cap_constant = _F64()        # @ 0x47a7f0 (UNRESOLVED)

# --- float32 scalars ---------------------------------------------------------------
round_divisor = _F32()              # @ 0x47a52c (UNRESOLVED ROUND divisor)

# --- float64 arrays ----------------------------------------------------------------
network_geometry = _SF64Arr(0x2673900)               # @ 0x2673900 (arena-backed: shared native array)
element_scale_weights = _SF64Arr(0x261CD58)     # @ 0x261cd58 (arena-backed: shared native array)
influence_matrix = _SF64Arr(0x1DCB178)               # @ 0x1dcb178 (arena-backed: shared native array)
zero_scratch_block = _SF64Arr(0x490AC0)           # @ 0x490ac0 (arena-backed: shared native array)
influence_mirror_matrix = _SF64Arr(0x1DCAE60)  # @ 0x1dcae60 (arena-backed: shared native array)
                                                             # (byte-offset /8)
influence_matrix_pass2 = _SF64Arr(0x1DCB180)   # @ 0x1dcb180 (arena-backed: shared native array)
                                                             # (byte-offset /8)
weighted_matrix_block = _SF64Arr(0x1DCB498)     # @ 0x1dcb498 (arena-backed: shared native array)
weight_source = _SF64Arr(0x491298)                     # @ 0x491298 (arena-backed: shared native array)
norm_distance_row = _SF64Arr(0x4915B0)             # @ 0x4915b0 (arena-backed: shared native array)
result_stage_block = _F64Arr("result_stage_block")           # @ 0x48f800
mirror_network_geometry = _SF64Arr(0x1DC3C18)  # @ 0x1dc3c18 (arena-backed: shared native array)
# NOTE: norm_distance_row (array) base 0x4915b0 aliases blend_scale (scalar)
# at the same address; per the raw translation this aliasing is noted, not
# merged.
geometry_plane_00 = _SF64Arr(0x26738F8)             # @ 0x26738f8 (arena-backed: shared native array)
geometry_plane_01 = _SF64Arr(0x2677770)             # @ 0x2677770 (arena-backed: shared native array)
geometry_plane_02 = _SF64Arr(0x267B5E8)             # @ 0x267b5e8 (arena-backed: shared native array)
geometry_plane_03 = _SF64Arr(0x267F460)             # @ 0x267f460 (arena-backed: shared native array)
geometry_plane_04 = _SF64Arr(0x26832D8)             # @ 0x26832d8 (arena-backed: shared native array)
geometry_plane_05 = _SF64Arr(0x2687150)             # @ 0x2687150 (arena-backed: shared native array)
geometry_plane_06 = _SF64Arr(0x268AFC8)             # @ 0x268afc8 (arena-backed: shared native array)
geometry_plane_07 = _SF64Arr(0x268EE40)             # @ 0x268ee40 (arena-backed: shared native array)
geometry_plane_08 = _SF64Arr(0x2692CB8)             # @ 0x2692cb8 (arena-backed: shared native array)
geometry_plane_09 = _SF64Arr(0x2696B30)             # @ 0x2696b30 (arena-backed: shared native array)
geometry_plane_10 = _SF64Arr(0x269A9A8)             # @ 0x269a9a8 (arena-backed: shared native array)
geometry_plane_11 = _SF64Arr(0x269E820)             # @ 0x269e820 (arena-backed: shared native array)

# --- float32 arrays ------------------------------------------------------------------
near_wake_x = _SF32Arr(0x68AB60)    # @ 0x68ab60 (arena-backed: shared native array)
near_wake_y = _SF32Arr(0x7AF888)    # @ 0x7af888 (arena-backed: shared native array)
near_wake_z = _SF32Arr(0x8D45B0)    # @ 0x8d45b0 (arena-backed: shared native array)
far_wake_x = _SF32Arr(0x9F92D8)      # @ 0x9f92d8 (arena-backed: shared native array)
far_wake_y = _SF32Arr(0xB1E000)      # @ 0xb1e000 (arena-backed: shared native array)
far_wake_z = _SF32Arr(0xC42D28)      # @ 0xc42d28 (arena-backed: shared native array)


def influence_engine(param_1: "_I32", param_2, param_3,
                     param_4, param_5, param_6,
                     param_7) -> None:
    """Mirror of 0x416e41..0x419561.

    param_1: int cell (.value). param_2..param_7: sequences of _F64-like
    cells (indexed [k].value; native double * / undefined8 * arrays).
    """
    DAT_01dc3ae8.value = 0xfffffff9                     # 0x416e4e
    local_10 = param_1.value                            # *param_1
    mirror_config_a.value = 0xfffffff7                  # 0x416e57
    local_14 = 1 if local_10 < 1 else 0                 # SETLE
    if local_14 == 0:
        # 0x416e75-0x416f15: zero param_5/6/7[0..N) (4x unroll collapsed).
        for k in range(local_10):
            param_5[k].value = ZERO_CELL.value
            param_6[k].value = ZERO_CELL.value
            param_7[k].value = ZERO_CELL.value
    # LAB_00416f3c:
    local_10 = local_10                                 # (kept per pseudo)
    if near_field_pass_count.get(0) != 0:               # 0x416f3c
        local_8 = 1 if local_10 < 2 else 0              # 0x416f45
        if local_8 == 0:
            pass_counter.value = 0                      # 0x416f55
        if local_14 == 0:
            local_1c = 0                                # param_2 element cursor
            local_24 = 0                                # param_4 element cursor
            local_20 = 0                                # param_3 element cursor
            local_28 = 0                                # network_geometry cursor
            iVar17 = 4                                  # byte cursor (element 1)
            local_34_lo = 1 if local_10 < 2 else 0      # (uint)local_34
            local_c = 1                                 # selector index
            while True:  # do over local_18 = local_10 (0x416f72+)
                _DAT_01dc3b60.value = float(param_2[local_1c].value)
                _store_f64_halves(DAT_01dc3b68, DAT_01dc3b6c,
                                  param_3[local_20].value)
                _store_f64_halves(DAT_01dc3b70, DAT_01dc3b74,
                                  param_4[local_24].value)
                w = local_28
                fVar34 = ((network_geometry.get(w + 0x270b)
                           - network_geometry.get(w + 0x1f3c)) ** 2)
                fVar32 = (inv_beta_compressibility.value
                          * network_geometry.get(w + 1999)
                          - inv_beta_compressibility.value
                          * network_geometry.get(w))
                # ASM-RESOLVED argument (asm 122-150): three squares.
                t3 = network_geometry.get(w + 0x4647) - network_geometry.get(w + 0x3e78)
                fVar32 = x87_sqrt(
                    t3 * t3 + (fVar32 * fVar32 + fVar34))
                local_34 = float(fVar32)                # @ EBP-0x30
                in_ST2 = ((network_geometry.get(w + 0x36a9)
                           - network_geometry.get(w + 0x2eda)) ** 2)
                in_ST3 = (inv_beta_compressibility.value
                          * network_geometry.get(w + 0x176d)
                          - inv_beta_compressibility.value
                          * network_geometry.get(w + 0xf9e))
                # ASM-RESOLVED argument (asm 156-183): three squares.
                t3b = network_geometry.get(w + 0x55e5) - network_geometry.get(w + 0x4e16)
                in_ST0 = x87_sqrt(
                    t3b * t3b + (in_ST3 * in_ST3 + in_ST2))
                if local_34 < distance_cap.value:       # FCOMP decode verified
                    local_34 = float(in_ST0)
                if in_ST0 < distance_cap.value:
                    in_ST0 = float(local_34)
                if (local_34 < distance_cap.value
                        and in_ST0 < distance_cap.value):
                    local_34 = paired_cap_constant.value
                if (local_34 < distance_cap.value
                        and in_ST0 < distance_cap.value):
                    in_ST0 = float(paired_cap_constant.value)
                fVar32 = inv_beta_compressibility.value * network_geometry.get(w + 0x9c2c)
                if in_ST0 < fVar32:
                    fVar32 = in_ST0
                if local_34 < fVar32:
                    fVar32 = float(local_34)
                local_c = 1
                local_34 = float(fVar32 * _QUARTER)
                local_38 = 0   # (uint)local_2c; local_2c == (int*)0 here
                for iVar22 in range(near_field_pass_count.get(0), 0, -1):
                    uVar18 = network_type_selectors.get(local_c)
                    iVar28 = local_c * 0x1f3c            # BYTE offset
                    f4 = (iVar17 + iVar28) // 4          # f32 element
                    if ((uVar18 == 3 or uVar18 == 0x32)
                            or (uVar18 < 2 or uVar18 == 0x28)):
                        in_ST0 = wake_network_influence(
                            _DAT_01dc3b60,
                            _F64(_f64_from_halves(DAT_01dc3b68, DAT_01dc3b6c)),
                            _F64(_f64_from_halves(DAT_01dc3b70, DAT_01dc3b74)),
                            _I32(local_c),
                            wake_acc_x, wake_acc_y, wake_acc_z,
                            _F64(local_34), _I32(0))
                        # in_ST1 = extraout_ST1_00 (x87 artifact, unused)
                        fVar5 = _f32(wake_acc_y.value)
                        fVar6 = _f32(wake_acc_z.value)
                        near_wake_x.set(f4, _f32(wake_acc_x.value))
                        near_wake_y.set(f4, fVar5)
                        near_wake_z.set(f4, fVar6)
                    elif uVar18 == 2 or uVar18 == 10:
                        in_ST0 = wake_network_influence(
                            _DAT_01dc3b60,
                            _F64(_f64_from_halves(DAT_01dc3b68, DAT_01dc3b6c)),
                            _F64(_f64_from_halves(DAT_01dc3b70, DAT_01dc3b74)),
                            _I32(local_c),
                            wake_acc_x, wake_acc_y, wake_acc_z,
                            _F64(local_34), _I32(0))
                        fVar5 = _f32(wake_acc_y.value)
                        fVar6 = _f32(wake_acc_z.value)
                        far_wake_x.set(f4, _f32(wake_acc_x.value))
                        far_wake_y.set(f4, fVar5)
                        far_wake_z.set(f4, fVar6)
                    local_c = local_c + 1
                if local_8 == 0:
                    pass_counter.value = pass_counter.value + 1
                local_1c = local_1c + 1
                iVar17 = iVar17 + 4
                local_20 = local_20 + 1
                local_24 = local_24 + 1
                local_28 = local_28 + 1
                local_10 = local_10 + -1
                if not (0 < local_10):
                    break

    # ==================== main segment loop (0x41742b+) ====================
    local_18 = 1
    local_24 = network_segment_count.value
    local_1c = 1
    local_20 = 1
    local_28 = 1
    if 0 < network_segment_count.value:
        local_2c = 0                            # segment_enable_flags index
        local_34_lo = 1 if local_10 < 2 else 0  # (uint)local_34 flag
        local_34_hi = 1                         # segment_records dword index
        local_38 = 1 if local_10 < 4 else 0
        while True:  # do over local_24 segments
            p = local_34_hi
            iVar17 = segment_records.get(p)
            if segment_records.get(p + 0x2d0) == 0:
                # ---- segment-boundary scan (0x41743e-0x41748c) ----
                if 0 < segment_total_count.value:
                    pi = 0                              # segment_bounds index
                    uVar18 = segment_total_count.value
                    iVar22 = 1
                    while True:
                        seg_scan_index.value = iVar22
                        seg_scan_start.value = segment_bounds.get(pi)
                        seg_scan_end.value = network_segment_count.value
                        if seg_scan_index.value < segment_total_count.value:
                            seg_scan_end.value = segment_bounds.get(pi + 1) + -1
                        if (local_28 <= seg_scan_end.value
                                and seg_scan_start.value <= local_28):
                            break
                        pi = pi + 1
                        uVar18 = uVar18 + -1
                        iVar22 = seg_scan_index.value + 1
                        if not (0 < uVar18):
                            break
                iVar22 = near_field_pass_count.get(seg_scan_index.value)
                cVar24 = 0
                if iVar22 != 0:
                    bVar30 = iVar22 == 2
                    local_8 = 1 if bVar30 else 0
                    uVar18 = 1 if (iVar22 == 1 or bVar30) else 0
                    if iVar22 == 3:
                        uVar18 = 2
                    iVar28 = seg_scan_end.value - uVar18
                    if (local_28 == seg_scan_start.value
                            or local_28 == iVar28):
                        cVar24 = 1 if (local_28 == seg_scan_start.value
                                       and iVar22 == 1) else 0
                        cVar21 = 1 if (local_28 == seg_scan_start.value
                                       or bool(cVar24)) else 0
                        if local_28 == iVar28:
                            cVar21 = 2
                        if iVar22 == 3:
                            cVar24 = cVar21
                        if bVar30 and local_28 == iVar28:
                            cVar24 = 2
                        cVar21 = 3
                        if seg_scan_start.value != iVar28:
                            cVar21 = cVar24
                        if iVar22 == 3 and local_28 == iVar28:
                            cVar24 = cVar21
                iVar22 = 1
                if local_14 == 0:
                    # 0x4174bb-0x417605: zero-init blocks (collapsed unrolls).
                    pu = 0                              # zero_scratch_block elem
                    for i22 in range(local_10):
                        zero_scratch_block.set(pu, ZERO_CELL.value)
                        zero_scratch_block.set(pu - 0xfa, ZERO_CELL.value)
                        zero_scratch_block.set(pu - 500, ZERO_CELL.value)
                        zero_scratch_block.set(pu - 600, ZERO_CELL.value)
                        zero_scratch_block.set(pu - 800, ZERO_CELL.value)
                        zero_scratch_block.set(pu - 700, ZERO_CELL.value)
                        if 0 < iVar17:
                            pu19 = i22 * 8 // 8 + 0       # influence_matrix elem
                            for k in range(iVar17):
                                influence_matrix.set(pu19 + k, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 10000, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 20000, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 100, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 0x2774, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 0x4e84, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 200, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 0x27d8, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 0x4ee8, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 300, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 0x283c, ZERO_CELL.value)
                                influence_matrix.set(pu19 + k + 0x4f4c, ZERO_CELL.value)
                        pu = pu + 1
                # ---- main accumulation passes (0x41760e+) ----
                if segment_records.get(p + 0x168) == 1 \
                        or segment_records.get(p + 0x168) != 3:
                    local_50 = 2
                    local_54 = 0
                    iVar28 = local_18 + -1
                    # iVar22 = (int)ROUND((float)iVar17 * round_divisor)
                    iVar22 = _i32(int(_frndint(_f32(float(iVar17))
                                               * round_divisor.value)))
                    bVar30 = 0 < iVar22
                    iVar26 = local_18 + iVar22
                    DAT_01dc3aec.value = iVar28
                    while True:  # do (local_50 = 2 passes)
                        DAT_01dc3ae4.value = local_54
                        local_68 = 1
                        if bVar30:
                            b7c = 800                    # pass2/mirror byte ofs
                            e78 = 0                      # norm_distance_row elem
                            e80 = -1
                            e74a = (iVar22 + 1) * 100    # mirror_matrix elem
                            i6c = iVar26                 # element_scale_weights elem
                            i70 = local_18               # element_scale_weights elem
                            local_64 = iVar22
                            while True:  # do over iVar22 elements
                                DAT_01dc3aec.value = DAT_01dc3aec.value + 1
                                a = DAT_01dc3aec.value
                                fVar32 = inv_beta_compressibility.value * geometry_plane_00.get(a)
                                _DAT_01dc3b00.value = float(fVar32)
                                _DAT_01dc3b08.value = (inv_beta_compressibility.value
                                                       * geometry_plane_01.get(a))
                                fVar34 = inv_beta_compressibility.value * geometry_plane_02.get(a)
                                _DAT_01dc3b10.value = float(fVar34)
                                _DAT_01dc3b18.value = (inv_beta_compressibility.value
                                                       * geometry_plane_03.get(a))
                                _DAT_01dc3b20.value = geometry_plane_04.get(a)
                                _DAT_01dc3b28.value = geometry_plane_05.get(a)
                                _DAT_01dc3b30.value = geometry_plane_06.get(a)
                                _DAT_01dc3b38.value = geometry_plane_07.get(a)
                                _DAT_01dc3b40.value = geometry_plane_08.get(a)
                                in_ST4 = _DAT_01dc3b40.value
                                _DAT_01dc3b48.value = geometry_plane_09.get(a)
                                _DAT_01dc3b50.value = geometry_plane_10.get(a)
                                in_ST5 = _DAT_01dc3b50.value
                                _DAT_01dc3b58.value = geometry_plane_11.get(a)
                                in_ST6 = (_DAT_01dc3b20.value
                                          - _DAT_01dc3b30.value)
                                in_ST2 = ((_DAT_01dc3b20.value
                                           - _DAT_01dc3b30.value) * in_ST6)
                                in_ST3 = fVar32 - fVar34
                                in_ST1 = in_ST4 - in_ST5
                                # ASM-RESOLVED argument (asm 877-898 and
                                # the identical idiom at 1471-1497,
                                # 1726-1752, 2227-2253): three squares.
                                in_ST0 = x87_sqrt(
                                    in_ST1 * in_ST1
                                    + (in_ST3 * in_ST3 + in_ST2))
                                norm_distance_row.set(e78, float(in_ST0))
                                if -1 < e80:
                                    norm_distance_row.set(e78 - 100,
                                                          float(in_ST0
                                                                + norm_distance_row.get(e78 - 1)))
                                local_84 = local_10
                                DAT_01dc3ae0.value = 1
                                local_88 = 1
                                if local_14 == 0:
                                    i8c = 0                  # param_2 idx
                                    i90 = 0                  # param_3 idx
                                    i94 = 0                  # param_4 idx
                                    bVar31 = local_68 != iVar22
                                    e98 = b7c // 8           # pass2_matrix elem
                                    e9c = 0                  # pass2_matrix elem
                                    e14 = e74a               # mirror_matrix elem
                                    e16 = b7c // 8           # mirror_matrix elem
                                    while True:  # do over local_10
                                        _DAT_01dc3b60.value = float(
                                            inv_beta_compressibility.value
                                            * param_2[i8c].value)
                                        DAT_024ea9dc.value = 0
                                        _store_f64_halves(DAT_01dc3b68, DAT_01dc3b6c,
                                                          param_3[i90].value)
                                        _store_f64_halves(DAT_01dc3b70, DAT_01dc3b74,
                                                          param_4[i94].value)
                                        panel_induction_kernel()
                                        running_element_index.value = _i32(
                                            running_element_index.value
                                            + DAT_024ea9dc.value)
                                        if DAT_024ea9dc.value != 0:
                                            n = running_element_index.value
                                            if bVar31:
                                                DAT_024ea640.set(n, (
                                                    (_DAT_024ea630.value
                                                     * element_scale_weights.get(i6c)
                                                     + _DAT_024ea600.value
                                                     * element_scale_weights.get(i70 + 1)
                                                     + _DAT_024ea618.value
                                                     * element_scale_weights.get(i70))
                                                    * inv_beta_compressibility.value))
                                                DAT_024ea770.set(n, (
                                                    _DAT_024ea638.value
                                                    * element_scale_weights.get(i6c)
                                                    + _DAT_024ea608.value
                                                    * element_scale_weights.get(i70 + 1)
                                                    + _DAT_024ea620.value
                                                    * element_scale_weights.get(i70)))
                                            if (DAT_024ea9dc.value != 0
                                                    and bVar31):
                                                DAT_024ea8a0.set(n, (
                                                    _DAT_024ea640.value
                                                    * element_scale_weights.get(i6c)
                                                    + _DAT_024ea610.value
                                                    * element_scale_weights.get(i70 + 1)
                                                    + _DAT_024ea628.value
                                                    * element_scale_weights.get(i70)))
                                            if (DAT_024ea9dc.value != 0
                                                    and local_68 == iVar22):
                                                DAT_024ea640.set(n, (
                                                    (_DAT_024ea618.value
                                                     * element_scale_weights.get(i70)
                                                     + _DAT_024ea630.value
                                                     * element_scale_weights.get(i6c))
                                                    * inv_beta_compressibility.value))
                                                DAT_024ea770.set(n, (
                                                    _DAT_024ea620.value
                                                    * element_scale_weights.get(i70)
                                                    + _DAT_024ea638.value
                                                    * element_scale_weights.get(i6c)))
                                                DAT_024ea8a0.set(n, (
                                                    _DAT_024ea628.value
                                                    * element_scale_weights.get(i70)
                                                    + _DAT_024ea640.value
                                                    * element_scale_weights.get(i6c)))
                                        in_ST0 = inv_beta_compressibility.value
                                        if bVar31:
                                            influence_matrix_pass2.set(e98, float(
                                                _DAT_01dc3b78.value * in_ST0
                                                + influence_matrix_pass2.get(e98)))
                                            influence_matrix_pass2.set(e98 + 10000,
                                                                       _DAT_01dc3b80.value
                                                                       + influence_matrix_pass2.get(e98 + 10000))
                                            influence_matrix_pass2.set(e98 + 20000,
                                                                       _DAT_01dc3b88.value
                                                                       + influence_matrix_pass2.get(e98 + 20000))
                                        influence_mirror_matrix.set(e16, float(
                                            _DAT_01dc3b90.value * in_ST0
                                            + influence_mirror_matrix.get(e16)))
                                        influence_mirror_matrix.set(e16 + 10000,
                                                                    _DAT_01dc3b98.value
                                                                    + influence_mirror_matrix.get(e16 + 10000))
                                        influence_mirror_matrix.set(e16 + 20000,
                                                                    _DAT_01dc3ba0.value
                                                                    + influence_mirror_matrix.get(e16 + 20000))
                                        influence_mirror_matrix.set(e14, float(
                                            _DAT_01dc3bf0.value * in_ST0
                                            + influence_mirror_matrix.get(e14)))
                                        influence_mirror_matrix.set(e14 + 10000,
                                                                    _DAT_01dc3bf8.value
                                                                    + influence_mirror_matrix.get(e14 + 10000))
                                        influence_mirror_matrix.set(e14 + 20000,
                                                                    _DAT_01dc3c00.value
                                                                    + influence_mirror_matrix.get(e14 + 20000))
                                        # in_ST1 = extraout_ST1_02 (artifact)
                                        if e80 != -1:
                                            if cVar24 == 0:
                                                fVar32 = (_DAT_01dc3ba8.value
                                                          + _DAT_01dc3bc0.value)
                                                dVar3 = (_DAT_01dc3bb0.value
                                                         + _DAT_01dc3bc8.value)
                                                dVar4 = (_DAT_01dc3bb8.value
                                                         + _DAT_01dc3bd0.value)
                                            elif cVar24 == 1:
                                                fVar32 = _DAT_01dc3bc0.value
                                                dVar3 = _DAT_01dc3bc8.value
                                                dVar4 = _DAT_01dc3bd0.value
                                            elif cVar24 == 2:
                                                fVar32 = _DAT_01dc3ba8.value
                                                dVar3 = _DAT_01dc3bb0.value
                                                dVar4 = _DAT_01dc3bb8.value
                                            else:
                                                if cVar24 != 3:
                                                    # goto LAB_00417f1d ==
                                                    # the cVar24==0 arm
                                                    fVar32 = (_DAT_01dc3ba8.value
                                                              + _DAT_01dc3bc0.value)
                                                    dVar3 = (_DAT_01dc3bb0.value
                                                             + _DAT_01dc3bc8.value)
                                                    dVar4 = (_DAT_01dc3bb8.value
                                                             + _DAT_01dc3bd0.value)
                                                else:
                                                    fVar32 = ZERO_CELL.value
                                                    dVar3 = ZERO_CELL.value
                                                    dVar4 = ZERO_CELL.value
                                            influence_matrix_pass2.set(e9c, float(
                                                fVar32 * in_ST0
                                                * blend_scale.value
                                                * geom_scale_constant.value
                                                + influence_matrix_pass2.get(e9c)))
                                            influence_matrix_pass2.set(e9c + 10000, (
                                                blend_scale.value * dVar3
                                                * geom_scale_constant.value
                                                + influence_matrix_pass2.get(e9c + 10000)))
                                            influence_matrix_pass2.set(e9c + 20000, (
                                                blend_scale.value * dVar4
                                                * geom_scale_constant.value
                                                + influence_matrix_pass2.get(e9c + 20000)))
                                            in_ST1 = (_DAT_01dc3ba8.value
                                                      + _DAT_01dc3bc0.value)
                                            _DAT_01dc3bd8.value = float(in_ST1)
                                            in_ST2 = (_DAT_01dc3bb0.value
                                                      + _DAT_01dc3bc8.value)
                                            _DAT_01dc3be0.value = float(in_ST2)
                                            in_ST3 = (_DAT_01dc3bb8.value
                                                      + _DAT_01dc3bd0.value)
                                            _DAT_01dc3be8.value = float(in_ST3)
                                            influence_mirror_matrix.set(e16, float(
                                                in_ST1 * in_ST0
                                                * norm_distance_row.get(e78 - 1)
                                                * geom_scale_constant.value
                                                + influence_mirror_matrix.get(e16)))
                                            influence_mirror_matrix.set(e16 + 10000, float(
                                                in_ST2 * norm_distance_row.get(e78 - 1)
                                                * geom_scale_constant.value
                                                + influence_mirror_matrix.get(e16 + 10000)))
                                            influence_mirror_matrix.set(e16 + 20000, float(
                                                in_ST3 * norm_distance_row.get(e78 - 1)
                                                * geom_scale_constant.value
                                                + influence_mirror_matrix.get(e16 + 20000)))
                                            if e80 != 0:
                                                if cVar24 == 0:
                                                    _DAT_01dc3bd8.value = float(in_ST1)
                                                    _DAT_01dc3be0.value = float(in_ST2)
                                                    _DAT_01dc3be8.value = float(in_ST3)
                                                elif cVar24 == 1:
                                                    _DAT_01dc3bd8.value = _DAT_01dc3bc0.value
                                                    _DAT_01dc3be0.value = _DAT_01dc3bc8.value
                                                    _DAT_01dc3be8.value = _DAT_01dc3bd0.value
                                                elif cVar24 == 2:
                                                    _DAT_01dc3bd8.value = _DAT_01dc3ba8.value
                                                    _DAT_01dc3be0.value = _DAT_01dc3bb0.value
                                                    _DAT_01dc3be8.value = _DAT_01dc3bb8.value
                                                else:
                                                    if cVar24 != 3:
                                                        _DAT_01dc3bd8.value = float(in_ST1)
                                                        _DAT_01dc3be0.value = float(in_ST2)
                                                        _DAT_01dc3be8.value = float(in_ST3)
                                                    else:
                                                        _DAT_01dc3bd8.value = ZERO_CELL.value
                                                        _DAT_01dc3be0.value = ZERO_CELL.value
                                                        _DAT_01dc3be8.value = ZERO_CELL.value
                                                if 0 < e80:
                                                    in_ST0 = _DAT_01dc3bd8.value * in_ST0
                                                    e11 = local_88           # weighted_matrix_block elem
                                                    iVar20 = e80
                                                    e13 = 0                  # weight_source elem
                                                    for k in range(e80):
                                                        weighted_matrix_block.set(e11 + 100 * k, float(
                                                            in_ST0 * weight_source.get(e13 + k)
                                                            * geom_scale_constant.value
                                                            + weighted_matrix_block.get(e11 + 100 * k)))
                                                        weighted_matrix_block.set(e11 + 100 * k + 10000,
                                                                                 _DAT_01dc3be0.value
                                                                                 * weight_source.get(e13 + k)
                                                                                 * geom_scale_constant.value
                                                                                 + weighted_matrix_block.get(e11 + 100 * k + 10000))
                                                        weighted_matrix_block.set(e11 + 100 * k + 20000,
                                                                                 _DAT_01dc3be8.value
                                                                                 * weight_source.get(e13 + k)
                                                                                 * geom_scale_constant.value
                                                                                 + weighted_matrix_block.get(e11 + 100 * k + 20000))
                                        # LAB_00418308: cursors advance
                                        local_88 = local_88 + 1
                                        i8c = i8c + 1
                                        i90 = i90 + 1
                                        i94 = i94 + 1
                                        e98 = e98 + 1
                                        e14 = e14 + 1
                                        e9c = e9c + 1
                                        e16 = e16 + 1
                                        local_84 = local_84 + -1
                                        if not (0 < local_84):
                                            break
                                local_68 = local_68 + 1
                                i6c = i6c + 1
                                i70 = i70 + 1
                                e74a = e74a + 100
                                e78 = e78 + 1
                                b7c = b7c + 800
                                e80 = e80 + 1
                                local_64 = local_64 + -1
                                if not (0 < local_64):
                                    break
                        local_54 = local_54 + 1
                        local_50 = local_50 + -1
                        if not (0 < local_50):
                            break
                    # ---- mirror update (0x41831f+) ----
                    if near_field_pass_count.get(0) != 0:
                        if local_34_lo == 0:
                            mirror_elem_counter.value = 0
                        local_40 = local_10
                        if local_14 == 0:
                            b50 = 4                          # F-array byte ofs
                            b54 = 8                          # influence_matrix byte ofs
                            while True:
                                if local_34_lo == 0:
                                    mirror_elem_counter.value = mirror_elem_counter.value + 1
                                local_5c = 2
                                DAT_01dc3aec.value = iVar28
                                while True:
                                    local_64 = 1
                                    if bVar30:
                                        i70b = b54 // 8      # influence_matrix elem
                                        e6c = 0              # norm_distance_row elem
                                        a14 = DAT_01dc3aec.value  # geometry_plane_00 idx
                                        i68 = DAT_01dc3aec.value  # element_records_a idx
                                        local_60 = iVar22
                                        while True:
                                            DAT_01dc3aec.value = DAT_01dc3aec.value + 1
                                            if segment_records.get(p + 0x5a0) == 0:
                                                fVar32 = (inv_beta_compressibility.value
                                                          * geometry_plane_00.get(a14 + 1))
                                                _DAT_01dc3b00.value = float(fVar32)
                                                fVar34 = (inv_beta_compressibility.value
                                                          * geometry_plane_00.get(a14 + 3999))
                                                _DAT_01dc3b10.value = float(fVar34)
                                                _DAT_01dc3b20.value = geometry_plane_00.get(a14 + 0x1f3d)
                                                _DAT_01dc3b30.value = geometry_plane_00.get(a14 + 0x2edb)
                                                _DAT_01dc3b40.value = geometry_plane_00.get(a14 + 0x3e79)
                                                in_ST4 = _DAT_01dc3b40.value
                                                _DAT_01dc3b50.value = geometry_plane_00.get(a14 + 0x4e17)
                                                in_ST5 = _DAT_01dc3b50.value
                                                in_ST6 = (_DAT_01dc3b20.value
                                                          - _DAT_01dc3b30.value)
                                                fVar33 = ((_DAT_01dc3b20.value
                                                           - _DAT_01dc3b30.value) * in_ST6)
                                                # ASM-RESOLVED 3-square arg
                                                # (same idiom as site 3).
                                                in_ST0 = x87_sqrt(
                                                    (in_ST4 - in_ST5) * (in_ST4 - in_ST5)
                                                    + ((fVar32 - fVar34) * (fVar32 - fVar34)
                                                       + fVar33))
                                                norm_distance_row.set(e6c, float(in_ST0))
                                                if 1 < local_64:
                                                    norm_distance_row.set(e6c - 100, float(
                                                        in_ST0 + norm_distance_row.get(e6c - 1)))
                                                    in_ST0 = norm_distance_row.get(e6c - 100)
                                                iVar26 = element_records_a.get(i68 + 2000) * 0x1f3c
                                                iVar20 = element_records_a.get(i68 + 1) * 0x1f3c
                                                f2a = (b50 + iVar20) // 4
                                                f2b = (b50 + iVar26) // 4
                                                in_ST1 = (near_wake_x.get(f2a)
                                                          - near_wake_x.get(f2b))
                                                in_ST2 = (near_wake_y.get(f2a)
                                                          - near_wake_y.get(f2b))
                                                in_ST3 = (near_wake_z.get(f2a)
                                                          - near_wake_z.get(f2b))
                                                influence_matrix.set(i70b, float(
                                                    in_ST0 * in_ST1
                                                    * inv_beta_compressibility.value
                                                    + influence_matrix.get(i70b)))
                                                influence_matrix.set(i70b + 10000, float(
                                                    in_ST0 * in_ST2
                                                    + influence_matrix.get(i70b + 10000)))
                                                influence_matrix.set(i70b + 20000, float(
                                                    in_ST0 * in_ST3
                                                    + influence_matrix.get(i70b + 20000)))
                                            local_64 = local_64 + 1
                                            e6c = e6c + 1
                                            i70b = i70b + 100
                                            local_60 = local_60 + -1
                                            a14 = a14 + 1
                                            i68 = i68 + 1
                                            if not (0 < local_60):
                                                break
                                    local_5c = local_5c + -1
                                    if not (0 < local_5c):
                                        break
                                b50 = b50 + 4
                                b54 = b54 + 8
                                local_40 = local_40 + -1
                                if not (0 < local_40):
                                    break
                # ---- *local_2c != 0: vortex/integral block (0x418392+) ----
                if segment_enable_flags.get(local_2c) != 0:
                    if local_14 == 0:
                        # zero-init (0x41839c-0x418434, unroll collapsed)
                        pu = 0
                        for k in range(local_10):
                            zero_scratch_block.set(pu, ZERO_CELL.value)
                            zero_scratch_block.set(pu - 0xfa, ZERO_CELL.value)
                            zero_scratch_block.set(pu - 500, ZERO_CELL.value)
                            pu = pu + 1
                    iVar28 = DAT_01dc3aec.value
                    iVar26 = local_1c - 1
                    iVar20 = local_18 + iVar22
                    DAT_01dc3aec.value = 0xffffffff
                    local_54 = 2
                    local_5c = 0
                    local_50 = iVar26
                    while True:  # do (local_54 passes)
                        DAT_01dc3ae4.value = local_5c
                        local_68 = 1
                        if 0 < iVar22:
                            e74 = 0                       # norm_distance_row elem
                            i70c = local_18               # element_scale_weights elem
                            b78 = 0x320                   # pass2_matrix byte ofs
                            p25 = local_50                # mirror_network_geometry elem
                            e7c = -1
                            i6c2 = iVar20                 # element_scale_weights elem
                            local_64 = iVar22
                            while True:  # do over iVar22 elements
                                fVar32 = (inv_beta_compressibility.value
                                          * mirror_network_geometry.get(p25 + 1))
                                local_50 = local_50 + 1
                                _DAT_01dc3b00.value = float(fVar32)
                                _DAT_01dc3b08.value = (inv_beta_compressibility.value
                                                       * mirror_network_geometry.get(p25 + 0x65))
                                fVar34 = (inv_beta_compressibility.value
                                          * mirror_network_geometry.get(p25 + 0xc9))
                                _DAT_01dc3b10.value = float(fVar34)
                                _DAT_01dc3b18.value = (inv_beta_compressibility.value
                                                       * mirror_network_geometry.get(p25 + 0x12d))
                                _DAT_01dc3b20.value = mirror_network_geometry.get(p25 + 0x191)
                                _DAT_01dc3b28.value = mirror_network_geometry.get(p25 + 0x1f5)
                                _DAT_01dc3b30.value = mirror_network_geometry.get(p25 + 0x259)
                                _DAT_01dc3b38.value = mirror_network_geometry.get(p25 + 0x2bd)
                                _DAT_01dc3b40.value = mirror_network_geometry.get(p25 + 0x321)
                                in_ST4 = _DAT_01dc3b40.value
                                _DAT_01dc3b48.value = mirror_network_geometry.get(p25 + 0x385)
                                _DAT_01dc3b50.value = mirror_network_geometry.get(p25 + 0x3e9)
                                in_ST5 = _DAT_01dc3b50.value
                                _DAT_01dc3b58.value = mirror_network_geometry.get(p25 + 0x44d)
                                p25 = p25 + 1
                                in_ST6 = (_DAT_01dc3b20.value
                                          - _DAT_01dc3b30.value)
                                in_ST2 = ((_DAT_01dc3b20.value
                                           - _DAT_01dc3b30.value) * in_ST6)
                                in_ST3 = fVar32 - fVar34
                                in_ST1 = in_ST4 - in_ST5
                                # ASM-RESOLVED 3-square argument (same idiom).
                                in_ST0 = x87_sqrt(
                                    in_ST1 * in_ST1
                                    + (in_ST3 * in_ST3 + in_ST2))
                                norm_distance_row.set(e74, float(in_ST0))
                                if -1 < e7c:
                                    norm_distance_row.set(e74 - 100, float(
                                        in_ST0 + norm_distance_row.get(e74 - 1)))
                                local_80 = local_10
                                DAT_01dc3ae0.value = 1
                                local_84 = 1
                                if local_14 == 0:
                                    i88 = 0              # param_2 idx
                                    e98b = 0             # pass2_matrix elem
                                    i8c2 = 0             # param_3 idx
                                    i90b = 0             # param_4 idx
                                    bVar31 = local_68 != iVar22
                                    e94 = b78 // 8       # pass2_matrix elem
                                    e14b = b78 // 8      # mirror_matrix elem
                                    while True:  # do over local_10
                                        _DAT_01dc3b60.value = float(
                                            inv_beta_compressibility.value
                                            * param_2[i88].value)
                                        DAT_024ea9dc.value = 0
                                        _store_f64_halves(DAT_01dc3b68, DAT_01dc3b6c,
                                                          param_3[i8c2].value)
                                        _store_f64_halves(DAT_01dc3b70, DAT_01dc3b74,
                                                          param_4[i90b].value)
                                        in_ST0 = panel_induction_kernel()
                                        running_element_index.value = _i32(
                                            running_element_index.value
                                            + DAT_024ea9dc.value)
                                        if DAT_024ea9dc.value != 0:
                                            n = running_element_index.value
                                            if bVar31:
                                                DAT_024ea640.set(n, (
                                                    (_DAT_024ea630.value
                                                     * element_scale_weights.get(i6c2)
                                                     + _DAT_024ea600.value
                                                     * element_scale_weights.get(i70c + 1)
                                                     + _DAT_024ea618.value
                                                     * element_scale_weights.get(i70c))
                                                    * inv_beta_compressibility.value))
                                                in_ST0 = (
                                                    _DAT_024ea608.value
                                                    * element_scale_weights.get(i70c + 1)
                                                    + _DAT_024ea620.value
                                                    * element_scale_weights.get(i70c))
                                                DAT_024ea770.set(n, float(
                                                    _DAT_024ea638.value
                                                    * element_scale_weights.get(i6c2)
                                                    + in_ST0))
                                            if (DAT_024ea9dc.value != 0
                                                    and bVar31):
                                                in_ST0 = (
                                                    _DAT_024ea610.value
                                                    * element_scale_weights.get(i70c + 1)
                                                    + _DAT_024ea628.value
                                                    * element_scale_weights.get(i70c))
                                                DAT_024ea8a0.set(n, float(
                                                    _DAT_024ea640.value
                                                    * element_scale_weights.get(i6c2)
                                                    + in_ST0))
                                            if (DAT_024ea9dc.value != 0
                                                    and local_68 == iVar22):
                                                DAT_024ea640.set(n, (
                                                    (_DAT_024ea618.value
                                                     * element_scale_weights.get(i70c)
                                                     + _DAT_024ea630.value
                                                     * element_scale_weights.get(i6c2))
                                                    * inv_beta_compressibility.value))
                                                DAT_024ea770.set(n, (
                                                    _DAT_024ea620.value
                                                    * element_scale_weights.get(i70c)
                                                    + _DAT_024ea638.value
                                                    * element_scale_weights.get(i6c2)))
                                                in_ST0 = (_DAT_024ea640.value
                                                          * element_scale_weights.get(i6c2))
                                                DAT_024ea8a0.set(n, float(
                                                    _DAT_024ea628.value
                                                    * element_scale_weights.get(i70c)
                                                    + in_ST0))
                                        _DAT_01dc3bd8.value = (
                                            _DAT_01dc3ba8.value
                                            + _DAT_01dc3bc0.value)
                                        _DAT_01dc3be0.value = (
                                            _DAT_01dc3bb0.value
                                            + _DAT_01dc3bc8.value)
                                        _DAT_01dc3be8.value = (
                                            _DAT_01dc3bb8.value
                                            + _DAT_01dc3bd0.value)
                                        if bVar31:
                                            influence_matrix_pass2.set(e94, (
                                                _DAT_01dc3b78.value
                                                * inv_beta_compressibility.value
                                                + influence_matrix_pass2.get(e94)))
                                            influence_matrix_pass2.set(e94 + 10000,
                                                                       _DAT_01dc3b80.value
                                                                       + influence_matrix_pass2.get(e94 + 10000))
                                            influence_matrix_pass2.set(e94 + 20000,
                                                                       _DAT_01dc3b88.value
                                                                       + influence_matrix_pass2.get(e94 + 20000))
                                        influence_mirror_matrix.set(e14b, (
                                            _DAT_01dc3b90.value
                                            * inv_beta_compressibility.value
                                            + influence_mirror_matrix.get(e14b)))
                                        influence_mirror_matrix.set(e14b + 10000,
                                                                    _DAT_01dc3b98.value
                                                                    + influence_mirror_matrix.get(e14b + 10000))
                                        influence_mirror_matrix.set(e14b + 20000,
                                                                    _DAT_01dc3ba0.value
                                                                    + influence_mirror_matrix.get(e14b + 20000))
                                        if e7c != -1:
                                            in_ST0 = (_DAT_01dc3bd8.value
                                                      * inv_beta_compressibility.value)
                                            influence_matrix_pass2.set(e98b, float(
                                                blend_scale.value * in_ST0
                                                * geom_scale_constant.value
                                                + influence_matrix_pass2.get(e98b)))
                                            influence_matrix_pass2.set(e98b + 10000, (
                                                blend_scale.value
                                                * _DAT_01dc3be0.value
                                                * geom_scale_constant.value
                                                + influence_matrix_pass2.get(e98b + 10000)))
                                            influence_matrix_pass2.set(e98b + 20000, (
                                                blend_scale.value
                                                * _DAT_01dc3be8.value
                                                * geom_scale_constant.value
                                                + influence_matrix_pass2.get(e98b + 20000)))
                                            influence_mirror_matrix.set(e14b, float(
                                                in_ST0 * norm_distance_row.get(e74 - 1)
                                                * geom_scale_constant.value
                                                + influence_mirror_matrix.get(e14b)))
                                            influence_mirror_matrix.set(e14b + 10000, (
                                                _DAT_01dc3be0.value
                                                * norm_distance_row.get(e74 - 1)
                                                * geom_scale_constant.value
                                                + influence_mirror_matrix.get(e14b + 10000)))
                                            influence_mirror_matrix.set(e14b + 20000, (
                                                _DAT_01dc3be8.value
                                                * norm_distance_row.get(e74 - 1)
                                                * geom_scale_constant.value
                                                + influence_mirror_matrix.get(e14b + 20000)))
                                            if (e7c != 0) and (0 < e7c):
                                                e13b = local_84        # weighted_matrix_block
                                                iVar12 = e7c
                                                e16b = 0               # weight_source
                                                for k in range(e7c):
                                                    weighted_matrix_block.set(e13b + 100 * k, float(
                                                        in_ST0 * weight_source.get(e16b + k)
                                                        * geom_scale_constant.value
                                                        + weighted_matrix_block.get(e13b + 100 * k)))
                                                    weighted_matrix_block.set(e13b + 100 * k + 10000,
                                                                              _DAT_01dc3be0.value
                                                                              * weight_source.get(e16b + k)
                                                                              * geom_scale_constant.value
                                                                              + weighted_matrix_block.get(e13b + 100 * k + 10000))
                                                    weighted_matrix_block.set(e13b + 100 * k + 20000,
                                                                              _DAT_01dc3be8.value
                                                                              * weight_source.get(e16b + k)
                                                                              * geom_scale_constant.value
                                                                              + weighted_matrix_block.get(e13b + 100 * k + 20000))
                                        # LAB_00418f18
                                        local_84 = local_84 + 1
                                        i88 = i88 + 1
                                        i8c2 = i8c2 + 1
                                        i90b = i90b + 1
                                        e94 = e94 + 1
                                        e98b = e98b + 1
                                        e14b = e14b + 1
                                        local_80 = local_80 + -1
                                        if not (0 < local_80):
                                            break
                                local_68 = local_68 + 1
                                i6c2 = i6c2 + 1
                                i70c = i70c + 1
                                e74 = e74 + 1
                                b78 = b78 + 800
                                e7c = e7c + 1
                                local_64 = local_64 + -1
                                if not (0 < local_64):
                                    break
                        local_5c = local_5c + 1
                        local_54 = local_54 + -1
                        if not (0 < local_54):
                            break
                    # ---- second mirror update (0x41900c+) ----
                    if near_field_pass_count.get(0) != 0:
                        if local_34_lo == 0:
                            far_elem_counter.value = 0
                        local_48 = local_10
                        if local_14 == 0:
                            b54 = 4
                            b5c = 8
                            while True:
                                if local_34_lo == 0:
                                    far_elem_counter.value = far_elem_counter.value + 1
                                local_60 = 2
                                l50 = iVar26
                                while True:
                                    local_68 = 1
                                    if bVar30:
                                        iVar20 = segment_records.get(p + 0x5a0)
                                        e74c = 0               # norm_distance_row elem
                                        e14c = b5c // 8        # influence_matrix elem
                                        i70d = l50             # element_records_b idx
                                        i6c3 = l50             # mirror_network_geometry elem
                                        local_64 = iVar22
                                        while True:
                                            l50 = l50 + 1
                                            fVar32 = (inv_beta_compressibility.value
                                                      * mirror_network_geometry.get(i6c3 + 1))
                                            _DAT_01dc3b00.value = float(fVar32)
                                            fVar34 = (inv_beta_compressibility.value
                                                      * mirror_network_geometry.get(i6c3 + 0xc9))
                                            _DAT_01dc3b10.value = float(fVar34)
                                            _DAT_01dc3b20.value = mirror_network_geometry.get(i6c3 + 0x191)
                                            _DAT_01dc3b30.value = mirror_network_geometry.get(i6c3 + 0x259)
                                            _DAT_01dc3b40.value = mirror_network_geometry.get(i6c3 + 0x321)
                                            in_ST4 = _DAT_01dc3b40.value
                                            _DAT_01dc3b50.value = mirror_network_geometry.get(i6c3 + 0x3e9)
                                            in_ST5 = _DAT_01dc3b50.value
                                            in_ST6 = (_DAT_01dc3b20.value
                                                      - _DAT_01dc3b30.value)
                                            fVar33 = ((_DAT_01dc3b20.value
                                                       - _DAT_01dc3b30.value) * in_ST6)
                                            # ASM-RESOLVED 3-square arg.
                                            in_ST0 = x87_sqrt(
                                                (in_ST4 - in_ST5) * (in_ST4 - in_ST5)
                                                + ((fVar32 - fVar34) * (fVar32 - fVar34)
                                                   + fVar33))
                                            norm_distance_row.set(e74c, float(in_ST0))
                                            if 1 < local_68:
                                                norm_distance_row.set(e74c - 100, float(
                                                    in_ST0 + norm_distance_row.get(e74c - 1)))
                                                in_ST0 = norm_distance_row.get(e74c - 100)
                                            iVar12 = element_records_b.get(i70d + 0x65) * 0x1f3c
                                            iVar2 = element_records_b.get(i70d + 1) * 0x1f3c
                                            f3a = (b54 + iVar2) // 4
                                            f3b = (b54 + iVar12) // 4
                                            in_ST1 = (far_wake_x.get(f3a)
                                                      - far_wake_x.get(f3b))
                                            in_ST2 = (far_wake_y.get(f3a)
                                                      - far_wake_y.get(f3b))
                                            in_ST3 = (far_wake_z.get(f3a)
                                                      - far_wake_z.get(f3b))
                                            if iVar20 != 1:
                                                influence_matrix.set(e14c, float(
                                                    in_ST1 * in_ST0
                                                    * inv_beta_compressibility.value
                                                    + influence_matrix.get(e14c)))
                                                influence_matrix.set(e14c + 10000, float(
                                                    in_ST2 * in_ST0
                                                    + influence_matrix.get(e14c + 10000)))
                                                influence_matrix.set(e14c + 20000, float(
                                                    in_ST3 * in_ST0
                                                    + influence_matrix.get(e14c + 20000)))
                                            local_68 = local_68 + 1
                                            e74c = e74c + 1
                                            e14c = e14c + 100
                                            local_64 = local_64 + -1
                                            i70d = i70d + 1
                                            i6c3 = i6c3 + 1
                                            if not (0 < local_64):
                                                break
                                    local_60 = local_60 + -1
                                    if not (0 < local_60):
                                        break
                                b54 = b54 + 4
                                b5c = b5c + 8
                                local_48 = local_48 + -1
                                if not (0 < local_48):
                                    break
                    local_1c = local_50 + 1
                    local_20 = 1
                    DAT_01dc3aec.value = iVar28
                else:
                    # *local_2c == 0: far-field block (0x4190f8+)
                    DAT_01dc3aec.value = local_18 + -1
                    DAT_01dc3ae4.value = 0
                    sign_flip_flag.value = 0
                    if 0 < iVar17:
                        b48 = 800
                        local_44 = iVar17
                        while True:
                            DAT_01dc3aec.value = DAT_01dc3aec.value + 1
                            a = DAT_01dc3aec.value
                            quad_corners[0].value = (inv_beta_compressibility.value
                                                     * geometry_plane_00.get(a))
                            DAT_01dc3ae0.value = 1
                            scratch_init_flag.value = 1
                            quad_corners[1].value = (inv_beta_compressibility.value
                                                     * geometry_plane_01.get(a))
                            quad_corners[2].value = (inv_beta_compressibility.value
                                                     * geometry_plane_02.get(a))
                            quad_corners[3].value = (inv_beta_compressibility.value
                                                     * geometry_plane_03.get(a))
                            quad_corners[4].value = geometry_plane_04.get(a)
                            quad_corners[5].value = geometry_plane_05.get(a)
                            quad_corners[6].value = geometry_plane_06.get(a)
                            quad_corners[7].value = geometry_plane_07.get(a)
                            quad_corners[8].value = geometry_plane_08.get(a)
                            quad_corners[9].value = geometry_plane_09.get(a)
                            quad_corners[10].value = geometry_plane_10.get(a)
                            quad_corners[11].value = geometry_plane_11.get(a)
                            mirror_config_b.value = DAT_01dc3aec.value
                            if local_14 == 0:
                                i4c = 0
                                i50 = 0
                                e14d = b48 // 8          # influence_mirror_matrix elem
                                i52 = 0
                                i22b = local_10
                                while True:
                                    eval_point_a.value = (
                                        inv_beta_compressibility.value
                                        * param_2[i4c].value)
                                    eval_point_b.value = param_3[i50].value
                                    eval_point_c.value = param_4[i52].value
                                    reduced_quadrilateral_influence()
                                    i4c = i4c + 1
                                    i50 = i50 + 1
                                    i52 = i52 + 1
                                    influence_mirror_matrix.set(e14d, (
                                        influence_acc_x.value
                                        * inv_beta_compressibility.value
                                        + influence_mirror_matrix.get(e14d)))
                                    influence_mirror_matrix.set(e14d + 10000,
                                                                influence_acc_y.value
                                                                + influence_mirror_matrix.get(e14d + 10000))
                                    influence_mirror_matrix.set(e14d + 20000,
                                                                influence_acc_z.value
                                                                + influence_mirror_matrix.get(e14d + 20000))
                                    e14d = e14d + 1
                                    i22b = i22b + -1
                                    if not (0 < i22b):
                                        break
                            b48 = b48 + 800
                            local_44 = local_44 + -1
                            if not (0 < local_44):
                                break
                # ---- shared tail: chord/span update (0x41921c+) ----
                if 0 < iVar17:
                    b28 = 800                      # influence_mirror_matrix byte offset
                    e8 = local_18 - 1            # element_scale_weights element
                    i22c = iVar17
                    while True:
                        e8 = e8 + 1
                        if local_14 == 0:
                            in_ST0 = element_scale_weights.get(e8)
                            e14e = b28 // 8
                            for k in range(local_10):
                                result_stage_block.set(k, float(
                                    influence_mirror_matrix.get(e14e + k) * in_ST0
                                    + result_stage_block.get(k)))
                                result_stage_block.set(k - 200, float(
                                    influence_mirror_matrix.get(e14e + k + 10000) * in_ST0
                                    + result_stage_block.get(k - 200)))
                                result_stage_block.set(k - 100, float(
                                    influence_mirror_matrix.get(e14e + k + 20000) * in_ST0
                                    + result_stage_block.get(k - 100)))
                        b28 = b28 + 800
                        i22c = i22c + -1
                        if not (0 < i22c):
                            break
                if local_14 == 0:
                    # accumulate result_stage_block into param_5/6/7 (unroll collapsed)
                    for k in range(local_10):
                        param_5[k].value = (param_5[k].value
                                            + result_stage_block.get(k))
                        param_6[k].value = (param_6[k].value
                                            + result_stage_block.get(k - 200))
                        param_7[k].value = (param_7[k].value
                                            + result_stage_block.get(k - 100))
                local_18 = local_18 + iVar17
            else:
                local_18 = local_18 + iVar17
                if segment_enable_flags.get(local_2c) != 0:
                    local_1c = local_1c + iVar17
                    local_20 = local_20 + segment_records.get(p + 0x4ec)
            local_28 = local_28 + 1
            local_2c = local_2c + 1
            local_34_hi = local_34_hi + 1
            local_24 = local_24 + -1
            if not (0 < local_24):
                break
    return


# Back-compat / canonical aliases: 0x416e41 was pre-registered in
# name_registry_new.s1.json as `influence_engine` (caller FUN_0040598f
# imports FUN_00416e41 as influence_engine); assemble_network_influence_columns
# is the batch-10 descriptive name for the same routine.
FUN_00416e41 = influence_engine
assemble_network_influence_columns = influence_engine
