"""panel_surface_update_pass (FUN_004157a7) — readable translation of Pansym98.exe code at 0x4157a7.

Native address range: 0x4157a7 .. 0x4165c0 (exclusive end), 3609 addresses,
86 basic blocks (Ghidra 12.2, body range 0x4157a7-0x4165c0).
Native signature:  undefined FUN_004157a7(void)  [unknown; no args]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x38; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET
                  int-pair stack locals (CONCAT44 halves): local_1c {lo @
                  EBP-0x1c, hi @ EBP-0x18}, local_24 {lo @ EBP-0x24, hi @
                  EBP-0x20}, local_2c {lo @ EBP-0x2c, hi @ EBP-0x28},
                  local_34 {lo @ EBP-0x34, hi @ EBP-0x30}; dword locals
                  local_38 @ EBP-0x4, local_14 @ EBP-0xc, local_10 @
                  EBP-0x10, local_c @ EBP-0x8; double locals local_8 @
                  EBP-0x38? (rendered via FILD/FDIVR), -0x28/-0x30 quotients,
                  -0x20/-0x40/-0x48 call results.
Callers:          outer_iteration_driver (0x406104)
Callees:          panel_row_carry_build (0x4165c0), cross_product_normal
                  (0x40d1eb), FUN_0040598f (0x40598f), FUN_0044c058 (0x44c058)

Globals touched (native address; all float64 unless noted):
  int32 scalars:
    group_count @ 0x26c5da0  panel/row count (read)
  float64 scalars:
    relaxation_factor_2 @ 0x2673518  relaxation factor (read each pass)
    inv_beta_compressibility @ 0x26735c0  weight (read)
    relaxation_factor_1 @ 0x2673510  blend factor (read)
    freestream_magnitude @ 0x2673508  threshold (read)
    beta_compressibility @ 0x26735b8  factor (read)
    update_scale_output @ 0x2673520  output (written)
    residual_accumulator @ 0x2673528  residual accumulator (rw)
    pass_fill_total_a @ 0x26c5da4  count (f64, read)
    pass_count_total @ 0x26c5d48  count (f64, read)
  scratch block 0xd88e20..0xd88e70: imported from cross_product_normal
                  (shared cells).
  FUN_0040598f outputs: plane_influence_a/b/c @ 0x4af7a8/0x4af7a0/0x4af798.
  int32 array:
    element_records @ 0x265382c  per-panel records (16+ dwords each; walked
                   +1); local_14 = &0x2653838 = index 3+n; [0xf] = index
                   18+n; [-3] = index n.
  float64 arrays (sparse, index 0 = native base; element = 8 bytes):
    element_geometry @ 0x26584f8  source geometry block (per-panel stride
                   0x960 bytes = 300 elements; offsets up to 0x16dac)
    geometry_work_copy @ 0x4ad210  copy destination block (same layout)
    geometry_state_block @ 0x265d958  geometry block (block-4 reads/writes)
    element_weights @ 0x496470  weights block
    panel_flow_solution @ 0xd81038  solution block (pdVar13 walks +1)
    row_param_block @ 0x2608048  ((double *)local_24 walks +1 per outer iter)
    row_result_block @ 0x2673478  local_10 walks +1; [3]/[-3] relative
    interp_ref_a @ 0x2662db8  (ie + index addressing)
    interp_out_a @ 0x26649d8  interp_carry_a @ 0x265a118
    interp_carry_c @ 0x265f578  interp_out_b @ 0x2669e38
    interp_ref_b @ 0x2668218  interp_out_c @ 0x266ba58
    interp_carry_d @ 0x2661198  interp_ref_c @ 0x26665f8
    interp_weight_src @ 0x492c30  interp_weight_src_b @ 0x491010
    interp_denominator @ 0x498090  interp_weight_alt @ 0x494850
    interp_prev_c @ 0x2666f60 (index includes -0x968 byte bias)
    interp_prev_b @ 0x2665340 (index includes -0x968 byte bias)
  .data constants (initial values NOT captured by the deterministic export;
  UNRESOLVED exact values; modelled zero-initialised):
    zero_lo_dword/zero_hi_dword @ 0x47a730/0x47a734 — dword halves of the
                   0.0 double constant (verified 0 in FUN_004152ea.py)
    one_constant @ 0x47a6a8   quarter_constant @ 0x47a7c8
    geom_scale_constant @ 0x47a758   eps4_constant @ 0x47a690
    DAT_0047a800 block @ 0x47a800 (int-pair; passed as raw address)

Calls:
  FUN_0040598f(_U4X2, _U4X2, _U4X2, _F64, _F64, _F64, int) — stdcall 7 args;
                outputs to plane_influence_a/b/c; param_7 passed as the raw
                address 0x47a800 (per FUN_004152ea.py convention).
  cross_product_normal() — no args; reads/writes the shared 0xd88e20..
                0xd88e70 block (cells imported from its module so the state
                is wired).
  FUN_0044c058(x) — sole float10 argument in ST0; see per-site notes.
  panel_row_carry_build() — tail call.

Translation notes:
- All integer arithmetic is signed 32-bit; _i32 wraps. Pointer arithmetic in
  the binary is byte-granular; the array indices below are native ELEMENT
  indices (byte offset / 8) with index 0 = the native base address.
- x87: float10 (80-bit) modelled as Python float (binary64); last-ulp
  differences possible (global note). ABS() in the pseudo is FABS.
- CONCAT44 pair locals (local_1c/local_24/local_2c/local_34) are modelled as
  explicit (lo, hi) Python int pairs, updated exactly where the pseudo
  updates the ._0_4_ / ._4_4_ halves.
- INIT = (double)CONCAT44(zero_hi_dword, zero_lo_dword) is the 0.0 double
  constant (verified zero halves in FUN_004152ea.py).
- DISCREPANCY class (assembly used, same pattern as FUN_004137c3.py): at the
  FUN_0044c058 sites Ghidra's `ffree(<expr>)` argument rendering drops one
  squared term. Verified against FUN_004157a7.asm.txt by simulating the
  compiler's FLD-ST1/FST-STn/FSTP-STn square-sum idiom (initial x87 stack
  [d0, d1, d2] top-first reproduces the e20/e28/e30 stores AND a three-square
  argument):
    * block-1 first call (asm line 154): pseudo renders fVar18^2+fVar19^2;
      asm argument = fVar20^2 + (fVar18^2 + fVar19^2) (three squares).
    * block-1 second call (asm line 206): pseudo renders in_ST4^2+fVar18^2;
      asm argument = in_ST2^2 + (in_ST4^2 + fVar18^2).
    * block-4 per-element call (asm line 814; pseudo 416-417): pseudo
      renders e20^2*C^2 + e28^2; asm argument = e30^2 + (e28^2 + e20^2*C^2).
    * block-4 per-row-norm call (asm line 939; pseudo 467-468): pseudo
      renders local_10[-3]^2 + local_2c^2; asm argument = (local_2c^2 +
      local_10[-3]^2) + local_34^2.
    * block-4 mid call (asm line 794; pseudo 412-413): UNRESOLVED — the
      register-only idiom at 0x41614b-0x41616e could not be mapped
      unambiguously (it forms THREE square terms: (ST4-ST2)^2, (ST2-ST1)^2 *
      inv_beta_compressibility^2, (ST6-ST4)^2, associated ((ST2-ST1)^2*C^2 +
      (ST4-ST2)^2) + (ST6-ST4)^2); the pseudo expression (in_ST2-fVar18)*in_ST4*C^2 +
      (fVar20-fVar19)*in_ST5 is kept verbatim and flagged.
- Division by the zero-initialised INIT constant at the tail
  (fVar20 = residual_accumulator / local_1c, pseudo 484) raises in Python
  where the binary would yield inf; kept literal, flagged UNRESOLVED
  (constant value).


Moved from the flat ``port_sync/FUN_004157a7.py`` to
``pansym/solver/panel_surface_update_pass.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004157a7.py``
is now a module-alias transition shim resolving to this
module object."""

import struct
from pansym import trace as _trace

from pansym.influence.influence_column_average import FUN_0040598f as influence_column_average, _U4X2  # native 0x40598f
from pansym.influence.cross_product_normal import cross_product_normal  # native 0x40d1eb
# Shared 0xd88e20..0xd88e70 scratch block: use the callee's own cells so the
# write -> call -> read sequence sees the same state (same address space).
from pansym.influence.cross_product_normal import (  # noqa: F401  (re-exported aliases below)
    vec_a_x as _vec_a_x,
    vec_a_y as _vec_a_y,
    vec_a_z as _vec_a_z,
    vec_b_x as _vec_b_x,
    vec_b_y as _vec_b_y,
    vec_b_z as _vec_b_z,
    cross_x as _cross_x,
    cross_y as _cross_y,
    cross_z as _cross_z,
    cross_norm as _cross_norm,
)
from pansym.native.crtmath import sqrt_wait_stub as x87_sqrt  # native 0x44c058
from pansym.solver.panel_row_carry_build import FUN_004165c0 as panel_row_carry_build  # native 0x4165c0
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _fe(byteoff):
    """Byte offset -> native element index (element = 8 bytes)."""
    return byteoff // 8


def _pair_double(lo, hi):
    """(double)CONCAT44(hi_dword, lo_dword) via bit reinterpretation."""
    return struct.unpack("<d", struct.pack(
        "<II", lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


def _u4x2_of(x):
    """Build a _U4X2 holding the bit pattern of Python float x."""
    lo, hi = struct.unpack("<II", struct.pack("<d", float(x)))
    return _U4X2(lo, hi)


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
    """One float64 cell; models a qword global or constant."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    """Sparse int32 array; index 0 is the native base address (dword idx)."""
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


# --- int32 scalars -------------------------------------------------------------
group_count = _SI32(0x26C5DA0)    # @ 0x26c5da0 (arena-backed: shared 0x26c5d block)

# --- float64 scalars -----------------------------------------------------------
relaxation_factor_2 = _SF64(0x2673518)          # @ 0x2673518 (arena-backed: shared native cell)
inv_beta_compressibility = _SF64(0x26735C0)     # @ 0x26735c0 (arena-backed: shared native cell)
relaxation_factor_1 = _SF64(0x2673510)          # @ 0x2673510 (arena-backed: shared native cell)
freestream_magnitude = _SF64(0x2673508)         # @ 0x2673508 (arena-backed: shared native cell)
beta_compressibility = _SF64(0x26735B8)         # @ 0x26735b8 (arena-backed: shared native cell)
update_scale_output = _SF64(0x2673520)          # @ 0x2673520 (arena-backed: shared native cell)
residual_accumulator = _SF64(0x2673528)         # @ 0x2673528 (arena-backed: shared native cell)
pass_fill_total_a = _SF64(0x26C5DA4)            # @ 0x26c5da4 (f64 view of the int cell) (arena-backed: shared 0x26c5d block)
pass_count_total = _SF64(0x26C5D48)             # @ 0x26c5d48 (arena-backed: shared 0x26c5d block)

# --- FUN_0040598f outputs ------------------------------------------------------
plane_influence_a = _SF64(0x4AF7A8)   # @ 0x4af7a8 (arena-backed: shared native cell)
plane_influence_b = _SF64(0x4AF7A0)   # @ 0x4af7a0 (arena-backed: shared native cell)
plane_influence_c = _SF64(0x4AF798)   # @ 0x4af798 (arena-backed: shared native cell)

# --- int32 array ---------------------------------------------------------------
element_records = _SI32Arr(0x265382C)   # @ 0x265382c (arena-backed: shared native array)

# --- float64 arrays ------------------------------------------------------------
element_geometry = _SF64Arr(0x26584F8)       # @ 0x26584f8 (arena-backed: shared native array)
geometry_work_copy = _SF64Arr(0x4AD210)   # @ 0x4ad210 (arena-backed: shared native array)
geometry_state_block = _SF64Arr(0x265D958)  # @ 0x265d958 (arena-backed: shared native array)
element_weights = _SF64Arr(0x496470)         # @ 0x496470 (arena-backed: shared native array)
panel_flow_solution = _SF64Arr(0xD81038)  # @ 0xd81038 (arena-backed: shared native array)
row_param_block = _SF64Arr(0x2608048)         # @ 0x2608048 (arena-backed: shared native array)
row_result_block = _SF64Arr(0x2673478)       # @ 0x2673478 (arena-backed: shared native array)
interp_ref_a = _SF64Arr(0x2662DB8)               # @ 0x2662db8 (arena-backed: shared native array)
interp_out_a = _SF64Arr(0x26649D8)               # @ 0x26649d8 (arena-backed: shared native array)
interp_carry_a = _SF64Arr(0x265A118)           # @ 0x265a118 (arena-backed: shared native array)
interp_carry_c = _SF64Arr(0x265F578)           # @ 0x265f578 (arena-backed: shared native array)
interp_out_b = _SF64Arr(0x2669E38)               # @ 0x2669e38 (arena-backed: shared native array)
interp_ref_b = _SF64Arr(0x2668218)               # @ 0x2668218 (arena-backed: shared native array)
interp_out_c = _SF64Arr(0x266BA58)               # @ 0x266ba58 (arena-backed: shared native array)
interp_carry_d = _SF64Arr(0x2661198)           # @ 0x2661198 (arena-backed: shared native array)
interp_ref_c = _SF64Arr(0x26665F8)               # @ 0x26665f8 (arena-backed: shared native array)
interp_weight_src = _SF64Arr(0x492C30)     # @ 0x492c30 (arena-backed: shared native array)
interp_weight_src_b = _SF64Arr(0x491010)  # @ 0x491010 (arena-backed: shared native array)
interp_denominator = _SF64Arr(0x498090)   # @ 0x498090 (arena-backed: shared native array)
interp_weight_alt = _SF64Arr(0x494850)     # @ 0x494850 (arena-backed: shared native array)
interp_prev_c = _SF64Arr(0x2666F60)             # @ 0x2666f60 (arena-backed: shared native array)
interp_prev_b = _SF64Arr(0x2665340)             # @ 0x2665340 (arena-backed: shared native array)

# --- .data constants (zero-initialised placeholders; UNRESOLVED values) --------
zero_lo_dword = _I32()   # @ 0x47a730 low dword of 0.0 double (verified 0)
zero_hi_dword = _I32()   # @ 0x47a734 high dword of 0.0 double (verified 0)
one_constant = _F64()        # @ 0x47a6a8
quarter_constant = _F64()    # @ 0x47a7c8
geom_scale_constant = _F64()  # @ 0x47a758
eps4_constant = _F64()       # @ 0x47a690

# Per-panel stride: 0x960 bytes = 300 elements.
_STRIDE = 0x960
_ESTRIDE = _STRIDE // 8  # 300

# Block-1 copy table: (dst byte offset from puVar10, src byte offset from
# puVar14), in program order (pseudo 67-86).
_B1_COPY = [
    (0x8, 0x8),
    (-0x1c18, 0x5468),
    (-0x3838, 0xa8c8),
    (-0x5458, 0xfd28),
    (-0x7078, 0x1c28),
    (-0x8c98, 0x7088),
    (-0xa8b8, 0xc4e8),
    (-0xc4d8, 0x11948),
    (-0xe0f8, 0x3848),
    (-0xfd18, 0x8ca8),
    (-0x11938, 0xe108),
    (-0x13558, 0x13568),
]


def panel_surface_update_pass() -> None:
    """Mirror of 0x4157a7..0x4165bd. No arguments; no return value."""
    fVar18 = relaxation_factor_2.value                     # 0x4157c9-0x4157d2
    local_c = group_count.value                            # panel count
    if 0 < local_c:
        local_14 = _STRIDE                             # byte offset, +0x960/panel
        local_10 = 0                                   # dword index into element_records (&0x265382c)
        while True:
            local_1c_lo = element_records.get(local_10)    # 0x4157f0 (count)
            # local_1c._4_4_ = 0 (element index within panel)
            k1 = 0
            while 0 < local_1c_lo:
                iVar16 = element_records.get(local_10 + 3)  # 0x4157fc ([EBP+0xc])
                if 0 < iVar16:
                    # base element index for element_geometry/geometry_work_copy
                    b1 = local_14 // 8 + k1
                    while True:  # do { ... iVar16 -= 1 } while (0 < iVar16)
                        # 0x415804-0x415878: 12-plane copy + pair reads.
                        # (The pseudo's uVar4/5/6 dword loads are the dword
                        # halves of these three doubles - see docstring.)
                        for dst_b, src_b in _B1_COPY:
                            geometry_work_copy.set(b1 + _fe(dst_b),
                                                   element_geometry.get(b1 + _fe(src_b)))
                        local_24 = element_geometry.get(b1 + _fe(0x15188))
                        local_2c = element_geometry.get(b1 + _fe(0x16da8))
                        local_34 = element_geometry.get(b1 + _fe(0x189c8))
                        # 0x415884-0x4158f3: FUN_0040598f plane-property call.
                        influence_column_average(
                            _u4x2_of(local_24), _u4x2_of(local_2c),
                            _u4x2_of(local_34),
                            plane_influence_a, plane_influence_b, plane_influence_c,
                            0x47a800)
                        geometry_work_copy.set(b1 + _fe(-0x15178), plane_influence_a.value)
                        geometry_work_copy.set(b1 + _fe(-0x16d98), plane_influence_b.value)
                        geometry_work_copy.set(b1 + _fe(-0x189b8), plane_influence_c.value)

                        # 0x4158f8-0x415948: first normal/difference set.
                        fVar18 = (element_geometry.get(b1 + _fe(0xa8c8))
                                  - element_geometry.get(b1 + _fe(0x8)))
                        _vec_b_x.value = (
                            element_geometry.get(b1 + _fe(0x15188))
                            - element_geometry.get(b1 + _fe(0x8)))
                        fVar19 = (element_geometry.get(b1 + _fe(0xc4e8))
                                  - element_geometry.get(b1 + _fe(0x1c28)))
                        _vec_b_y.value = (
                            element_geometry.get(b1 + _fe(0x16da8))
                            - element_geometry.get(b1 + _fe(0x1c28)))
                        fVar20 = (element_geometry.get(b1 + _fe(0xe108))
                                  - element_geometry.get(b1 + _fe(0x3848)))
                        _vec_b_z.value = (
                            element_geometry.get(b1 + _fe(0x189c8))
                            - element_geometry.get(b1 + _fe(0x3848)))
                        _vec_a_y.value = float(fVar19)
                        _vec_a_x.value = float(fVar18)
                        _vec_a_z.value = float(fVar20)
                        # ASM-RESOLVED argument (0x415948-0x415990): three
                        # squares fVar20^2 + (fVar18^2 + fVar19^2); pseudo
                        # drops fVar20^2.
                        fVar18 = x87_sqrt(
                            fVar20 * fVar20
                            + (fVar18 * fVar18 + fVar19 * fVar19))
                        local_24 = float(one_constant.value / fVar18)
                        cross_product_normal()
                        if _trace.enabled("PANSYM_TRACE_AREA"):
                            with open(_trace.path("PANSYM_TRACE_AREA"), "a") as _af:
                                _af.write("AREA1 b1=%#x f18=%r cn=%r l24=%r "
                                          "cnxl24=%r\n"
                                          % (b1, fVar18, _cross_norm.value,
                                             local_24,
                                             _cross_norm.value * local_24))
                        geometry_work_copy.set(b1 + _fe(-0x1c1f8),
                                               _cross_norm.value * local_24)

                        # 0x41599c-0x4159c2: second normal/difference set.
                        in_ST4 = (element_geometry.get(b1 + _fe(0xfd28))
                                  - element_geometry.get(b1 + _fe(0x5468)))
                        _vec_b_x.value = (
                            element_geometry.get(b1 + _fe(0x15188))
                            - element_geometry.get(b1 + _fe(0x5468)))
                        fVar18 = (element_geometry.get(b1 + _fe(0x11948))
                                  - element_geometry.get(b1 + _fe(0x7088)))
                        _vec_b_y.value = (
                            element_geometry.get(b1 + _fe(0x16da8))
                            - element_geometry.get(b1 + _fe(0x7088)))
                        in_ST2 = (element_geometry.get(b1 + _fe(0x13568))
                                  - element_geometry.get(b1 + _fe(0x8ca8)))
                        _vec_b_z.value = (
                            element_geometry.get(b1 + _fe(0x189c8))
                            - element_geometry.get(b1 + _fe(0x8ca8)))
                        _vec_a_y.value = float(fVar18)
                        _vec_a_x.value = float(in_ST4)
                        _vec_a_z.value = float(in_ST2)
                        # ASM-RESOLVED argument (0x4159c2-0x415a0a): three
                        # squares in_ST2^2 + (in_ST4^2 + fVar18^2); pseudo
                        # drops in_ST2^2.
                        fVar18 = x87_sqrt(
                            in_ST2 * in_ST2
                            + (in_ST4 * in_ST4 + fVar18 * fVar18))
                        local_24 = float(one_constant.value / fVar18)
                        cross_product_normal()
                        if _trace.enabled("PANSYM_TRACE_AREA"):
                            with open(_trace.path("PANSYM_TRACE_AREA"), "a") as _af:
                                _af.write("AREA2 b1=%#x f18=%r cn=%r l24=%r "
                                          "cnxl24=%r\n"
                                          % (b1, fVar18, _cross_norm.value,
                                             local_24,
                                             _cross_norm.value * local_24))
                        geometry_work_copy.set(b1 + _fe(-0x1a5d8),
                                               _cross_norm.value * local_24)

                        k1 += 1                                       # puVar14/puVar10 advance
                        iVar16 = iVar16 + -1
                        fVar18 = relaxation_factor_2.value            # 0x415a0f-0x415a18
                        if not (0 < iVar16):
                            break
                local_1c_lo = local_1c_lo + -1                       # for-loop decrement
            local_14 = local_14 + _STRIDE
            local_10 = local_10 + 1
            local_c = local_c + -1
            if not (0 < local_c):
                break

    # -------------------- block 2: interpolation --------------------
    fVar19 = _pair_double(zero_lo_dword.value, zero_hi_dword.value)  # 0.0
    local_c = group_count.value
    local_14 = 1 if local_c < 1 else 0          # SETLE (0x415a43-0x415a5c)
    if local_14 == 0:
        iVar16 = _STRIDE                           # byte offset; //8 = element base
        pi = 0                                     # dword index into element_records
        local_10 = group_count.value
        while True:
            local_1c_lo = 0                        # (int)local_1c
            local_1c_hi = pi                       # local_1c._4_4_
            iVar9 = element_records.get(pi)        # *piVar15
            local_24_lo = iVar9
            local_24_hi = iVar9                    # CONCAT44(iVar9, iVar9)
            if 0 < iVar9:
                local_2c_lo = element_records.get(pi + 3)  # piVar15[3]
                local_2c_hi = 1                     # CONCAT44(1, piVar15[3])
                while True:  # middle do (0x415a88+)
                    local_34_lo = 1
                    local_34_hi = local_2c_lo       # CONCAT44((int)local_2c, 1)
                    if 0 < local_2c_lo:
                        bVar17 = local_2c_hi == local_24_hi
                        while True:  # innermost do (LAB_00415da7 tail)
                            if (element_records.get(pi + 0x15) == 0 or
                                ((local_2c_hi != element_records.get(pi + 0x21) or
                                  element_records.get(pi + 0x1e) <= local_34_lo) and
                                 (local_2c_hi != element_records.get(pi + 0x24) or
                                  element_records.get(pi + 0x1b) <= local_34_lo))):
                                c = local_1c_lo
                                local_1c_lo = local_1c_lo + 1
                                iVar9 = c + 2
                                ie = iVar16 // 8
                                skip_big = False
                                if element_records.get(pi + 0x12) != 0:
                                    if bVar17:
                                        in_ST2 = (
                                            ((interp_ref_a.get(ie + local_1c_lo)
                                              - element_geometry.get(ie + local_1c_lo))
                                             * element_weights.get(ie + local_1c_lo))
                                            / interp_denominator.get(ie + local_1c_lo)
                                            + interp_carry_a.get(ie + local_1c_lo))
                                        interp_out_a.set(ie + local_1c_lo, in_ST2)
                                        if local_34_lo != local_2c_lo:
                                            interp_carry_a.set(ie + iVar9, in_ST2)
                                    if local_2c_hi == 1:
                                        # comma expression: assignment, then
                                        # the != test.
                                        interp_out_b.set(
                                            ie + local_1c_lo,
                                            ((interp_ref_b.get(ie + local_1c_lo)
                                              - geometry_state_block.get(ie + local_1c_lo))
                                             * element_weights.get(ie + local_1c_lo))
                                            / interp_denominator.get(ie + local_1c_lo)
                                            + interp_carry_c.get(ie + local_1c_lo))
                                        if local_34_lo != local_2c_lo:
                                            interp_carry_c.set(
                                                ie + iVar9,
                                                interp_out_b.get(ie + local_1c_lo))
                                    if bVar17:
                                        skip_big = True   # goto LAB_00415da7
                                if not skip_big:
                                    iVar11 = local_2c_lo + local_1c_lo
                                    if bVar17:
                                        iVar11 = local_34_lo
                                    fVar20 = interp_weight_src.get(ie + iVar11)
                                    fVar21 = interp_weight_src_b.get(ie + local_1c_lo)
                                    fVar22 = fVar21 + fVar20
                                    fVar21 = fVar21 / fVar22
                                    fVar20 = fVar20 / fVar22
                                    in_ST5 = (
                                        fVar20 * element_weights.get(ie + local_1c_lo)
                                        + fVar21 * element_weights.get(ie + iVar11))
                                    fVar22 = (
                                        (interp_ref_a.get(ie + local_1c_lo)
                                         - element_geometry.get(ie + local_1c_lo))
                                        / (fVar20 * interp_denominator.get(ie + local_1c_lo)
                                           + fVar21 * interp_denominator.get(ie + iVar11)))
                                    in_ST4 = (fVar22 * in_ST5
                                              + interp_carry_a.get(ie + local_1c_lo))
                                    in_ST2 = (
                                        fVar22
                                        * (fVar20 * interp_weight_alt.get(ie + local_1c_lo)
                                           + interp_weight_alt.get(ie + iVar11) * fVar21)
                                        + interp_carry_b.get(ie + local_1c_lo))
                                    iVar12 = ie + local_1c_lo
                                    in_ST3 = abs(in_ST2
                                                 - interp_prev_c.get(iVar12 - 0x131))
                                    fVar19 = (abs(in_ST4
                                                  - interp_prev_b.get(iVar12 - 0x131))
                                              + fVar19 + in_ST3)
                                    if local_34_lo != local_2c_lo:
                                        interp_carry_a.set(ie + iVar9, in_ST4)
                                        interp_carry_b.set(ie + iVar9, in_ST2)
                                        interp_carry_c.set(ie + (iVar11 + 1), in_ST4)
                                        interp_carry_d.set(ie + (iVar11 + 1), in_ST2)
                                    interp_prev_b.set(iVar12 - 0x131, in_ST4)
                                    interp_prev_c.set(iVar12 - 0x131, in_ST2)
                                    interp_out_b.set(ie + iVar11, in_ST4)
                                    interp_out_c.set(ie + iVar11, in_ST2)
                            # LAB_00415da7: innermost loop tail.
                            local_34_hi = local_34_hi + -1
                            local_34_lo = local_34_lo + 1
                            if not (0 < local_34_hi):
                                break
                    iVar9 = local_24_lo + -1
                    local_2c_hi = local_2c_hi + 1
                    local_24_lo = iVar9
                    if not (0 < iVar9):
                        break
            iVar16 = iVar16 + _STRIDE
            local_10 = local_10 + -1
            pi = local_1c_hi + 1
            if not (0 < local_10):
                break

    # -------------------- block 3: relaxation blend --------------------
    local_10 = group_count.value
    if local_14 == 0:
        local_1c_lo = _STRIDE
        local_1c_hi = 0                            # pi index into element_records
        iVar9 = 0                                  # element counter
        while True:
            iVar16 = element_records.get(local_1c_hi)
            if 0 < iVar16:
                iVar11 = element_records.get(local_1c_hi + 3)
                while True:
                    if 0 < iVar11:
                        b3 = local_1c_lo // 8 + iVar9
                        in_ST2 = one_constant.value - fVar18
                        iVar12 = iVar11
                        while True:
                            iVar9 = iVar9 + 1
                            b3 = b3 + 1
                            element_geometry.set(b3 + 1,
                                         float(fVar18 * element_geometry.get(b3 + 1)
                                               + in_ST2 * geometry_work_copy.get(b3 + 1)))
                            element_geometry.set(b3 + _fe(0x5468),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0x5468))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0x1c18))))
                            element_geometry.set(b3 + _fe(0xa8c8),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0xa8c8))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0x3838))))
                            element_geometry.set(b3 + _fe(0xfd28),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0xfd28))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0x5458))))
                            element_geometry.set(b3 + _fe(0x1c28),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0x1c28))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0x7078))))
                            element_geometry.set(b3 + _fe(0x7088),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0x7088))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0x8c98))))
                            element_geometry.set(b3 + _fe(0xc4e8),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0xc4e8))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0xa8b8))))
                            element_geometry.set(b3 + _fe(0x11948),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0x11948))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0xc4d8))))
                            element_geometry.set(b3 + _fe(0x3848),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0x3848))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0xe0f8))))
                            element_geometry.set(b3 + _fe(0x8ca8),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0x8ca8))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0xfd18))))
                            element_geometry.set(b3 + _fe(0xe108),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0xe108))
                                               + in_ST2 * geometry_work_copy.get(b3 + _fe(-0x11938))))
                            in_ST3 = in_ST2 * geometry_work_copy.get(b3 + _fe(-0x13558))
                            element_geometry.set(b3 + _fe(0x13568),
                                         float(fVar18 * element_geometry.get(b3 + _fe(0x13568))
                                               + in_ST3))
                            iVar12 = iVar12 + -1
                            if not (0 < iVar12):
                                break
                    iVar16 = iVar16 + -1
                    if not (0 < iVar16):
                        break
            local_1c_hi = local_1c_hi + 1
            local_1c_lo = local_1c_lo + _STRIDE
            local_10 = local_10 + -1
            if not (0 < local_10):
                break

    # -------------------- block 4: residual / update --------------------
    local_1c = _pair_double(zero_lo_dword.value, zero_hi_dword.value)  # 0.0
    update_scale_output.value = float(
        fVar19 / (pass_fill_total_a.value * pass_count_total.value))
    residual_accumulator.value = local_1c
    if local_14 == 0:
        n10 = 0                                    # local_10 element index
        n14 = 3                                    # local_14 dword index (0x2653838)
        # local_24 pair: lo = 0x2608048 (+8 per outer), hi = 0x960 (+0x960)
        l24_lo = 0x2608048
        l24_hi = _STRIDE
        lc = group_count.value
        while True:
            row_result_block.set(n10, local_1c)    # *local_10 = 0.0
            iVar16 = element_records.get(n14)
            iVar9 = element_records.get(n14 - 3)
            row_result_block.set(n10 + 3, local_1c)  # local_10[3] = 0.0
            iVar16 = iVar16 * 8 + l24_hi           # byte offset
            l2c_lo = 0
            l2c_hi = 0
            local_34_lo = 1
            local_34_hi = iVar9
            row_result_block.set(n10 - 3,
                                 interp_ref_a.get(iVar16 // 8)
                                 - element_geometry.get(iVar16 // 8))
            dVar8_lo = l24_lo
            dVar8_hi = l24_hi
            while True:  # while (local_24 = dVar8, 0 < iVar9)
                l24_lo = dVar8_lo
                l24_hi = dVar8_hi
                if not (0 < iVar9):
                    break
                l2c_lo = l2c_lo + element_records.get(n14)
                ie4 = l24_hi // 8
                idx4 = l2c_lo + ie4
                if local_34_lo == 1 and element_records.get(n14 + 0xf) == 1:
                    row_result_block.set(n10,
                                 (row_result_block.get(n10)
                                  + interp_out_b.get(idx4))
                                 - interp_carry_c.get(idx4))
                if local_34_lo == 1 and element_records.get(n14 + 0xf) == 1:
                    row_result_block.set(n10 + 3,
                                 (row_result_block.get(n10 + 3)
                                  + interp_out_c.get(idx4))
                                 - interp_carry_d.get(idx4))
                row_result_block.set(n10,
                             (row_result_block.get(n10)
                              + interp_out_a.get(idx4))
                             - interp_carry_a.get(idx4))
                local_38 = element_records.get(n14)
                row_result_block.set(n10 + 3,
                             (row_result_block.get(n10 + 3)
                              + interp_ref_c.get(idx4))
                             - interp_carry_b.get(idx4))
                if 0 < local_38:
                    ridx = l2c_hi + ie4            # per-element running index
                    while True:  # do (local_38 times)
                        fVar18 = geometry_state_block.get(ridx + _fe(-0x5458))
                        l2c_hi = l2c_hi + 1
                        in_ST2 = geometry_state_block.get(ridx + _fe(0x5468))
                        geometry_state_block.set(
                            ridx + _fe(0xfd28),
                            float((fVar18 + geometry_state_block.get(ridx + 1) + in_ST2
                                   + geometry_state_block.get(ridx + _fe(0xa8c8)))
                                  * quarter_constant.value))
                        fVar19 = geometry_state_block.get(ridx + _fe(-0x3838))
                        fVar20 = geometry_state_block.get(ridx + _fe(0x7088))
                        geometry_state_block.set(
                            ridx + _fe(0x11948),
                            float((fVar19 + geometry_state_block.get(ridx + _fe(0x1c28))
                                   + fVar20 + geometry_state_block.get(ridx + _fe(0xc4e8)))
                                  * quarter_constant.value))
                        in_ST3 = geometry_state_block.get(ridx + _fe(-0x1c18))
                        in_ST6 = geometry_state_block.get(ridx + _fe(0x8ca8))
                        geometry_state_block.set(
                            ridx + _fe(0x13568),
                            float((in_ST3 + geometry_state_block.get(ridx + _fe(0x3848))
                                   + in_ST6 + geometry_state_block.get(ridx + _fe(0xe108)))
                                  * quarter_constant.value))
                        _vec_a_x.value = float(
                            (((geometry_state_block.get(ridx + _fe(0xa8c8)) + in_ST2)
                              - geometry_state_block.get(ridx + 1)) - fVar18)
                            * geom_scale_constant.value)
                        _vec_a_y.value = float(
                            (((geometry_state_block.get(ridx + _fe(0xc4e8)) + fVar20)
                              - geometry_state_block.get(ridx + _fe(0x1c28))) - fVar19)
                            * geom_scale_constant.value)
                        _vec_a_z.value = float(
                            (((geometry_state_block.get(ridx + _fe(0xe108)) + in_ST6)
                              - geometry_state_block.get(ridx + _fe(0x3848))) - in_ST3)
                            * geom_scale_constant.value)
                        _vec_b_x.value = float(
                            (((fVar18 + in_ST2) - geometry_state_block.get(ridx + 1))
                             - geometry_state_block.get(ridx + _fe(0xa8c8)))
                            * geom_scale_constant.value)
                        _vec_b_y.value = float(
                            (((fVar19 + fVar20)
                              - geometry_state_block.get(ridx + _fe(0x1c28)))
                             - geometry_state_block.get(ridx + _fe(0xc4e8)))
                            * geom_scale_constant.value)
                        _vec_b_z.value = float(
                            (((in_ST3 + in_ST6)
                              - geometry_state_block.get(ridx + _fe(0x3848)))
                             - geometry_state_block.get(ridx + _fe(0xe108)))
                            * geom_scale_constant.value)
                        in_ST5 = fVar20 - fVar19
                        in_ST4 = in_ST2 - fVar18
                        # UNRESOLVED argument (see docstring): pseudo
                        # renders (in_ST2-fVar18)*in_ST4*C^2 + (fVar20-
                        # fVar19)*in_ST5; the listing forms three square
                        # terms whose register mapping is not unambiguous.
                        fVar18 = x87_sqrt(
                            (in_ST2 - fVar18) * in_ST4
                            * inv_beta_compressibility.value * inv_beta_compressibility.value
                            + (fVar20 - fVar19) * in_ST5)
                        # ASM-RESOLVED argument (0x4161bf-0x4161e7): three
                        # squares e30^2 + (e28^2 + e20^2*inv_beta_compressibility^2);
                        # pseudo drops e30^2.
                        fVar20 = x87_sqrt(
                            _vec_a_z.value * _vec_a_z.value
                            + (_vec_a_y.value * _vec_a_y.value
                               + _vec_a_x.value * _vec_a_x.value
                               * inv_beta_compressibility.value * inv_beta_compressibility.value))
                        cross_product_normal()
                        _vec_a_x.value = -(_cross_x.value
                                           / _cross_norm.value)
                        _vec_a_y.value = -(_cross_y.value
                                           / _cross_norm.value)
                        _vec_a_z.value = -(_cross_z.value
                                           / _cross_norm.value)
                        cross_product_normal()
                        # dVar8 = relaxation_factor_1 * ((quotient * b8 * fVar20)
                        #          / fVar18) + (one_constant - relaxation_factor_1) *
                        #          pdVar13[1]; denominator association per
                        # listing: ((e58*p1 + e50*p2) + e60*p3).
                        pd1 = element_weights.get(ridx + 1)
                        pd2 = element_weights.get(ridx + _fe(0x1c28))
                        pd3 = element_weights.get(ridx + _fe(-0x1c18))
                        dVar8 = (relaxation_factor_1.value * (
                            ((_cross_norm.value
                              * row_param_block.get((l24_lo - 0x2608048) // 8))
                             / ((_cross_y.value * pd1
                                 + _cross_x.value * pd2)
                                + _cross_z.value * pd3))
                            * beta_compressibility.value * fVar20) / fVar18) \
                            + (one_constant.value - relaxation_factor_1.value) \
                            * panel_flow_solution.get(ridx + 1)
                        fVar19 = panel_flow_solution.get(ridx + 1)
                        local_1c = abs(fVar19) + local_1c
                        residual_accumulator.value = (abs(dVar8 - panel_flow_solution.get(ridx + 1))
                                                      + residual_accumulator.value)
                        panel_flow_solution.set(ridx + 1, dVar8)
                        ridx = ridx + 1                    # pdVar13 += 1
                        if freestream_magnitude.value < eps4_constant.value:
                            # *pdVar13 AFTER the advance: same element that
                            # pdVar13[1] above addressed (native overwrites
                            # the slot just stored when the test passes).
                            panel_flow_solution.set(ridx,
                                        -((fVar20
                                           * row_param_block.get((l24_lo - 0x2608048) // 8 - 6))
                                          / fVar18))
                        local_38 = local_38 + -1
                        dVar8_lo = l24_lo
                        dVar8_hi = l24_hi
                        if not (0 < local_38):
                            break
                    # end per-element do
                l24_lo = dVar8_lo
                l24_hi = dVar8_hi
                iVar9 = local_34_hi + -1
                local_34_hi = iVar9
                local_34_lo = local_34_lo + 1
                dVar8_lo = l24_lo
                dVar8_hi = l24_hi
            # end while
            local_8 = element_records.get(n14 - 3)
            if element_records.get(n14 + 0xf) == 1:
                local_8 = element_records.get(n14 - 3) + 1
            local_2c = row_result_block.get(n10) / float(local_8)
            if element_records.get(n14 + 0xf) == 1:
                local_34 = 0.0
            else:
                local_34 = row_result_block.get(n10 + 3) / float(local_8)
            # ASM-RESOLVED argument (0x4164b9-0x4164d7): three squares
            # (local_2c^2 + local_10[-3]^2) + local_34^2; pseudo drops
            # local_34^2.
            fVar18 = x87_sqrt(
                (local_2c * local_2c + row_result_block.get(n10 - 3) * row_result_block.get(n10 - 3))
                + local_34 * local_34)
            row_result_block.set(n10 - 3,
                                 float(row_result_block.get(n10 - 3) / fVar18))
            n10 = n10 + 1
            n14 = n14 + 1
            row_result_block.set(n10 - 1, float(local_2c / fVar18))   # *local_10
            l24_hi = l24_hi + _STRIDE
            l24_lo = l24_lo + 8
            row_result_block.set(n10 + 2, float(local_34 / fVar18))   # local_10[3]
            lc = lc + -1
            if not (0 < lc):
                break

    # -------------------- tail --------------------
    if freestream_magnitude.value < eps4_constant.value:   # 0x4164e5+
        fVar20 = 0.0
        fVar18 = fVar20
    else:
        # UNRESOLVED: INIT is the verified-0.0 double (halves verified 0 in
        # FUN_004152ea.py), so the native divides by zero (yields +/-inf);
        # Python raises ZeroDivisionError with the placeholder. Kept literal.
        fVar20 = residual_accumulator.value / local_1c
    residual_accumulator.value = float(fVar20)
    panel_row_carry_build()                              # tail call
    return


# Native-name alias (registry keeps FUN_004157a7 canonical for address lookups).
FUN_004157a7 = panel_surface_update_pass
