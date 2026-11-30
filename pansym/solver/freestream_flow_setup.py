"""freestream_flow_setup (FUN_004127d8) — readable translation of Pansym98.exe code at 0x4127d8.

Native address range: 0x4127d8 .. 0x412b30 (exclusive end), 856 addresses,
27 basic blocks (Ghidra 12.2, body range 0x4127d8-0x412b30).
Native signature:  void FUN_004127d8(void)   [no arguments]
Frame:            standard EBP frame with pushes (see asm); locals
                  EBP-0x28 (dVar2 spill) and saved registers.
                  Epilogue via FUN_004165c0 tail call region.
Globals touched:   pass_fill_total_a / pass_fill_total_b (int32 totals @
                   0x26c5da4 / 0x26c5da8, written), group_count @ 0x26c5da0
                   (int32 outer count, read), flow_alpha_rad @ 0x2673540 /
                   flow_beta_rad @ 0x2673548 (doubles, FSINCOS inputs),
                   freestream_magnitude @ 0x2673508 (double multiplier),
                   freestream_dir_x/y/z @ 0x26734a8 / 0x26734b0 / 0x26734b8
                   (doubles written), network_unit_vector @ 0x2673460 (double
                   array, walked +1 per outer step), panel_flow_params @
                   0x2608000 (double array, walked +1; elements [0], [3],
                   [9], [12] touched), network_config_records @ 0x26538c8
                   (int32 array, walked +1; elements [-0x27], [-0x24], [-0x21]
                   read), network_scale_table @ 0x2608010 (double array,
                   element [*local_18] read), panel_lambda_fill @ 0xd81038
                   (double array, byte-offset walks), panel_mu_fill @ 0xd82fd0
                   (double array, byte-offset walks),
                   local_flow_scale @ 0x4b3368 / local_flow_term @ 0x4b3360
                   (double temporaries), flow_reference_length @ 0x2673500 /
                   beta_compressibility @ 0x26735b8 / mach_number @ 0x26735b0 /
                   inv_beta_compressibility @ 0x26735c0 / geom_scale_constant
                   @ 0x47a758 (doubles, read); constants _DAT_0047a6a8 (1.0 @
                   0x47a6a8, verified), _DAT_0047a6b0 (2.0 @ 0x47a6b0,
                   verified), _DAT_0047a730 (0.0 @ 0x47a730, verified).
Calls:             FUN_0044c058 (0x44c058) — x87-stack sole argument;
                   panel_row_carry_build (0x4165c0) — void(void).
Caller:            outer_iteration_driver 0x406104 (from index.json).

Translation notes:
- fcos/fsin of the pseudo are FSINCOS x87 instructions in the asm
  (FUN_004127d8.asm.txt lines 18, 29); modelled with math.cos/math.sin.
- The FUN_0044c058 argument is dVar2 = panel_flow_params[0] /
  flow_reference_length (FDIV [0x02673500] then FST [EBP-0x28] keeping
  ST0, asm lines 74-83) — passed explicitly.
- The k-loop counter iVar7 is reused as the second fill loop's element
  count (pseudo line 130: iVar7 = iVar5) before being restored from
  local_24 (line 152); the two roles are kept as separate Python names
  (iVar7_off, fill count iVar5) with the reuse noted.
- The two fill loops advance iVar3 / iVar4 (per-outer totals) INSIDE the
  loop bodies as printed (+= 4 in the unrolled arm, += 1 in the tail arm).
- The (float10) casts on the multi-term products mark x87 80-bit
  evaluation; modelled as binary64 (global note in docstring).


Moved from the flat ``port_sync/FUN_004127d8.py`` to
``pansym/solver/freestream_flow_setup.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004127d8.py``
is now a module-alias transition shim resolving to this
module object."""

import math

from pansym.native.crtmath import sqrt_wait_stub as x87_sqrt  # native 0x44c058
from pansym.solver.panel_row_carry_build import FUN_004165c0 as panel_row_carry_build  # native 0x4165c0
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global."""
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
    """One double slot; models an 8-byte global."""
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
    """Sparse int32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = float(v)


# Globals at their native addresses.
pass_fill_total_a = _SI32(0x26C5DA4)      # @ 0x26c5da4 total (arena-backed: shared 0x26c5d block)
pass_fill_total_b = _SI32(0x26C5DA8)      # @ 0x26c5da8 total (arena-backed: shared 0x26c5d block)
group_count = _SI32(0x26C5DA0)            # @ 0x26c5da0 outer count (arena-backed: shared 0x26c5d block)
flow_alpha_rad = _SF64(0x2673540)         # @ 0x2673540 (arena-backed: shared native cell)
flow_beta_rad = _SF64(0x2673548)          # @ 0x2673548 (arena-backed: shared native cell)
freestream_magnitude = _SF64(0x2673508)   # @ 0x2673508 (arena-backed: shared native cell)
freestream_dir_x = _SF64(0x26734A8)       # @ 0x26734a8 (arena-backed: shared native cell)
freestream_dir_y = _SF64(0x26734B0)       # @ 0x26734b0 (arena-backed: shared native cell)
freestream_dir_z = _SF64(0x26734B8)       # @ 0x26734b8 (arena-backed: shared native cell)
network_unit_vector = _SF64Arr(0x2673460)     # @ 0x2673460 (arena-backed: shared native array)
panel_flow_params = _SF64Arr(0x2608000)         # @ 0x2608000 (arena-backed: shared native array)
network_config_records = _SI32Arr(0x26538C8)  # @ 0x26538c8 (arena-backed: shared native array)
network_scale_table = _SF64Arr(0x2608010)     # @ 0x2608010 (elem i at +i*8) (arena-backed: shared native array)
panel_lambda_fill = _SF64Arr(0xD81038)         # @ 0xd81038 (arena-backed: shared native array)
panel_mu_fill = _SF64Arr(0xD82FD0)                 # @ 0xd82fd0 (arena-backed: shared native array)
local_flow_scale = _SF64(0x4B3368)       # @ 0x4b3368 (arena-backed: shared native cell)
local_flow_term = _SF64(0x4B3360)        # @ 0x4b3360 (arena-backed: shared native cell)
flow_reference_length = _SF64(0x2673500)  # @ 0x2673500 (arena-backed: shared native cell)
beta_compressibility = _SF64(0x26735B8)   # @ 0x26735b8 (arena-backed: shared native cell)
mach_number = _SF64(0x26735B0)            # @ 0x26735b0 (arena-backed: shared native cell)
inv_beta_compressibility = _SF64(0x26735C0)  # @ 0x26735c0 (arena-backed: shared native cell)
geom_scale_constant = _F64()    # @ 0x47a758

_ZERO = 0.0    # _DAT_0047a730 (verified)
_ONE = 1.0     # _DAT_0047a6a8 (verified)
_TWO = 2.0     # _DAT_0047a6b0 (verified)


def freestream_flow_setup() -> None:
    """Mirror of 0x4127d8..0x41062a-boundary region (void(void))."""
    # ---- 0x4127d8+: preamble ----
    pass_fill_total_a.value = 0
    local_c = group_count.value
    fVar12 = math.cos(flow_alpha_rad.value)   # FSINCOS
    fVar11 = math.sin(flow_alpha_rad.value)   # FSINCOS
    pass_fill_total_b.value = 0
    fVar12 = freestream_magnitude.value * fVar12
    fVar15 = math.cos(flow_beta_rad.value)
    fVar13 = math.sin(flow_beta_rad.value)
    freestream_dir_x.value = fVar12 * fVar15
    fVar14 = freestream_magnitude.value * fVar11
    freestream_dir_y.value = fVar14 * fVar15
    freestream_dir_z.value = freestream_magnitude.value * fVar13
    fVar16 = fVar15

    if 0 < group_count.value:
        local_10 = 0                  # idx into network_unit_vector
        local_14 = 0                  # idx into panel_flow_params
        local_18 = 0                  # idx into network_config_records
        local_1c = 0x980              # byte offset (+= 0x980 per outer)
        local_20 = 0x960              # byte offset (+= 0x960 per outer)
        while True:  # outer loop (0x412860+)
            network_unit_vector.set(local_10, _ONE)
            iVar8 = network_config_records.get(local_18)
            network_unit_vector.set(local_10 + 3, _ZERO)
            network_unit_vector.set(local_10 + 6, _ZERO)
            if iVar8 == 0:
                local_flow_scale.value = freestream_magnitude.value
            if 0 < network_config_records.get(local_18):
                local_flow_scale.value = network_scale_table.get(
                    network_config_records.get(local_18))
            dVar2 = panel_flow_params.get(local_14) / flow_reference_length.value
            # fVar15 = FUN_0044c058(dVar2) (asm lines 74-83: FDIV keeps ST0)
            fVar15 = x87_sqrt(dVar2)
            fVar14 = ((fVar15 - _ONE) * _TWO) / (fVar15 + _ONE)
            panel_flow_params.set(local_14 + 0xc, fVar14)
            fVar16 = panel_flow_params.get(local_14 + 3)
            fVar11 = (local_flow_scale.value - fVar15 * fVar16) \
                * beta_compressibility.value
            if mach_number.value == _ZERO:
                local_flow_term.value = -(
                    fVar14 * geom_scale_constant.value
                    * (freestream_magnitude.value + fVar15 * fVar16))
            if _ZERO < mach_number.value:
                local_flow_term.value = (mach_number.value
                                         * mach_number.value
                                         * inv_beta_compressibility.value
                                         * (freestream_magnitude.value - fVar16))
            iVar8 = network_config_records.get(local_18 - 0x27)
            iVar3 = 0
            iVar4 = 0
            fVar15 = dVar2 * fVar16 * fVar16
            panel_flow_params.set(
                local_14 + 9,
                (local_flow_scale.value * local_flow_scale.value - fVar15)
                * geom_scale_constant.value)
            if 0 < iVar8:
                iVar1 = network_config_records.get(local_18 - 0x24)
                iVar5 = _i32(network_config_records.get(local_18 - 0x21) - 1)
                iVar7_off = local_1c
                while True:  # k loop (0x4129b1+)
                    local_24 = _i32(iVar7_off + 0x40)
                    if 0 < iVar1:
                        # fill iVar1 copies of fVar11 into the
                        # panel_lambda_fill region at elem
                        # (0xd81038 + iVar3*8 + local_20)/8, written at +1
                        # element past the walked pointer
                        base = (0xd81038 + iVar3 * 8 + local_20) // 8
                        iVar9 = iVar1
                        while 3 < iVar9:
                            iVar3 = _i32(iVar3 + 4)
                            panel_lambda_fill.set(base + 1, fVar11)
                            panel_lambda_fill.set(base + 2, fVar11)
                            panel_lambda_fill.set(base + 3, fVar11)
                            panel_lambda_fill.set(base + 4, fVar11)
                            base += 4
                            iVar9 = _i32(iVar9 - 4)
                        while 0 < iVar9:
                            iVar3 = _i32(iVar3 + 1)
                            panel_lambda_fill.set(base + 1, fVar11)
                            base += 1
                            iVar9 = _i32(iVar9 - 1)
                    if 0 < iVar5:
                        # fill iVar5 copies of local_flow_term into the
                        # panel_mu_fill region at elem (iVar7_off)/8
                        r_idx = (0xd82fd0 + iVar7_off) // 8
                        iVar7 = iVar5            # counter reuse (see note)
                        while 3 < iVar7:
                            iVar4 = _i32(iVar4 + 4)
                            panel_mu_fill.set(r_idx, local_flow_term.value)
                            panel_mu_fill.set(r_idx + 1, local_flow_term.value)
                            panel_mu_fill.set(r_idx + 2, local_flow_term.value)
                            panel_mu_fill.set(r_idx + 3, local_flow_term.value)
                            r_idx += 4
                            iVar7 = _i32(iVar7 - 4)
                        while 0 < iVar7:
                            iVar4 = _i32(iVar4 + 1)
                            panel_mu_fill.set(r_idx, local_flow_term.value)
                            r_idx += 1
                            iVar7 = _i32(iVar7 - 1)
                    iVar8 = _i32(iVar8 - 1)
                    iVar7_off = local_24
                    if not (0 < iVar8):
                        break
            pass_fill_total_a.value = _i32(iVar3 + pass_fill_total_a.value)
            pass_fill_total_b.value = _i32(iVar4 + pass_fill_total_b.value)
            local_10 = _i32(local_10 + 1)
            local_14 = _i32(local_14 + 1)
            local_18 = _i32(local_18 + 1)
            local_1c = _i32(local_1c + 0x980)
            local_20 = _i32(local_20 + 0x960)
            local_c = _i32(local_c - 1)
            if not (0 < local_c):
                break

    # ---- 0x412ac1+: tail ----
    panel_row_carry_build()
    return


# Native-name alias (registry keeps FUN_004127d8 canonical for address lookups).
FUN_004127d8 = freestream_flow_setup
