"""rotate_assembled_records (FUN_00433e96) — readable translation of
Pansym98.exe code at 0x433e96.

Native address range: 0x433e96 .. 0x4342c8 (exclusive end), 1074 addresses,
25 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00433e96()  [unknown]
Callers:           0x42f99e, 0x42b357, 0x432360.
Callees:           read_list_item (0x449050, forrtl READ entry, pending —
                   this stream idx 125); read_list_value (0x4495b0,
                   pending — this stream idx 126).
Constants:         double@0x47ab10 = 1e-5 (clamp threshold),
                   double@0x47ab50 = 0.0 (clamp replacement; hi dword at
                   0x47ab54), double@0x47abe8 = 57.29999923706055
                   (180/pi as float32-widened — degrees per radian).
Globals:           rotation parameter block 0x1dc3240..0x1dc3280
                   (offset.x/y/z, pivot, center.y/z, angle a1/a2/a3);
                   angle inputs in degrees at 0x6027e8/0x6027e0/0x6027d8;
                   record array at 0x24ea9e0 (this module models 2400
                   elements, 3 fields at strides 0/0x960/0x12c0).

Translation notes (carried from the raw):
- The six clamps (native FABS; FCOMP 1e-5; AND AH,0x5; JNP) jump to
  out-of-line clamp blocks at 0x43423e..0x4342b7 that store the double at
  0x47ab50 (= 0.0); JNP is taken iff |x| < 1e-5 (ordered), so the clamp
  fires iff |x| < 1e-5 — Ghidra's `<` rendering is CORRECT (the JNP
  targets are the clamp blocks themselves, verified against the listing).
- FSINCOS: cos ends in ST0, sin in ST1 (iteration-6 convention); the
  fVar1/fVar9 = fcos/fsin rendering is used, with the
  FSINCOS/FINCSTP/FSTP ST2 stack juggling noted as the native sequence.
- The three globals 0x1dc3240/0x1dc3248/0x1dc3250 are written as dword
  pairs (CONCAT44(_DAT_01dc3244,_DAT_01dc3240) etc. form the doubles);
  modelled as single _F64 cells with the pair identity noted.
- The main loop evaluates entirely in 80-bit x87 registers in the native
  (FMUL double ptr / FADD / FSUB chain per the listing 0x4341bb-0x43424f);
  Python uses binary64 — rounding differences possible (marked).
- Loop field offsets verified: the listing advances EAX by 8 mid-body,
  so printed displacements 0x4af8/0x95f8 are +8 relative to the record
  base (= elements 0x960 / 0x12c0, matching Ghidra's pdVar4[...]).
- The 0x1dc32xx cells use the registry rotation_* names (canonical block
  owned by three_axis_point_rotation / FUN_0042b357); this module models
  them as plain _F64 cells per its raw, and FUN_0042b357 injects values
  via `module.rotation_*` attributes before calling.
- The record array is looked up through the LEGACY module attribute
  F24EA9E0 (see scale_assembled_records).
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_00433e96.py`` to
``pansym/geometry/rotate_assembled_records.py`` (deep-refactor step 21,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00433e96.py``
is now a module-alias transition shim resolving to this
module object."""

import math
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050  # native 0x449050 (pending, this slice)
except ImportError:
    def FUN_00449050(*args):
        raise NotImplementedError(
            "FUN_00449050 (0x449050) is a pending export")
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0  # native 0x4495b0 (pending, this slice)
except ImportError:
    def FUN_004495b0(*args):
        raise NotImplementedError(
            "FUN_004495b0 (0x4495b0) is a pending export")


class _F64:
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        self.cells[idx] = float(v)


C_CLAMP_EPSILON = 1e-5                    # double at 0x47ab10
C_CLAMP_ZERO = 0.0                        # double at 0x47ab50 (hi 0x47ab54)
C_RAD2DEG = 57.29999923706055             # double at 0x47abe8 (180/pi as float)

# Rotation parameter block at 0x1dc3240..0x1dc3280 (dword-pair globals in
# the native; modelled as single _F64 cells — registry rotation_* names).
rotation_offset_x = _SF64(0x1DC3240)    # @ 0x1dc3240 (offset.x; pair lo/hi 0x1dc3240/44) (arena-backed: shared native cell)
rotation_offset_y = _SF64(0x1DC3248)    # @ 0x1dc3248 (offset.y) (arena-backed: shared native cell)
rotation_offset_z = _SF64(0x1DC3250)    # @ 0x1dc3250 (offset.z) (arena-backed: shared native cell)
rotation_pivot = _SF64(0x1DC3258)       # @ 0x1dc3258 (pivot x) (arena-backed: shared native cell)
rotation_center_y = _SF64(0x1DC3260)    # @ 0x1dc3260 (center y) (arena-backed: shared native cell)
rotation_center_z = _SF64(0x1DC3268)    # @ 0x1dc3268 (center z) (arena-backed: shared native cell)
rotation_angle_a1 = _SF64(0x1DC3270)    # @ 0x1dc3270 (angle a1 quotient, radians) (arena-backed: shared native cell)
rotation_angle_a2 = _SF64(0x1DC3278)    # @ 0x1dc3278 (angle a2 quotient, radians) (arena-backed: shared native cell)
rotation_angle_a3 = _SF64(0x1DC3280)    # @ 0x1dc3280 (angle a3 quotient, radians) (arena-backed: shared native cell)

rotation_angle_deg_x = _SF64(0x6027E8)    # @ 0x6027e8 (angle.x, degrees) (arena-backed: shared native cell)
rotation_angle_deg_y = _SF64(0x6027E0)    # @ 0x6027e0 (angle.y, degrees) (arena-backed: shared native cell)
rotation_angle_deg_z = _SF64(0x6027D8)    # @ 0x6027d8 (angle.z, degrees) (arena-backed: shared native cell)

assembled_records = _SF64Arr(0x24EA9E0)   # @ 0x24ea9e0 (record base) (arena-backed: shared native array)

# LEGACY attribute name, kept deliberately (see scale_assembled_records):
# FUN_0042b357 / FUN_0042f99e inject the shared record array via
# `module.F24EA9E0 = <array>` before calling.
F24EA9E0 = assembled_records

# Format-descriptor globals: address-only opaque cells (raw addresses are
# passed straight to the forrtl READ runtime, as in FUN_00432360).
#   0x47ab60 / 0x47abf8 / 0x47abf0: format descriptors
#   0x483178 / 0x483164: iolist records


def rotate_assembled_records() -> None:
    """Rotate every assembled record about the 0x1dc3240 pivot/center/angle
    block (native 0x433e96..0x4342c8).

    Reads the 7 rotation-parameter doubles + 3 angle-degree scalars from
    the forrtl runtime, clamps near-zero inputs to 0.0, converts the angles
    to radians and applies the three-axis rotation in place."""
    # 0x433ea9-0x433ecb: read_list_item(local_24, 0x21, 0x784ff00,
    #                                 &fmt_47ab60, 0, &iolist_483178)
    local_24 = [0]
    FUN_00449050(local_24, 0x21, 0x784FF00, 0x47AB60, 0, 0x483178)
    # 0x433edd-0x434005: read 7 doubles + 3 scalars via read_list_value.
    local_2c = [0x1DC3240]
    FUN_00449050(local_24, 0x21, 0x784FF00, 0x47ABF8, local_2c,
                 0x483164)
    local_2c[0] = 0x1DC3248
    FUN_004495b0(local_24, 0x47ABF8, local_2c)
    local_2c[0] = 0x1DC3250
    FUN_004495b0(local_24, 0x47ABF8, local_2c)
    local_2c[0] = 0x1DC3258
    FUN_004495b0(local_24, 0x47ABF8, local_2c)
    local_2c[0] = 0x1DC3260
    FUN_004495b0(local_24, 0x47ABF8, local_2c)
    local_2c[0] = 0x1DC3268
    FUN_004495b0(local_24, 0x47ABF8, local_2c)
    local_2c[0] = 0x6027E8
    FUN_004495b0(local_24, 0x47ABF8, local_2c)
    local_2c[0] = 0x6027E0
    FUN_004495b0(local_24, 0x47ABF8, local_2c)
    local_2c[0] = 0x6027D8
    FUN_004495b0(local_24, 0x47ABF0, local_2c)
    center_z = rotation_center_z.value     # fVar6 (pivot z)
    center_y = rotation_center_y.value     # fVar7 (pivot y)
    pivot_x = rotation_pivot.value         # fVar8 (pivot x)
    # 0x43403e-0x4340e8: six clamps to 0.0 iff |value| < 1e-5 (JNP idiom,
    # clamp blocks at 0x43423e..0x4342b7 store the double at 0x47ab50).
    if abs(rotation_offset_x.value) < C_CLAMP_EPSILON:
        rotation_offset_x.value = C_CLAMP_ZERO
    if abs(rotation_offset_y.value) < C_CLAMP_EPSILON:
        rotation_offset_y.value = C_CLAMP_ZERO
    if abs(rotation_offset_z.value) < C_CLAMP_EPSILON:
        rotation_offset_z.value = C_CLAMP_ZERO
    if abs(rotation_angle_deg_x.value) < C_CLAMP_EPSILON:
        rotation_angle_deg_x.value = C_CLAMP_ZERO
    if abs(rotation_angle_deg_y.value) < C_CLAMP_EPSILON:
        rotation_angle_deg_y.value = C_CLAMP_ZERO
    if abs(rotation_angle_deg_z.value) < C_CLAMP_EPSILON:
        rotation_angle_deg_z.value = C_CLAMP_ZERO
    # 0x4340f7-0x434164: angle quotients (degrees -> radians via /57.3)
    # and FSINCOS triples (cos in ST0, sin in ST1).
    remaining = 0x960
    rotation_angle_a1.value = rotation_angle_deg_x.value / C_RAD2DEG
    rotation_angle_a2.value = rotation_angle_deg_y.value / C_RAD2DEG
    rotation_angle_a3.value = rotation_angle_deg_z.value / C_RAD2DEG
    cos_a1 = math.cos(rotation_angle_a1.value)    # FSINCOS (native 0x43413a)
    sin_a1 = math.sin(rotation_angle_a1.value)
    cos_a2 = math.cos(rotation_angle_a2.value)
    sin_a2 = math.sin(rotation_angle_a2.value)
    cos_a3 = math.cos(rotation_angle_a3.value)
    sin_a3 = math.sin(rotation_angle_a3.value)
    records = F24EA9E0       # legacy global; callers may inject a replacement
    element = 0              # element index into the record array
    while True:  # do { ... } while (0 < remaining)   (0x43416f loop body)
        remaining = remaining + -1
        # All of the below is evaluated in 80-bit x87 registers natively.
        point_x = rotation_offset_x.value + records[element]
        point_y = rotation_offset_y.value + records[element + 0x960]
        point_z = rotation_offset_z.value + records[element + 0x12c0]
        rot1_y = (point_z - center_z) * sin_a1 + center_y + \
                 (point_y - center_y) * cos_a1
        rot1_z = ((point_z - center_z) * cos_a1 + center_z) - \
                 (point_y - center_y) * sin_a1
        rot2_x_term = (point_x - pivot_x) * sin_a2
        records[element + 0x12c0] = \
            ((rot1_z - center_z) * cos_a2 + center_z) - rot2_x_term
        point_x = (rot1_z - center_z) * sin_a2 + pivot_x + \
                  (point_x - pivot_x) * cos_a2
        rot3_y_term = (rot1_y - center_y) * sin_a3
        records[element] = \
            ((point_x - pivot_x) * cos_a3 + pivot_x) - rot3_y_term
        rot3_y_cos = (rot1_y - center_y) * cos_a3
        records[element + 0x960] = \
            (point_x - pivot_x) * sin_a3 + center_y + rot3_y_cos
        element = element + 1
        if not (0 < remaining):
            break
    # trailing FFREE ST6..ST0: FPU housekeeping only
    return


FUN_00433e96 = rotate_assembled_records  # legacy alias used by FUN_0042b357,
                                           # FUN_0042f99e and FUN_00432360
