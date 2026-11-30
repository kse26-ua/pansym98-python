"""wake_line_extension_builder (FUN_0043f39f) — readable translation of
Pansym98.exe code at 0x43f39f.

Native address range: 0x43f39f .. 0x43f58f (exclusive end), 496 addresses,
16 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0043f39f(undefined8 *param_1,
                   undefined8 *param_2, undefined8 *param_3, int *param_4)
                   [cdecl, RET 0x10]
Callers:           0x427bc1.
Callees:           sin_wait_stub (0x44c022, polished — x87 ST0-arg
                   helper).

Semantics (registry note @ 0x43f39f):
  Fixed-wake line builder.  Rotates an extension direction through the
  flow angle ((angle/57.3 + addend) via FSINCOS — the original flow-angle
  conversion degrees / 57.29999923706055 is used instead of np.deg2rad)
  and marches the wake x/y/z tables forward from the seed point
  (param_1/2/3) with a growing step (x0.25 below 5 points).  Modes
  (param_4[0]) 4 and 5 give the z-step an initial +-sin(_DAT_00676818)
  bias via the sin WAIT stub; the far-extension length is
  _DAT_026c5d48 * 0x47ac28 (default extension 10; the fixed-wake builder
  at the caller passes a 100-length far extension, which does not alter
  this function's own default).

Constants:         double@0x47ab50 = 0.0, float@0x47abe8 = 57.3f
                   (180/pi, prior bank), float@0x47ab58 = 0.25 (prior
                   bank), float@0x47ac28 = UNRESOLVED runtime value.
Translation notes (preserved verbatim from the raw translation):
- Prologue angle: FLD [0x255fcf0]; FDIV [0x47abe8] (ST0 = ST0/operand —
  FDIV, not FDIVR); FADD [0x2673540]; FSINCOS (cos = ST0, sin = ST1 per
  the verified idiom); Ghidra's dVar1 = cos, dVar2 = sin.
- UNRESOLVED: the FSINCOS result slots are shuffled through
  FSTP ST4 / FST ST2 / FSTP ST4 / FLD ST2 / FSTP [EBP-0x10] /
  FLD ST3 / FSTP [EBP-0x18]; a precise static trace of the leftover-slot
  contents is not reliable (the second slot load reads ST3, whose content
  depends on caller x87 residue).  Translated per Ghidra semantics
  (dVar1 = cos -> x-multiplier, dVar2 = sin -> y-multiplier), matching
  the rotation structure of FUN_0042aa02.
- iVar4 == 4/5 branches: native FLD [0x676818] before CALL FUN_0044c022
  (verified) — ST0 argument = _DAT_00676818; iVar4==4 then FCHS.
  fVar8 = -c022(_DAT_00676818) / +c022(_DAT_00676818).
  Otherwise fVar8 stays 0.0 (FLD [0x47ab50]; FSTP ST1 idiom).
- Loop-skip gate verified against asm: XOR EAX; CMP [EBP-4],0; SETNZ AL;
  AND EAX,EBX (EBX = iVar4 != 4 from the prologue SETNZ); AND EAX,[EBP-8]
  ([EBP-8] = iVar4 != 5); JZ LAB — the while loop body runs iff
  iVar4 != 0 && iVar4 != 4 && iVar4 != 5 (and the outer iVar4 != 1).
- `*(double *)(&DAT_00675538 + iVar5 * 2)` = element iVar5 - 1 of the
  x-table at 0x675540 (the dword at 0x675538 sits immediately before it);
  likewise 0x675858 / 0x675b78 are the y/z previous-element tables.
- In-loop z store: FLD ST1; FMUL ST1 (fVar7 * fVar8 where fVar8 occupies
  ST1); the `if (1 < iVar5) fVar8 = 0.0` zeroing is the JLE skip in asm.
- The trailing iVar5+1 store block (0x43f4ef) uses
  fVar7 = 0x26c5d48 * 0x47ac28 and writes element iVar5 (== final count
  stored to 0x675538).
- ffree tail (in_ST5/fVar6/fVar9/fVar7/fVar8) — dead x87 bookkeeping.
- float10 modelled as binary64.


Moved from the flat ``port_sync/FUN_0043f39f.py`` to
``pansym/solver/wake_line_extension_builder.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043f39f.py``
is now a module-alias transition shim resolving to this
module object."""

import math
from typing import List
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.native.crtmath import sin_wait_stub as _sin_stub
    from pansym.native.crtmath import FUN_0044c022  # legacy alias of the same
except ImportError:
    def FUN_0044c022(*args):
        raise NotImplementedError("FUN_0044c022 (0x44c022) pending export")


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F64:
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell convention
    # read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float):
        self.cells[_i32(idx)] = float(v)


C_ZERO = 0.0                 # double @ 0x47ab50
C_57_3 = 57.29999923706055   # float  @ 0x47abe8 (180/pi)
C_0_25 = 0.25                # float  @ 0x47ab58
C_47AC28 = _F64(10.0)        # float  @ 0x47ac28 (verified from PE image
                             # bytes 00 00 00 00 00 00 24 40 = 10.0;
                             # iteration-20 frida: native runtime value 10;
                             # the wake far-extension step = 0x26c5d48 * 10)

# ------------------------------------------------------------- globals
angle_numerator = _SF64(0x255FCF0)     # @ 0x255fcf0 (arena-backed: shared native cell)
step_offset = _SF64(0x255FCE0)         # @ 0x255fce0 (arena-backed: shared native cell)
x_threshold = _SF64(0x255FCE8)         # @ 0x255fce8 (loop-exit x compare) (arena-backed: shared native cell)
angle_addend = _SF64(0x2673540)        # @ 0x2673540 (arena-backed: shared native cell)
far_extension_scale = _SF64(0x26C5D48)  # @ 0x26c5d48 (final scale source) (arena-backed: shared 0x26c5d block)
sin_bias_source = _SF64(0x676818)     # @ 0x676818 (c022 ST0 argument) (arena-backed: shared native cell)
bias_mode_4_aux = _SF64(0x676800)     # @ 0x676800 (arena-backed: shared native cell)
bias_mode_5_aux = _SF64(0x676808)     # @ 0x676808 (arena-backed: shared native cell)
bias_mode_5_aux2 = _SF64(0x676810)    # @ 0x676810 (arena-backed: shared native cell)

wake_x = _SF64Arr(0x675540)   # @ 0x675540 (x table; the dword slot at (arena-backed: shared native array)
                             # 0x675538 holding the final count is the
                             # count_cell below; element iVar5-1 view)
wake_y = _SF64Arr(0x675860)   # @ 0x675860 (arena-backed: shared native array)
wake_z = _SF64Arr(0x675B80)   # @ 0x675b80 (arena-backed: shared native array)
ext_x = _SF64Arr(0x675E98)     # @ 0x675e98 (extended x table) (arena-backed: shared native array)
ext_y = _SF64Arr(0x6761B8)     # @ 0x6761b8 (arena-backed: shared native array)
ext_z = _SF64Arr(0x6764D8)     # @ 0x6764d8 (arena-backed: shared native array)
prev_x = _SF64Arr(0x675858)   # @ 0x675858 (x previous-element table) (arena-backed: shared native array)
prev_z = _SF64Arr(0x675B78)   # @ 0x675b78 (z previous-element table) (arena-backed: shared native array)
prev_y = _SF64Arr(0x675858)   # @ 0x675858 family (y previous table) (arena-backed: shared native array)
count_cell = _SI32Arr(0x675538)  # @ 0x675538 (dword slot written with (arena-backed: shared native array)
                                    # the final count; native 0x43f540 is
                                    # MOV dword ptr [0x675538], EDX — a
                                    # DWORD store, not a double)
seed_copy_x = _SF64(0x675EA0)         # @ 0x675ea0 (arena-backed: shared native cell)
seed_copy_y = _SF64(0x6761C0)         # @ 0x6761c0 (arena-backed: shared native cell)
seed_copy_z = _SF64(0x6764E0)         # @ 0x6764e0 (arena-backed: shared native cell)


def wake_line_extension_builder(param_1: List[float], param_2: List[float],
                                param_3: List[float],
                                param_4: List[int]) -> None:
    """Native 0x43f39f..0x43f58e.  See module docstring for semantics."""
    mode = param_4[0]                     # MOV EBX,[EAX]
    # FLD [0x255fcf0]; FDIV [0x47abe8]; FADD [0x2673540]; FSINCOS.
    flow_angle = angle_numerator.value / C_57_3 + angle_addend.value
    cos_a = math.cos(flow_angle)          # FSINCOS: cos = ST0
    sin_a = math.sin(flow_angle)          #                sin = ST1
    dir_x = float(cos_a)                  # dVar1
    dir_y = float(sin_a)                  # dVar2
    z_bias = C_ZERO                       # FLD [0x47ab50]; FSTP ST1
    if mode == 4:
        # native FLD [0x676818] -> ST0 arg to the sin stub; FCHS after.
        z_bias = -_sin_stub(sin_bias_source.value)
    if mode == 5:
        z_bias = _sin_stub(sin_bias_source.value)
    i = 0
    # native params are double* (undefined8*): callers hand either a
    # one-element list cell or an arena-backed _F64 double cell.
    wake_x[0] = param_1[0] if isinstance(param_1, list) else param_1.value
    wake_y[0] = param_2[0] if isinstance(param_2, list) else param_2.value
    wake_z[0] = param_3[0] if isinstance(param_3, list) else param_3.value
    if mode != 1:
        # The goto LAB_0043f48e jumps INTO the loop body: for mode in
        # {0,4,5} the first-pass stores are skipped but the LAB body runs
        # (the loop-top stores run from the second iteration on).
        first = True
        if not (mode == 0 or mode == 4 or mode == 5):
            i = 1
            seed_copy_x.value = bias_mode_4_aux.value
            seed_copy_y.value = bias_mode_5_aux.value
            seed_copy_z.value = bias_mode_5_aux2.value
            first = False
        while True:
            if not first:
                dVar3 = ext_x[i]
                wake_x[i] = dVar3
                wake_y[i] = ext_y[i]
                wake_z[i] = ext_z[i]
                if x_threshold.value < dVar3:
                    break
            first = False
            # ---- LAB_0043f48e ----
            step = step_offset.value        # fVar7
            i = i + 1
            if i < 5:
                step = step_offset.value * C_0_25
            if 1 < i:
                z_bias = C_ZERO
            ext_x[i] = step * dir_x + wake_x[i - 1]
            ext_y[i] = step * dir_y + prev_y[i]
            ext_z[i] = step * z_bias + prev_z[i]
    # ---- trailing store block (LAB_0043f4ef / 0x43f533) --------------
    i = i + 1
    step = far_extension_scale.value * C_47AC28.value
    count_cell[0] = i                     # dword store (modeled as cell 0)
    ext_x[i] = step * dir_x + wake_x[i - 1]
    ext_y[i] = step * dir_y + prev_y[i]
    ext_z[i] = z_bias * step + prev_z[i]
    # ffree(in_ST5); ffree(fVar6); ffree(fVar9); ffree(fVar7);
    # ffree(fVar8) — dead x87 tail.
    return


FUN_0043f39f = wake_line_extension_builder  # legacy alias
