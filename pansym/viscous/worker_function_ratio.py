"""worker_function_ratio (FUN_00420e49) — callback leaf computing a ratio of
two math-worker evaluations.

Native address range: 0x420e49 .. 0x420f04 (exclusive end), 187 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_00420e49(undefined4 param_1)
                   [stdcall, RET 0x4 — callee cleans 1 stack arg; float10
                   result returned in x87 ST0]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x8 (fVar1 @ EBP-0x4)
Globals touched:   DAT_00678d30 / DAT_00d89560 (arrays passed by address),
                   DAT_00d88ee0 (int32 cell), DAT_0048bbc0 (float32 cell),
                   DAT_00d8cb80 (float32), DAT_0047a554/0x47a4b8/0x47a530/
                   0x47a52c (float32 constants), DAT_00678860 (float32)
Calls:             FUN_00421876 (0x421876, table helper; pending export),
                   FUN_004504ff (0x4504ff, math WAIT stub; polished)
Caller:            - (address taken as a callback / exported reference)

Translation notes:
- DISCREPANCY class (assembly used): the pseudo's `ffree(<expr>)` lines
  are not the FUN_004504ff arguments. Per the listing:
    * the quotient (cb80*0x47a554 - 0x47a530)/(cb80*0x47a4b8 - 0x47a4b8)
      is computed, kept via FSTP ST2 and later FFREE'd — DISCARDED (kept
      as a named expression with a discard comment below);
    * the same for (0x678860 - 0x47a530) (FSTP ST2; FFREE ST2).
  The real FUN_004504ff arguments (built immediately before each CALL,
  asm 0x420e88-0x420e99 and 0x420eb1-0x420eba) are:
    arg1 = ((DAT_00d8cb80 - DAT_0047a530) * DAT_0047a52c)
           * DAT_0048bbc0^2 + DAT_0047a530
    arg2 = DAT_0048bbc0
  and the result is fVar2 / fVar1 (FDIV [EBP-0x4]).
- The identity of the math operation FUN_004504ff dispatches here is
  UNRESOLVED (the worker op-code is set by the caller of this callback;
  see math_wait_stub_op24).
- x87 float10 (80-bit) modelled as Python float (binary64); ROUNDING note.


Moved from the flat ``port_sync/FUN_00420e49.py`` to
``pansym/viscous/worker_function_ratio.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00420e49.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

try:
    from pansym.viscous.sorted_table_lookup_interpolate import FUN_00421876  # native 0x421876 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00421876(*args):
        raise NotImplementedError("FUN_00421876 (0x421876) is a pending export")
from pansym.native.math_wait_stub_op24 import math_wait_stub_op24  # native 0x4504ff
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x: float) -> float:
    """Round a Python float to binary32 (models FLD float / FSTP float)."""
    return struct.unpack('<f', struct.pack('<f', x))[0]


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


class _F32Arr:
    """Sparse float32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells: dict[int, float] = {}

    def get(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = _f32(v)


# Globals at their native addresses.
element_work_count = _SI32(0xD88EE0)      # @ 0xd88ee0 (registry: element_work_count) (arena-backed: shared native cell)
lookup_output_value = _F32()     # @ 0x48bbc0 (out cell of FUN_00421876)
flow_state_scalar = _F32()       # @ 0xd8cb80 (FLD float ptr sites in this fn)
ratio_numerator_scale = _F32()   # @ 0x47a554
magnitude_scale = _F32()         # @ 0x47a4b8 (registry: magnitude_scale)
fill_constant = _F32(0.0)        # @ 0x47a530 (registry: fill_constant)
round_divisor = _F32()           # @ 0x47a52c (registry: round_divisor)
state_offset_value = _F32()      # @ 0x678860
lookup_table_x = _SF32Arr(0x678D30)   # @ 0x678d30 (arena-backed: shared native array)
lookup_table_y = _SF32Arr(0xD89560)   # @ 0xd89560 (arena-backed: shared native array)


def worker_function_ratio(callback_context) -> float:
    """Mirror of 0x420e49..0x420f03.

    callback_context: opaque (native `undefined4`; passed through to
                      FUN_00421876).
    Returns: float (native float10 in ST0).
    """
    # 0x420e55-0x420e6f: FUN_00421876(&0x678d30, &0xd89560, &0xd88ee0,
    #                                param_1, &0x48bbc0)
    FUN_00421876(lookup_table_x, lookup_table_y, element_work_count,
                 callback_context, lookup_output_value)
    # 0x420e70-0x420e87: quotient computed and kept (FSTP ST2), later
    #                    FFREE'd — DISCARDED in the native code:
    _discarded_q = (
        (flow_state_scalar.value * ratio_numerator_scale.value
         - fill_constant.value)
        / (flow_state_scalar.value * magnitude_scale.value
           - magnitude_scale.value))
    # 0x420e88-0x420e99: FUN_004504ff arg built on ST0:
    #   ((cb80 - 0x47a530) * 0x47a52c) * bbc0^2 + 0x47a530
    _arg1 = (
        ((flow_state_scalar.value - fill_constant.value)
         * round_divisor.value)
        * (lookup_output_value.value * lookup_output_value.value)
        + fill_constant.value)
    fVar1 = math_wait_stub_op24(_arg1)
    # 0x420e9e-0x420ea6: (0x678860 - 0x47a530) kept (FSTP ST2) and
    #                    FFREE'd — DISCARDED:
    _discarded_d = _f32(state_offset_value.value - fill_constant.value)
    # 0x420eab-0x420eba: FUN_004504ff arg = DAT_0048bbc0
    fVar2 = math_wait_stub_op24(lookup_output_value.value)
    # 0x420ebf: FDIV float [EBP-0x4]  (fVar2 / fVar1)
    return fVar2 / fVar1


# Back-compat alias: polished callers import the legacy FUN_ name.
FUN_00420e49 = worker_function_ratio
