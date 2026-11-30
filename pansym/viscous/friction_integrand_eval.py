"""friction_integrand_eval (FUN_00420b41) — readable translation of Pansym98.exe
code at 0x420b41.

Native address range: 0x420b41 .. 0x420b8b (exclusive end), 74 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  float10 friction_integrand_eval(undefined4 param_1)
                   [stdcall, RET 0x4 — callee cleans 1 stack arg; float10
                   result returned in x87 ST0]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x8 (local_8 @ EBP-0x4)
Globals touched (native address in comment):
  int32 scalars:
    scan_cell_0 @ 0xd88ee4      per-group scan cell 0; +1 is the element
                                count handed to the elementwise worker
  float32 scalars:
    fill_constant @ 0x47a530       the 0.0 constant (known-semantics pivot)
    integrand_eval_result @ 0x48d1a4
                                out cell of the elementwise worker (native
                                &0x48d1a4 is its param_5)
  float32 arrays (index 0 = native base):
    worker_scratch_a @ 0xd89880 elementwise-worker operand table A
    worker_scratch_b @ 0xd896f0 elementwise-worker operand table B
Calls:
  elementwise_row_worker (0x421876, FUN_00421876) — pending export
                                  (native args are raw addresses; the arrays/
                                  cell are passed as their model objects)
Caller: FUN_00420b8b (0x420b8b, as a callback — one of the binary's only
        two indirect-call sites; numerical integration/root-finding);
        friction_drag_integral (0x41bab2, as the param_3 code pointer)

Translation notes (preserved verbatim from the raw translation):
- local_8 = scan_cell_0 + 1 is passed to elementwise_row_worker as an int*
  out of the count slot; modelled as an _I32 cell (state wired for the
  callee).
- The return value is float10 in x87 ST0: fill_constant - integrand_eval_result
  (FLD; FSUB). Modelled as a Python float (ROUNDING: native computes in
  80-bit extended, Python rounds to binary64).
- elementwise_row_worker's native args are raw addresses; its convention is
  pending its own translation — the arrays/cell are passed as their model
  objects (UNRESOLVED: exact param_4/param_5 contract of
  elementwise_row_worker / FUN_00421876).


Moved from the flat ``port_sync/FUN_00420b41.py`` to
``pansym/viscous/friction_integrand_eval.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00420b41.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.viscous.sorted_table_lookup_interpolate import FUN_00421876  # native 0x421876 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00421876(*args):
        raise NotImplementedError("FUN_00421876 (0x421876) is a pending export")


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
scan_cell_0 = _SI32(0xD88EE4)                 # @ 0xd88ee4 (arena-backed: shared native cell)
fill_constant = _F32(0.0)               # @ 0x47a530  (the 0.0 constant)
integrand_eval_result = _F32()       # @ 0x48d1a4
worker_scratch_a = _SF32Arr(0xD89880)  # @ 0xd89880 (arena-backed: shared native array)
worker_scratch_b = _SF32Arr(0xD896F0)  # @ 0xd896f0 (arena-backed: shared native array)


def friction_integrand_eval(param_1):
    """Integrand callback mirrored from 0x420b41..0x420b8a.

    param_1: opaque (native `undefined4`; passed through to
             elementwise_row_worker as its param_4).
    Returns: float (native float10 in ST0), fill_constant - integrand_eval_result.
    """
    # 0x420b48-0x420b5d: local_8 = scan_cell_0 + 1;
    #                   elementwise_row_worker(&0xd89880, &0xd896f0, &local_8,
    #                                          param_1, &0x48d1a4)
    local_8 = _I32(scan_cell_0.value + 1)
    FUN_00421876(worker_scratch_a, worker_scratch_b, local_8, param_1,
                 integrand_eval_result)
    # 0x420b66-0x420b6b: FLD float [0x47a530]; FSUB float [0x48d1a4]
    # (both operands are binary32 loads — exact; the _f32 wrap models the
    # eventual binary64 store of the ST0 result)
    return _f32(fill_constant.value - integrand_eval_result.value)


# Legacy export: callers (e.g. FUN_0041bab2.py) import the raw name.
FUN_00420b41 = friction_integrand_eval
