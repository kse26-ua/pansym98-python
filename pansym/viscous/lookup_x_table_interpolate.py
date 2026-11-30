"""lookup_x_table_interpolate (FUN_00420f04) — readable translation of
Pansym98.exe code at 0x420f04.

Native address range: 0x420f04 .. 0x42101d (exclusive end), 281 addresses,
16 basic blocks (Ghidra 12.2).
Native signature:  float10 lookup_x_table_interpolate(float *param_1)
                   [stdcall, RET 0x4]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x8; PUSH EBX/ESI;
                   local: local_c[2] @ EBP-0x8 (float, only [0] used).

Semantics (preserved verbatim from the raw translation):
- Two regimes: table_entry_count < 4 runs an inline unrolled-by-4 ascending
  scan of lookup_x_table (break when *param_1 <= element); count >= 4 defers
  to FUN_00421876 (0x421876) with the same tables.
- On a scan hit at element index k (x-table), with native running index
  iVar3 = k+1, the result is
      local_c = ((*param_1 - x[k-1]) * (A[iVar3] - A[iVar3-1]))
                / (x[k] - x[k-1]) + A[iVar3-1]
  (Ghidra's LAB_00420fe2 block; operand order per the assembly
  FLD/FSUB/FMUL/FDIV/FADD chain).
- If the scan exhausts without a hit, the native code returns the
  UNINITIALISED stack slot local_c[0]; this translation initialises it
  to 0.0 (UNRESOLVED: native indeterminate value — kept as marker below).
- x87 float10 modelled as Python float (binary64); see slice convention
  (last-ulp differences possible vs 80-bit native).

Globals touched (native address in comment):
  table_entry_count @ 0x676828   int32 element count of the x-table
  lookup_x_table    @ 0x678d30   float32 abscissa table (scanned from +4,
                                 i.e. element 1)
  lookup_value_table @ 0x6786c8  float32 parallel ordinate table; the
                                 callee path passes base 0x6786d0 which
                                 aliases element 1 (modelled with
                                 _ShiftedArrayView)
Calls:             FUN_00421876 (0x421876) — stdcall 5 args; pending export
                   in another slice (try/except fallback below).
Callers:           none recorded in index.json for this body (entry
                   referenced from export list only).
Ownership note:    this module defines local copies; same-address cells may
                   also exist in other polished modules — the completion
                   audit reconciles shared ownership.


Moved from the flat ``port_sync/FUN_00420f04.py`` to
``pansym/viscous/lookup_x_table_interpolate.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00420f04.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations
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


class _F32:
    """One float32 slot; models a dword global or caller cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


class _I32:
    """One signed 32-bit slot; models an int32 global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32Arr:
    """Sparse float32 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


class _ShiftedArrayView:
    """View of a _F32Arr with the element origin shifted by `off`.

    Models passing &0x6786d0 (= element 1 of the 0x6786c8 ordinate table)
    as the base pointer of FUN_00421876's param_2.
    """
    __slots__ = ("arr", "off")

    def __init__(self, arr: _F32Arr, off: int):
        self.arr = arr
        self.off = off

    def __getitem__(self, idx: int) -> float:
        return self.arr[self.off + idx]

    def __setitem__(self, idx: int, v: float) -> None:
        self.arr[self.off + idx] = v


# Globals at their native addresses (element 0 = named address).
table_entry_count = _SI32(0x676828)                        # @ 0x676828 (arena-backed: shared native cell)
lookup_x_table = _SF32Arr(0x678D30)        # @ 0x678d30 (arena-backed: shared native array)
lookup_value_table = _SF32Arr(0x6786C8)  # @ 0x6786c8 (arena-backed: shared native array)


def lookup_x_table_interpolate(param_1: _F32) -> float:
    """Mirror of 0x420f04..0x42101a.

    param_1: _F32 — native `float *param_1` (the lookup value cell).
    Returns the interpolated float (native float10 return in ST0).
    """
    # Stack local (EBP-0x8).  UNRESOLVED: native reads it uninitialised
    # when the scan finds no bracket; modelled as 0.0.
    local_c = [0.0]

    # 0x420f14: CMP dword ptr [table_entry_count], 0x4; JL 0x420f42
    if table_entry_count.value < 4:
        # ---- inline scan path (0x420f3c..0x42100a) ----
        # 0x420f3c-0x420f48: run_idx = 2; remaining = table_entry_count - 1
        run_idx = 2
        remaining = _i32(table_entry_count.value - 1)
        if 0 < remaining:
            # 0x420f58: FLD float ptr [EAX]  (EAX = param_1)
            lookup_value = param_1.value
            # 0x420f5d: ESI = 0x678d34 -> element 1 of lookup_x_table
            k = 1
            hit = False
            # 0x420f62: CMP EDX,0x3; JLE 0x420fc7 — remainder only
            # 0x420f67..0x420fb9: unrolled-by-4 do-while (3 < remaining)
            while 3 < remaining:
                # probe j=0: native iVar3 = run_idx; pfVar5 = pfVar4
                if lookup_value <= lookup_x_table[k]:
                    hit = True
                    break
                run_idx = _i32(run_idx + 1); k = _i32(k + 1); remaining = _i32(remaining - 1)
                # probe j=1: native iVar3 = run_idx+1; pfVar5 = pfVar4+1
                if lookup_value <= lookup_x_table[k]:
                    hit = True
                    break
                run_idx = _i32(run_idx + 1); k = _i32(k + 1); remaining = _i32(remaining - 1)
                # probe j=2: native iVar3 = run_idx+2; pfVar5 = pfVar4+2
                if lookup_value <= lookup_x_table[k]:
                    hit = True
                    break
                run_idx = _i32(run_idx + 1); k = _i32(k + 1); remaining = _i32(remaining - 1)
                # probe j=3: native iVar3 = run_idx+3; pfVar5 = pfVar4+3
                if lookup_value <= lookup_x_table[k]:
                    hit = True
                    break
                run_idx = _i32(run_idx + 1); k = _i32(k + 1); remaining = _i32(remaining - 1)
            if not hit and 0 < remaining:
                # 0x420fc7..0x420fde: remainder do-while
                while True:
                    if lookup_value <= lookup_x_table[k]:
                        hit = True
                        break
                    run_idx = _i32(run_idx + 1); k = _i32(k + 1); remaining = _i32(remaining - 1)
                    if not (0 < remaining):
                        break
            if hit:
                # ---- LAB_00420fe2 interpolation (0x420fe2..0x421009) ----
                # x_delta = pfVar5[0] - pfVar5[-1]   (x[k] - x[k-1])
                x_delta = lookup_x_table[k] - lookup_x_table[k - 1]
                # a_delta = A[run_idx] - A[run_idx-1]  (table 0x6786c8)
                a_delta = lookup_value_table[run_idx] - lookup_value_table[run_idx - 1]
                # local_c[0] = ((lookup_value - x[k-1]) * a_delta)/x_delta
                #              + A[run_idx-1]
                local_c[0] = ((lookup_value - lookup_x_table[k - 1]) * a_delta) \
                    / x_delta + lookup_value_table[run_idx - 1]
            # no hit: fall to LAB_0042100c with local_c unwritten (0.0 here)
    else:
        # ---- FUN_00421876 path (0x420f17..0x420f3a) ----
        # FUN_00421876(&0x678d30, &0x6786d0, &0x676828, param_1, &local_c)
        out = _F32()
        FUN_00421876(lookup_x_table, _ShiftedArrayView(lookup_value_table, 1),
                     table_entry_count, param_1, out)
        local_c[0] = out.value
    # LAB_0042100c / 0x42100c-0x42101a: epilogue; RET 0x4
    return local_c[0]


# Back-compat alias: callers import the legacy FUN_ name.
FUN_00420f04 = lookup_x_table_interpolate
