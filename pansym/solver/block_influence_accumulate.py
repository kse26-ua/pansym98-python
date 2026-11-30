"""block_influence_accumulate (FUN_00416c05) — per-block property
accumulation driver: for every block record, runs the three influence
accumulators and stores the combined outputs plus per-element column
means, Pansym98.exe.

Native address range: 0x416c05 .. 0x416e41 (exclusive end), 572 addresses,
14 basic blocks (Ghidra 12.2, body range 0x416c05-0x416e41).
Native signature:  undefined FUN_00416c05(void)  [unknown; no args]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x28; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET
                  undefined4 pair locals: local_14 @ EBP-0x14, local_10 @
                  EBP-0x10 (double at &local_14); local_1c @ EBP-0x1c,
                  local_18 @ EBP-0x18 (double at &local_1c); local_24 @
                  EBP-0x24, local_20 @ EBP-0x20 (double at &local_24).
Callers:          FUN_00406104 (case post-processing driver)
Callees:          compute_influence_a (0x40d299), compute_influence_b
                  (0x40d657), compute_influence_c (0x40e012)

Globals touched (native address):
  int32 scalars:
    block_count @ 0x26c58e0  block count (read) [module-local copy]
    running_element_index @ 0x24ea9d8  running element index (zeroed
                   before the callee trio, accumulated by the callees;
                   the cell is IMPORTED from compute_influence_a's module
                   so the count is wired).
  float64 accumulators (written by the callees, read here):
    acc_a1/a2/a3 @ 0x491958/50/48 (compute_influence_a outputs)
    acc_b1/b2/b3 @ 0x491940/38/30 (compute_influence_b outputs)
    acc_c1/c2/c3 @ 0x491928/20/18 (compute_influence_c outputs)
  float64 arrays:
    column_sums @ 0x24ea648  column sums; three columns at element
                   offsets +0, +0x26, +0x4c (read when the running index
                   != 0)
    block_outputs @ 0xd739c0  outputs; [0], [1999], [0xf9e] written per block
  dword region:
    block_records @ 0x26a26a0  block records, walked +2 dwords per iteration;
                   per block k (dword base 2k): local_14/10 = dwords 2k/2k+1
                   (one double), local_1c/18 = dwords 2k+0xf9e/2k+0xf9f,
                   local_24/20 = dwords 2k+0x1f3c/2k+0x1f3d.

Calls:
  compute_influence_a/b/c(a, b, c, o1, o2, o3) -- six _F64 args each
                   (three input values, three accumulators).

Translation notes (preserved from the literal translation):
- All integer arithmetic is signed 32-bit; _i32 wraps.
- x87: float10 modelled as Python float (binary64); per the global x87
  rules all callee arithmetic happens in 80-bit with a single rounding at
  each binary64 store (the accumulator cells are binary64 stores).
- The undefined4 pair locals are the dword halves of the three input
  doubles read from block_records (CONCAT44(local_10, local_14) etc.);
  they are passed to the callees as _F64 value cells holding the same bit
  pattern (the callee translation types params 1-3 as _F64 value pointers).
- running_element_index is imported from compute_influence_a's module so
  the zero -> accumulate -> read sequence shares one cell.
- The 4x-unrolled column-sum loop (0x416cf2-0x416d76) and its remainder
  are kept verbatim; the (float10)iVar1 divisions use float(iVar1).
- compute_influence_c is imported lazily: its module's top-level chain is
  blocked by the pre-existing FUN_0044c133 missing-alias seam (another
  stream's range), so this module stays importable out of order.


Moved from the flat ``port_sync/FUN_00416c05.py`` to
``pansym/solver/block_influence_accumulate.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00416c05.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

from pansym.influence.compute_influence_a import compute_influence_a, running_element_index
from pansym.influence.compute_influence_b import compute_influence_b
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _pair_double(lo: int, hi: int) -> float:
    """(double)CONCAT44(hi_dword, lo_dword) via bit reinterpretation."""
    return struct.unpack("<d", struct.pack(
        "<II", lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


class _I32:
    """One int32 slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One float64 cell; models a qword global or caller accumulator."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    """Sparse int32 array; index 0 is the native base (dword index)."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells: dict = {}

    def get(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def set(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base element."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells: dict = {}

    def get(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


# --- int32 scalars -------------------------------------------------------------
block_count = _SI32(0x26C58E0)     # @ 0x26c58e0 block count (module-local copy) (arena-backed: shared native cell)

# --- influence accumulators (callee outputs, read below) -----------------------
acc_a1 = _SF64(0x491958)          # @ 0x491958 (compute_influence_a output 1) (arena-backed: shared native cell)
acc_a2 = _SF64(0x491950)          # @ 0x491950 (arena-backed: shared native cell)
acc_a3 = _SF64(0x491948)          # @ 0x491948 (arena-backed: shared native cell)
acc_b1 = _SF64(0x491940)          # @ 0x491940 (compute_influence_b output 1) (arena-backed: shared native cell)
acc_b2 = _SF64(0x491938)          # @ 0x491938 (arena-backed: shared native cell)
acc_b3 = _SF64(0x491930)          # @ 0x491930 (arena-backed: shared native cell)
acc_c1 = _SF64(0x491928)          # @ 0x491928 (compute_influence_c output 1) (arena-backed: shared native cell)
acc_c2 = _SF64(0x491920)          # @ 0x491920 (arena-backed: shared native cell)
acc_c3 = _SF64(0x491918)          # @ 0x491918 (arena-backed: shared native cell)

# --- constants -----------------------------------------------------------------
_C_ZERO = _F64()         # @ 0x47a730 0.0 double constant

# --- arrays --------------------------------------------------------------------
column_sums = _SF64Arr(0x24EA648)      # @ 0x24ea648 (cols +0/+0x26/+0x4c) (arena-backed: shared native array)
block_outputs = _SF64Arr(0xD739C0)  # @ 0xd739c0 (arena-backed: shared native array)
block_records = _SI32Arr(0x26A26A0)  # @ 0x26a26a0 (dword granularity) (arena-backed: shared native array)


def block_influence_accumulate() -> None:
    """Mirror of 0x416c05..0x416e3d. No arguments; no return value."""
    local_8 = block_count.value
    if 0 < block_count.value:
        from pansym.influence.compute_influence_c import compute_influence_c  # native 0x40e012
        w = 0                      # dword base (walks +2 per block)
        d6 = 0                     # output element index (walks +1)
        while True:
            # 0x416c4a-0x416c77: read the three input dword-pairs and zero
            # the shared element counter.
            local_14 = block_records.get(w)
            local_10 = block_records.get(w + 1)
            local_24 = block_records.get(w + 0x1F3C)
            running_element_index.value = 0
            local_1c = block_records.get(w + 0xF9E)
            local_18 = block_records.get(w + 0xF9F)
            local_20 = block_records.get(w + 0x1F3D)
            v1 = _F64(_pair_double(local_14, local_10))
            v2 = _F64(_pair_double(local_1c, local_18))
            v3 = _F64(_pair_double(local_24, local_20))
            # 0x416c89-0x416cb6: the three property accumulators.
            compute_influence_a(v1, v2, v3, acc_a1, acc_a2, acc_a3)
            compute_influence_b(v1, v2, v3, acc_b1, acc_b2, acc_b3)
            compute_influence_c(v1, v2, v3, acc_c1, acc_c2, acc_c3)
            iVar1 = running_element_index.value
            bVar7 = iVar1 != 0
            in_ST0 = acc_a1.value + acc_b1.value + acc_c1.value
            block_outputs.set(d6, float(in_ST0))
            in_ST1 = acc_a2.value + acc_b2.value + acc_c2.value
            block_outputs.set(d6 + 1999, float(in_ST1))
            in_ST2 = acc_a3.value + acc_b3.value + acc_c3.value
            block_outputs.set(d6 + 0xF9E, float(in_ST2))
            if bVar7:
                in_ST3 = _C_ZERO.value
                in_ST4 = _C_ZERO.value
                in_ST5 = _C_ZERO.value
                if 0 < iVar1:
                    iVar2 = iVar1
                    p4 = 0                 # column element index
                    p3 = 0                 # column element index
                    if 3 < iVar1:
                        # 4x-unrolled column sums (0x416cf2-0x416d76).
                        while True:
                            iVar2 = iVar2 + -4
                            p4 = p3 + 4
                            in_ST3 = (column_sums.get(p3 + 3)
                                      + column_sums.get(p3 + 2)
                                      + column_sums.get(p3 + 1)
                                      + column_sums.get(p3)
                                      + in_ST3)
                            in_ST4 = (column_sums.get(p3 + 0x29)
                                      + column_sums.get(p3 + 0x28)
                                      + column_sums.get(p3 + 0x27)
                                      + column_sums.get(p3 + 0x26)
                                      + in_ST4)
                            in_ST5 = (column_sums.get(p3 + 0x4F)
                                      + column_sums.get(p3 + 0x4E)
                                      + column_sums.get(p3 + 0x4D)
                                      + column_sums.get(p3 + 0x4C)
                                      + in_ST5)
                            p3 = p4
                            if not (3 < iVar2):
                                break
                        if iVar2 < 1:
                            pass  # goto LAB_00416ded
                        else:
                            while True:  # remainder do (0x416d78+)
                                iVar2 = iVar2 + -1
                                in_ST3 = column_sums.get(p4) + in_ST3
                                in_ST4 = column_sums.get(p4 + 0x26) + in_ST4
                                in_ST5 = column_sums.get(p4 + 0x4C) + in_ST5
                                p4 = p4 + 1
                                if not (0 < iVar2):
                                    break
                    else:
                        while True:  # remainder-only do
                            iVar2 = iVar2 + -1
                            in_ST3 = column_sums.get(p4) + in_ST3
                            in_ST4 = column_sums.get(p4 + 0x26) + in_ST4
                            in_ST5 = column_sums.get(p4 + 0x4C) + in_ST5
                            p4 = p4 + 1
                            if not (0 < iVar2):
                                break
                    # LAB_00416ded:
                    block_outputs.set(d6,
                                      float(in_ST3 / float(iVar1) + in_ST0))
                    local_c = iVar1
                    block_outputs.set(d6 + 1999,
                                      float(in_ST4 / float(iVar1) + in_ST1))
                    block_outputs.set(d6 + 0xF9E,
                                      float(in_ST5 / float(iVar1) + in_ST2))
            w = w + 2
            local_8 = local_8 + -1
            d6 = d6 + 1
            if not (0 < local_8):
                break
    return


# Backward-compatible native alias.
FUN_00416c05 = block_influence_accumulate
