"""fill_zeroing_rows_a (FUN_0043a67e) — readable translation of Pansym98.exe
code at 0x43a67e.

Native address range: 0x43a67e .. 0x43a7d9 (exclusive end), 347 addresses,
15 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0043a67e(void)  [cdecl]
Callers:           0x427070.
Callees:           FUN_00444f80 (0x444f80, pending export);
                   FUN_004455e0 (0x4455e0, pending export).
Translation notes:
- Loop over group_size_table records: count_cell strides +4 bytes from
  0x24e2e04 (dword counts); run_total (EBX) accumulates *count_cell BEFORE
  the gate test; gate is [count_cell+0x870] == 1 (JZ) or == 2 (JNZ skip)
  (0x870/4 = 0x21c) -- Ghidra's (== 1) || (== 2).
- selector = *selector_cell (selector_cell strides +4 from 0x66d220).
  Dispatch: selector == 0 -> store double 0.0 (_DAT_0047ab50) at
  [out], [out+0x5a0], [out+0xb40]; selector < 0 -> copy from tables
  0x267f460/0x268ee40/0x269e820 at index run_total; selector > 0 -> copy
  from 0x267b5e8/0x268afc8/0x269a9a8. The native JG/JL pair partitions
  exactly this way (the Ghidra `iVar1 < 1` sub-test under `iVar1 < 0` is
  the JG read-block arm). out (puVar3) strides +8 per record; Ghidra's
  typed indices [0xb4]/[0x168] == +0x5a0/+0xb40 bytes verified.
- Read block (selector < 0 native fall-through is unreachable; the JG arm
  is selector > 0... see below): native order is JL -> negative-arm test,
  JG 0x43a757 -> read block, so the read block executes iff selector > 0 is
  FALSE inside the negative test, i.e. for selector < 0 the fall-through
  is the table copy and JG (selector > 0) selects the read block only from
  the JL target; combined with the first-level partition the read block is
  reached iff selector < 0 && !(selector < 1), i.e. never on integers --
  the Ghidra `else if (iVar1 < 0) { if (iVar1 < 1) {...} else {read} }`
  rendering keeps the same structure; translated literally per Ghidra.
- FUN_00444f80 args (6 pushes, cdecl reverse): param_1 = &local_34
  ([EBP-0x30], cell), param_2 = 0x42, param_3 = 0x784ff00,
  param_4 = 0x47ab20, param_5 = &local_3c ([EBP-0x38], cell),
  param_6 = 0x4832f8 -- matches Ghidra.
- FUN_004455e0 args: param_1 = &local_34, param_2 = 0x47ab18,
  param_3 = &local_3c (reloaded with selector after the first call) --
  matches Ghidra.
- local_34 is an 8-byte cell whose first dword is zeroed (XOR EDX,EDX);
  modelled as a one-element list [0] per the FUN_00427070 convention.
- C_ZERO = 0.0 (double at 0x47ab50, per FUN_00427070's constant bank).
- The pending callees are imported under their legacy names so the real
  modules shadow the stubs once polished (cross-stream convention).
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0043a67e.py`` to
``pansym/geometry/fill_zeroing_rows_a.py`` (deep-refactor step 23c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043a67e.py``
is now a module-alias transition shim resolving to this
module object."""

from typing import Dict, List
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending export)
except ImportError:
    def FUN_00444f80(*args):
        raise NotImplementedError("FUN_00444f80 (0x444f80) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending export)
except ImportError:
    def FUN_004455e0(*args):
        raise NotImplementedError("FUN_004455e0 (0x4455e0) is a pending export")


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells: Dict[int, int] = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells: Dict[int, float] = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


# ---------------------------------------------------------------- globals
group_size_table = _SI32(0x24E2E00)                # @ 0x24e2e00 (record count) (arena-backed: shared native cell)
row_point_counts = _SI32Arr(0x24E2E04)   # @ 0x24e2e04 (count dwords) (arena-backed: shared native array)
row_flag_table = _SI32Arr(0x66D220)       # @ 0x66d220 (selector dwords) (arena-backed: shared native array)
zero_fill_rows_a = _SF64Arr(0x66C140)   # @ 0x66c140 (output doubles) (arena-backed: shared native array)
positive_arm_field0 = _SF64Arr(0x267B5E8)  # @ 0x267b5e8 (pos arm) (arena-backed: shared native array)
positive_arm_field1 = _SF64Arr(0x268AFC8)  # @ 0x268afc8 (pos arm) (arena-backed: shared native array)
positive_arm_field2 = _SF64Arr(0x269A9A8)  # @ 0x269a9a8 (pos arm) (arena-backed: shared native array)
negative_arm_field0 = _SF64Arr(0x267F460)  # @ 0x267f460 (neg arm) (arena-backed: shared native array)
negative_arm_field1 = _SF64Arr(0x268EE40)  # @ 0x268ee40 (neg arm) (arena-backed: shared native array)
negative_arm_field2 = _SF64Arr(0x269E820)  # @ 0x269e820 (neg arm) (arena-backed: shared native array)

C_ZERO = 0.0      # double _DAT_0047ab50 at 0x47ab50
# format tokens passed as raw addresses: 0x47ab20, 0x47ab18, 0x4832f8


def fill_zeroing_rows_a() -> None:
    """Fill the zero_fill_rows_a record rows: 0.0 for selector 0, table
    copies at run_total for nonzero selectors, read-block for the
    (unreachable on integers) Ghidra positive-under-negative arm."""
    # MOV EAX,[0x024e2e00]
    rows_left = group_size_table.value
    run_total = 0                            # MOV EBX,0
    # MOV [EBP-8],1
    row_index = 1
    # TEST EAX,EAX ; JLE exit
    if 0 < group_size_table.value:
        # LEA EDI,[0x24e2e04] ; LEA EAX,[0x66d220] ; LEA ESI,[0x66c140]
        count_cell = 0                   # element offset into row_point_counts
        selector_cell = 0                # element offset into row_flag_table
        out = 0                          # element offset into zero_fill_rows_a
        while True:
            # ADD EBX,[EDI]
            run_total = run_total + row_point_counts[count_cell]
            # CMP [EDI+0x870],1 ; JZ body ; CMP [EDI+0x870],2 ; JNZ next
            if row_point_counts[count_cell + 0x21c] == 1 or \
                    row_point_counts[count_cell + 0x21c] == 2:
                # MOV EAX,[EBP-0x10] ; MOV EDI,[EAX]
                selector = row_flag_table[selector_cell]
                if selector == 0:
                    # TEST EDI,EDI ; JZ zero-fill arm
                    # FLD [0x47ab50] x3 -> [out], [out+0x5a0], [out+0xb40]
                    zero_fill_rows_a[out] = C_ZERO
                    zero_fill_rows_a[out + 0xb4] = C_ZERO
                    zero_fill_rows_a[out + 0x168] = C_ZERO
                elif selector < 0:
                    # JL arm; TEST EDI,EDI ; JG read-block
                    if selector < 1:
                        # FLD [EBX*8+0x267f460] x3 -> [out], +0x5a0, +0xb40
                        zero_fill_rows_a[out] = negative_arm_field0[run_total]
                        zero_fill_rows_a[out + 0xb4] = negative_arm_field1[run_total]
                        zero_fill_rows_a[out + 0x168] = negative_arm_field2[run_total]
                    else:
                        # read block: local_3c[0] = row_index; local_34[0] = 0
                        cell_3c: List[int] = [row_index]
                        cell_34: List[int] = [0]
                        FUN_00444f80(cell_34, 0x42, 0x784ff00, 0x47ab20,
                                     cell_3c, 0x4832f8)
                        # cell_3c[0] = selector
                        cell_3c[0] = selector
                        FUN_004455e0(cell_34, 0x47ab18, cell_3c)
                else:
                    # selector > 0: FLD [EBX*8+0x267b5e8] x3
                    zero_fill_rows_a[out] = positive_arm_field0[run_total]
                    zero_fill_rows_a[out + 0xb4] = positive_arm_field1[run_total]
                    zero_fill_rows_a[out + 0x168] = positive_arm_field2[run_total]
            # row_index+1 ; count_cell/selector_cell += 1 ; out += 8 ;
            # rows_left-1 ; JG loop-top
            row_index = row_index + 1
            count_cell = count_cell + 1
            selector_cell = selector_cell + 1
            out = out + 1
            rows_left = rows_left + -1
            if not (0 < rows_left):
                break
    return


FUN_0043a67e = fill_zeroing_rows_a  # legacy alias
