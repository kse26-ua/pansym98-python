"""panel_normal_dispatch_scan (FUN_0043a7d9) — readable translation of
Pansym98.exe code at 0x43a7d9.

Native address range: 0x43a7d9 .. 0x43a8c4 (exclusive end), 235 addresses,
14 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0043a7d9(undefined4 *param_1)  [cdecl]
Callers:           0x427070 (passes the raw address 0x603f50).
Callees:           FUN_0043b8a1 (0x43b8a1, pending — this stream idx 133);
                   FUN_00433ad2 (0x433ad2, polished: panel_normal_fill_pass);
                   FUN_00435e68 (0x435e68, polished this batch:
                   row_splice_kind2).
Translation notes:
- Outer loop over segment_total_count records: row_cursor strides +4 bytes
  from 0xd69c00; cached_kind = *row_cursor (cached in [EBP-0x14]); the inner
  3-step loop runs only if row_cursor[0x26] ([EAX+0x98]) != 0.
- Inner loop: cell_ptr starts at element 75 + col_idx of the 0xd69c00 dword
  table (&DAT_00d69d2c == +0x12c bytes) and strides 0x26 elements
  (LEA EDI,[EDI+0x98]) per step; inner_val = *cell_ptr; if inner_val != 0:
  aux_kind = [inner_val*4+0xd69bfc] (element inner_val-1 of the same table),
  col_slot = col_idx, then CALL FUN_00433ad2 (no args).
- After FUN_00433ad2: AL = (cached_kind != 1) (SETNZ), BL = (aux_kind != 2)
  (SETNZ); OR; JNZ skips -> FUN_0043b8a1 called iff cached_kind==1 &&
  aux_kind==2 with args PUSH EDX(&inner_val), PUSH ECX(&col_slot) ->
  FUN_0043b8a1(&col_slot, &inner_val). The second gate reuses BL (bVar3 =
  aux_kind == 2) and tests (cached_kind != 2): FUN_00435e68(&col_slot,
  &inner_val) iff cached_kind==2 && aux_kind==2 -- matches Ghidra.
- After the inner loop *param_1 = 1 (EAX reloaded from [EBP+8]).
- param_1 arrives as a raw dword address from the native caller
  (0x603f50): out-stores go through MEM32 for int params and through
  [0] for subscriptable cells, so both calling conventions work.
- The 0xd69c00/0xd69bfc tables are physically shared with
  FUN_0043a8c4's globals; tests may inject one shared array into both
  module namespaces.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0043a7d9.py`` to
``pansym/geometry/panel_normal_dispatch_scan.py`` (deep-refactor step 22,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043a7d9.py``
is now a module-alias transition shim resolving to this
module object."""

from typing import Dict, List, Union
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.geometry.panel_geometry_process import FUN_0043b8a1  # native 0x43b8a1 (pending, idx 133)
except ImportError:
    FUN_0043b8a1 = None
try:
    from pansym.geometry.panel_normal_fill_pass import FUN_00433ad2  # native 0x433ad2 (polished:
except ImportError:                        # panel_normal_fill_pass, legacy alias)
    FUN_00433ad2 = None
try:
    from pansym.geometry.row_splice_kind2 import FUN_00435e68  # native 0x435e68 (polished this
except ImportError:                        # batch: row_splice_kind2, legacy alias)
    FUN_00435e68 = None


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


class _I32Mem:
    """Absolute-dword-addressed int memory (for raw pointer params)."""

    __slots__ = ("cells",)

    def __init__(self) -> None:
        self.cells: Dict[int, int] = {}

    def __getitem__(self, addr: int) -> int:
        return self.cells.get(addr, 0)

    def __setitem__(self, addr: int, v: int) -> None:
        self.cells[addr] = _i32(v)


class _OffsetArr:
    """Element-shifted view of an _I32Arr (aliased memory)."""

    __slots__ = ("base", "off")

    def __init__(self, base: _I32Arr, off: int) -> None:
        self.base = base
        self.off = off

    def __getitem__(self, idx: int) -> int:
        return self.base[idx + self.off]

    def __setitem__(self, idx: int, v: int) -> None:
        self.base[idx + self.off] = v


# ---------------------------------------------------------------- globals
MEM32 = _I32Mem()                        # raw-addressed dword memory
segment_total_count = _SI32(0x26C58E8)             # @ 0x26c58e8 (record count) (arena-backed: shared native cell)
row_kind_table = _SI32Arr(0xD69C00)   # @ 0xd69c00 (record dword table; (arena-backed: shared native array)
                                         # physically shared with
                                         # FUN_0043a8c4's row_kind_table)
# &DAT_00d69bfc + k*4 == row_kind_table[k - 1]; &DAT_00d69d2c == element 75
aux_flag_table_a = _OffsetArr(row_kind_table, -1)   # @ 0xd69bfc
# inner-cell base element = 75 + col_idx (0xd69d2c == row_kind_table + 75)


def _set_dword(param: Union[int, List[int]], value: int) -> None:
    """*param = value: raw dword address via MEM32, cell via [0]."""
    if isinstance(param, int):
        MEM32[param] = value
    else:
        param[0] = value


def panel_normal_dispatch_scan(param_1: Union[int, List[int]]) -> None:
    """Per-record scan: run the panel-normal fill pass and dispatch the
    kind-1/kind-2 splice callees gated on (cached_kind, aux_kind) pairs;
    *param_1 receives 1 after each processed record's inner loop."""
    # MOV EDX,[0x026c58e8]
    rows_left = segment_total_count.value
    # MOV [EBX],EAX (EAX=0)
    _set_dword(param_1, 0)
    # MOV [EBP-0xc],1
    col_idx = 1
    # TEST EDX,EDX ; JLE exit
    if 0 < rows_left:
        # LEA EBX,[0xd69c00] ; MOV [EBP-0x10],EBX
        row = 0                      # element offset into row_kind_table
        while True:
            # MOV EBX,[EBX] ; MOV [EBP-0x14],EBX
            cached_kind = row_kind_table[row]
            # CMP [EAX+0x98],0 ; JZ next-outer
            if row_kind_table[row + 0x26] != 0:
                # MOV ESI,3 ; LEA EDI,[EDI*4+0xd69d2c]
                steps_left = 3
                cell_ptr = 75 + col_idx   # element offset into row_kind_table
                while True:
                    # MOV EAX,[EDI] ; MOV [EBP-4],EAX ; TEST EAX,EAX ; JZ next
                    inner_val = row_kind_table[cell_ptr]
                    if inner_val != 0:
                        # MOV EBX,[EAX*4+0xd69bfc] ; MOV [EBP-0x18],EBX
                        aux_kind = aux_flag_table_a[inner_val]
                        # MOV [EBP-0x1c],EDX (EDX = col_idx)
                        col_slot = col_idx
                        # CALL FUN_00433ad2 (no native args)
                        FUN_00433ad2()
                        # SETNZ AL (cached_kind != 1); SETNZ BL (aux_kind != 2);
                        # OR; JNZ skip
                        if cached_kind == 1 and aux_kind == 2:
                            # PUSH EDX(&inner_val), PUSH ECX(&col_slot)
                            cell_slot: List[int] = [col_slot]
                            cell_val: List[int] = [inner_val]
                            FUN_0043b8a1(cell_slot, cell_val)
                            col_slot = cell_slot[0]
                            inner_val = cell_val[0]
                        # SETNZ AL (cached_kind != 2); OR EAX,EBX (BL reused:
                        # bVar3 = aux_kind == 2); JNZ skip
                        if cached_kind == 2 and aux_kind == 2:
                            cell_slot = [col_slot]
                            cell_val = [inner_val]
                            FUN_00435e68(cell_slot, cell_val)
                            col_slot = cell_slot[0]
                            inner_val = cell_val[0]
                    # DEC ESI ; EDI += 0x98 (0x26 elements) ; TEST ESI,ESI ; JG
                    steps_left = steps_left + -1
                    cell_ptr = cell_ptr + 0x26
                    if not (0 < steps_left):
                        break
                # MOV EAX,[EBP+8] ; MOV [EAX],1
                _set_dword(param_1, 1)
            # col_idx+1 ; row+=1 element ; rows_left-1 ; JG outer-top
            col_idx = col_idx + 1
            row = row + 1
            rows_left = rows_left + -1
            if not (0 < rows_left):
                break
    return


FUN_0043a7d9 = panel_normal_dispatch_scan  # legacy alias
