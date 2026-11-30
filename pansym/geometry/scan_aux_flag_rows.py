"""scan_aux_flag_rows (FUN_0043a8c4) — readable translation of Pansym98.exe
code at 0x43a8c4.

Native address range: 0x43a8c4 .. 0x43a928 (exclusive end), 100 addresses,
8 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0043a8c4(void)  [cdecl]
Callers:           0x427070.
Callees:           FUN_0043e5b2 (0x43e5b2, pending — this stream idx 133).
Ghidra pseudo:
  void FUN_0043a8c4(void)
  {
    int iVar1;
    int *piVar2;
    int local_c;
    int local_8;

    local_c = 0;
    if (0 < DAT_026c58e8) {
      piVar2 = &DAT_00d69c00;
      iVar1 = DAT_026c58e8;
      do {
        if ((*piVar2 == 4) && (piVar2[0x26] != 0)) {
          local_8 = piVar2[0x4c];
          local_c = local_c + 1;
          if (*(int *)(&DAT_00d69bfc + local_8 * 4) == 3) {
            FUN_0043e5b2(&local_c,&local_8);
          }
        }
        iVar1 = iVar1 + -1;
        piVar2 = piVar2 + 1;
      } while (0 < iVar1);
    }
    return;
  }
Translation notes:
- Native loop: EBX = segment_total_count counter; ESI strides +4 bytes from
  0xd69c00 (piVar2 as int*); [ESI]==4 && [ESI+0x98]!=0 gate (piVar2[0x26],
  0x98/4); [ESI+0x130] -> piVar2[0x4c] (0x130/4); INC of the counter happens
  BEFORE the ==3 test; call args PUSH ECX(&local_8), PUSH EDX(&local_c)
  -> FUN_0043e5b2(&local_c, &local_8) -- matches Ghidra.
- 0xd69bfc table: &DAT_00d69bfc + local_8*4 == element (local_8 - 1) of
  the 0xd69c00 dword table (bases 4 bytes apart); modelled as an offset
  view of the single physical table so both addresses alias.
- out-params passed as one-element lists (cell convention).
- callee FUN_0043e5b2 is pending (this stream, idx 133): imported by name;
  smoke tests stub it via sys.modules before importing this module.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0043a8c4.py`` to
``pansym/geometry/scan_aux_flag_rows.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043a8c4.py``
is now a module-alias transition shim resolving to this
module object."""

from typing import Dict, List
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.geometry.network_record_strip_fill import FUN_0043e5b2  # native 0x43e5b2 (pending, idx 133)
except ImportError:                        # allows pre-translation smoke runs
    FUN_0043e5b2 = None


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


class _OffsetArr:
    """Element-shifted view of an _I32Arr (aliased memory, e.g.
    &DAT_00d69bfc == &DAT_00d69c00 - 1 element)."""

    __slots__ = ("base", "off")

    def __init__(self, base: _I32Arr, off: int) -> None:
        self.base = base
        self.off = off

    def __getitem__(self, idx: int) -> int:
        return self.base[idx + self.off]

    def __setitem__(self, idx: int, v: int) -> None:
        self.base[idx + self.off] = v


# ---------------------------------------------------------------- globals
segment_total_count = _SI32(0x26C58E8)             # @ 0x26c58e8 (record count) (arena-backed: shared native cell)
row_kind_table = _SI32Arr(0xD69C00)   # @ 0xd69c00 (record dword table) (arena-backed: shared native array)
# &DAT_00d69bfc + k*4 == row_kind_table[k - 1]  (bases 4 bytes apart)
aux_flag_table_a = _OffsetArr(row_kind_table, -1)   # @ 0xd69bfc


def scan_aux_flag_rows() -> None:
    """Scan the row-kind table; for each kind-4 row with a nonzero flag
    whose aux flag cell == 3, call FUN_0043e5b2(&count, &aux_index)."""
    # MOV EBX,[0x026c58e8]
    rows_left = segment_total_count.value
    # MOV [EBP-8],0
    matched = 0
    # TEST EBX,EBX ; JLE exit
    if 0 < rows_left:
        # LEA ESI,[0xd69c00]
        row = 0                      # element offset into row_kind_table
        while True:
            # CMP [ESI],4 ; JNZ next ; CMP [ESI+0x98],0 ; JZ next
            if row_kind_table[row] == 4 and row_kind_table[row + 0x26] != 0:
                # MOV EAX,[ESI+0x130]
                aux_index = row_kind_table[row + 0x4c]
                # INC ECX ; MOV [EBP-8],ECX  (counter before the ==3 test)
                matched = matched + 1
                # MOV EDX,[EAX*4+0xd69bfc] ; CMP EDX,3 ; JNZ next
                if aux_flag_table_a[aux_index] == 3:
                    # CALL FUN_0043e5b2(&matched, &aux_index)
                    cell_count: List[int] = [matched]
                    cell_index: List[int] = [aux_index]
                    FUN_0043e5b2(cell_count, cell_index)
                    matched = cell_count[0]
                    aux_index = cell_index[0]
            # DEC EBX ; ESI+=4 ; TEST EBX,EBX ; JG loop-top
            rows_left = rows_left + -1
            row = row + 1
            if not (0 < rows_left):
                break
    return


FUN_0043a8c4 = scan_aux_flag_rows  # legacy alias
