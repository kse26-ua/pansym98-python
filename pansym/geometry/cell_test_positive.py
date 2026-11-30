"""cell_test_positive (FUN_0043a928) — readable translation of Pansym98.exe
code at 0x43a928.

Native address range: 0x43a928 .. 0x43a944 (exclusive end), 28 addresses,
1 basic block (Ghidra 12.2).
Native signature:  void FUN_0043a928(uint *param_1, int *param_2)  [cdecl,
                   RET 8]
Callers:           0x427bc1.
Callees:           -.
Native body:
  MOV EDX,[ESP+8]               ; param_2
  MOV EAX,[ESP+4]               ; param_1
  MOV ECX,[EDX]                 ; index = *param_2
  XOR EDX,EDX
  CMP dword [ECX*4+0x1e05b00],0
  SETG DL                       ; 1 iff 0 < value (signed)
  MOV [EAX],EDX                 ; *param_1 = result
  RET 8
Translation notes:
- pointer params are subscriptable cells (plain one-element lists work).
- the global table is the shared module-global segment_counter_1e05b00;
  callers/tests may inject a shared array into this module's namespace.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0043a928.py`` to
``pansym/geometry/cell_test_positive.py`` (deep-refactor step 29b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043a928.py``
is now a module-alias transition shim resolving to this
module object."""

from typing import List


class _I32Arr:
    """Sparse int32 table with defaulting reads (shared-memory model)."""

    __slots__ = ("name", "cells")

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(idx, 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[idx] = int(v)


# @ 0x1e05b00 — shared dword table (driver-start reset counter table);
# callers/tests may inject a shared array into this namespace.
segment_counter_1e05b00 = _I32Arr("segment_counter_1e05b00")


def cell_test_positive(out_cell: List[int], index_cell: List[int]) -> None:
    """*out_cell = 1 iff segment_counter_1e05b00[*index_cell] > 0 (SETG)."""
    index = index_cell[0]                    # MOV ECX,[EDX]
    value = segment_counter_1e05b00[index]   # CMP dword [ECX*4+0x1e05b00],0
    result = 1 if 0 < value else 0           # SETG DL: signed greater-than
    out_cell[0] = result                     # MOV [EAX],EDX
    return


FUN_0043a928 = cell_test_positive  # legacy alias
