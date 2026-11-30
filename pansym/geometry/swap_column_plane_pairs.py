"""swap_column_plane_pairs (FUN_0043a960) — readable translation of
Pansym98.exe code at 0x43a960.

Native address range: 0x43a960 .. 0x43aa85 (exclusive end), 293 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0043a960(void)  [cdecl]
Callers:           0x427070.
Callees:           -.
Translation notes:
- Outer loop: group_size_table counter; record_cell strides +4 bytes from
  0x24e3674: [record_cell] -> *record_cell (cached as kind_once per outer
  iteration), [record_cell-0x870] -> record_cell[-0x21c] (inner counter),
  [record_cell-0x2d0] -> record_cell[-0xb4] (aux_selector).
- Inner gate: gate = (*record_cell != 1) OR (aux_selector != 3) built with
  SETNZ/OR; swap block entered iff gate == 0 (JNZ skip) == Ghidra's
  (kind_once == 1 && aux_selector == 3). The OR-gate uses the CACHED
  *record_cell; the *record_cell = 3 store tests the CURRENT [EDX]
  (CMP [EDX],1; JNZ skip-store) -- matches Ghidra's re-read.
- The double cursor inside the swap block is already advanced by +8
  (element old_cursor + 1). All six swap displacement pairs verified
  against Ghidra's element indices (rel EDI -0x3e78/0x7cf0, 0x3e78,
  0xf9e0/0xbb68, 0x176d0/0x13858, 0x1f3c0/0x1b548, 0x270b0/0x23238 bytes
  == rel geometry_plane_01 -0x7ce, 3999/2000, 0x1f3d/0x176e,
  0x2edb/0x270c, 0x3e79/0x36aa, 0x4e17/0x4648):
    each swap is FLD a; FSTP ST1 (keep-copy); FLD b; FSTP [a]; FST [b]
  which exchanges the two doubles (in_ST0 holds a across the block).
- cursor (EAX) increments once per inner iteration (INC EAX before the
  gate test), i.e. the 0x2677770 double cursor advances one element per
  inner step regardless of the gate.
- Final FFREE ST0 is a dead x87 artifact (value never consumed) --
  modelled as a plain local per the keep-copy idiom.
- float10 modelled as binary64.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0043a960.py`` to
``pansym/geometry/swap_column_plane_pairs.py`` (deep-refactor step 23c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043a960.py``
is now a module-alias transition shim resolving to this
module object."""

from typing import Dict
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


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
group_size_table = _SI32(0x24E2E00)                # @ 0x24e2e00 (outer record count) (arena-backed: shared native cell)
row_point_counts_b = _SI32Arr(0x24E3674)  # @ 0x24e3674 (record (arena-backed: shared native array)
                                         # dwords; [-0x21c]/[-0xb4] alias
                                         # earlier addresses in the same
                                         # physical table)
geometry_plane_01 = _SF64Arr(0x2677770)  # @ 0x2677770 (double (arena-backed: shared native array)
                                         # table, 8-byte elements, indexed
                                         # by the cursor)


def swap_column_plane_pairs() -> None:
    """Walk each record's inner rows; when the record kind is 1 and the
    aux selector is 3, mark the record 3 and exchange six displaced
    double pairs in geometry_plane_01."""
    # MOV ECX,[0x024e2e00]
    outer_left = group_size_table.value
    in_ST0 = 0.0                         # x87 ST0 slot (dead ffree artifact)
    cursor = 0                           # MOV EAX,0 (double-table cursor)
    # TEST ECX,ECX ; JLE exit
    if 0 < outer_left:
        # LEA EDX,[0x24e3674]
        record_cell = 0                  # element offset into row_point_counts_b
        while True:
            # MOV EBX,[EDX] ; MOV [ESP+0x14],EBX  (cached *record_cell)
            kind_once = row_point_counts_b[record_cell]
            # MOV EBP,[EDX+0xfffff790]  (-0x870 bytes = -0x21c elements)
            inner_left = row_point_counts_b[record_cell + -0x21c]
            # MOV ESI,[EDX+0xfffffd30]  (-0x2d0 bytes = -0xb4 elements)
            aux_selector = row_point_counts_b[record_cell + -0xb4]
            # TEST EBP,EBP ; JLE next-outer
            if 0 < inner_left:
                while True:
                    # XOR EBX,EBX ; CMP ESI,3 ; SETNZ BL ; MOV [ESP+0x10],EBX
                    gate_3 = 1 if aux_selector != 3 else 0
                    # LEA EDI,[EAX*8+0x2677770] ; ... ADD EDI,8 happens
                    # after the gate build; the cursor base is element
                    # cursor+1
                    # XOR EBX,EBX ; CMP [ESP+0x14],1 ; SETNZ BL
                    gate_1 = 1 if kind_once != 1 else 0
                    # OR EBX,[ESP+0x10]
                    gate = gate_1 | gate_3
                    # INC EAX (cursor + 1)
                    cursor = cursor + 1
                    # TEST EBX,EBX ; JNZ skip-swap
                    if gate == 0:
                        # CMP [EDX],1 ; JNZ skip-store
                        if row_point_counts_b[record_cell] == 1:
                            # MOV [EDX],3
                            row_point_counts_b[record_cell] = 3
                        # --- six double swaps at element base cursor ---
                        # swap 1: *cursor_elem <-> elem[-0x7ce]
                        a = geometry_plane_01[cursor]        # FLD [EDI]
                        in_ST0 = a                           # FSTP ST1
                        b = geometry_plane_01[cursor + -0x7ce]  # FLD [EDI-0x3e78]
                        geometry_plane_01[cursor] = b        # FSTP [EDI]
                        geometry_plane_01[cursor + -0x7ce] = a  # FST [EDI-0x3e78]
                        # swap 2: elem[3999] <-> elem[2000]
                        a = geometry_plane_01[cursor + 3999]
                        in_ST0 = a
                        b = geometry_plane_01[cursor + 2000]
                        geometry_plane_01[cursor + 3999] = b
                        geometry_plane_01[cursor + 2000] = a
                        # swap 3: elem[0x1f3d] <-> elem[0x176e]
                        a = geometry_plane_01[cursor + 0x1f3d]
                        in_ST0 = a
                        b = geometry_plane_01[cursor + 0x176e]
                        geometry_plane_01[cursor + 0x1f3d] = b
                        geometry_plane_01[cursor + 0x176e] = a
                        # swap 4: elem[0x2edb] <-> elem[0x270c]
                        a = geometry_plane_01[cursor + 0x2edb]
                        in_ST0 = a
                        b = geometry_plane_01[cursor + 0x270c]
                        geometry_plane_01[cursor + 0x2edb] = b
                        geometry_plane_01[cursor + 0x270c] = a
                        # swap 5: elem[0x3e79] <-> elem[0x36aa]
                        a = geometry_plane_01[cursor + 0x3e79]
                        in_ST0 = a
                        b = geometry_plane_01[cursor + 0x36aa]
                        geometry_plane_01[cursor + 0x3e79] = b
                        geometry_plane_01[cursor + 0x36aa] = a
                        # swap 6: elem[0x4e17] <-> elem[0x4648]
                        d = geometry_plane_01[cursor + 0x4e17]
                        in_ST0 = d                           # FSTP ST1
                        b = geometry_plane_01[cursor + 0x4648]  # FLD [EDI+0x23238]
                        geometry_plane_01[cursor + 0x4e17] = b  # FSTP [EDI+0x270b0]
                        geometry_plane_01[cursor + 0x4648] = d  # FST [EDI+0x23238]
                    # DEC EBP ; TEST EBP,EBP ; JG inner-top
                    inner_left = inner_left + -1
                    if not (0 < inner_left):
                        break
            # DEC ECX ; EDX+=4 ; TEST ECX,ECX ; JG outer-top
            outer_left = outer_left + -1
            record_cell = record_cell + 1
            if not (0 < outer_left):
                break
    # FFREE ST0 (dead artifact; in_ST0 never consumed)
    return


FUN_0043a960 = swap_column_plane_pairs  # legacy alias
