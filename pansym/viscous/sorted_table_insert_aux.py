"""sorted_table_insert_aux (FUN_0042173e) — readable translation of
Pansym98.exe code at 0x42173e.

Native address range: 0x42173e .. 0x421876 (exclusive end), 312 addresses,
15 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042173e(int *param_1, int *param_2,
                   undefined4 *param_3, float *param_4, float *param_5,
                   int param_6)   [stdcall, RET 0x18: callee cleans six
                   4-byte args]
Frame:             SUB ESP,0xc; PUSH EBX/ESI/EDI/EBP; no EBP frame;
                   args at ESP+0x20..+0x34: param_1 @ +0x20, param_2 @
                   +0x24, param_3 @ +0x28, param_4 @ +0x2c, param_5 @
                   +0x30, param_6 @ +0x34; insert_value local @ ESP+0x14.
Semantics:         sorted-table insert. Inserts *value_cell into the
                   ascending-sorted table sorted_table (count *count_cell),
                   carrying the opaque dword *payload_cell in a parallel aux
                   table at raw native address param_6.  On an exact match
                   only the aux payload is refreshed (no shift, no count
                   bump); otherwise elements are shifted up one slot in both
                   tables and the count is incremented.
Globals touched:   none (all data through parameters).
Calls:             none.
Callers:           0x41c703 (from index.json).

Translation notes (preserved verbatim from the raw translation):
- The scan (0x421774..0x4217bc) is:
    table[probe] < insert_value (or unordered) -> keep scanning;
    table[probe] == insert_value -> *result_index_cell = probe_index,
      aux[probe_index-1] = *payload_cell, done (no shift, no count bump);
    table[probe] > insert_value && table[prev] < insert_value -> break to
      insertion;
    otherwise (table[probe] > insert_value && table[prev] >= insert_value)
      -> keep scanning.
  Verified with the address-annotated disassembly (JNP/JNZ targets).
- On insertion, elements probe_index..count are shifted up by one slot in
  both sorted_table and the aux table (backward loop, unrolled by 4 in the
  native; 0x4217cd..0x42183b), then
  sorted_table[probe_index-1] = insert_value, aux[probe_index-1] =
  *payload_cell, *count_cell = count + 1.
- param_6 model: a sequence-like whose index 0 is the native address
  param_6 (so index -1 addresses param_6-4, as native).  _I32Arr supports
  negative indices directly.


Moved from the flat ``port_sync/FUN_0042173e.py`` to
``pansym/viscous/sorted_table_insert_aux.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042173e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F32:
    """One float32 slot; models a dword global or stack cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


class _I32:
    """One signed 32-bit slot; models an int32 cell."""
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


class _I32Arr:
    """Sparse int32 array; index 0 is the named native base address.

    Negative indices address below the base (native aux[-1] arithmetic).
    """
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


def sorted_table_insert_aux(
    count_cell: _I32,
    result_index_cell: _I32,
    payload_cell: _I32,
    value_cell: _F32,
    sorted_table,
    aux_table,
) -> None:
    """Mirror of 0x42174b..0x421874.

    count_cell: _I32-like cell (native int* count, in/out).
    result_index_cell: _I32-like cell (native int* result index, out).
    payload_cell: _I32-like cell (native undefined4* payload value).
    value_cell: _F32-like cell (native float* value to insert).
    sorted_table: sequence-like (native float* sorted table).
    aux_table: _I32Arr-like (aux dword table; index 0 = native param_6).
    """
    # 0x42174b-0x42175c: insert_value = *param_4 (stored to the ESP+0x14
    #                    local); count = *param_1; probe_index = 2;
    #                    remaining = count - 1
    insert_value = value_cell.value
    count = count_cell.value
    probe_index = 2
    remaining = _i32(count - 1)

    if 0 < remaining:
        # 0x421774-0x42177f: prev = 0 (element 0), probe = prev + 1
        prev = 0
        while True:  # scan loop head 0x421774 (do-while)
            probe = _i32(prev + 1)
            # 0x421774-0x421786: JNP 0x4217b9 (continue) iff table[probe] <
            # insert_value or unordered; else fall into the inner tests.
            if not (sorted_table[probe] < insert_value):
                # 0x421788-0x42179e: JNP 0x421864 iff table[probe] ==
                # insert_value
                if sorted_table[probe] == insert_value:
                    # ---- equal case (0x421864..0x421872) ----
                    # *result_index_cell = probe_index; aux[probe_index-1] =
                    # *payload_cell; return
                    result_index_cell.value = probe_index
                    aux_table[probe_index - 1] = payload_cell.value
                    return
                # 0x421788-0x42179e second test: JNZ 0x4217b9 (continue)
                # iff table[probe] <= insert_value; fall-through iff
                # table[probe] > insert_value
                if sorted_table[probe] > insert_value:
                    # 0x4217a0-0x4217b7: JNP 0x4217c2 (break to insertion)
                    # iff table[prev] < insert_value or unordered
                    if sorted_table[prev] < insert_value:
                        break
            # 0x4217b9 (continue block): probe_index++; remaining--;
            # prev = probe
            probe_index = _i32(probe_index + 1)
            remaining = _i32(remaining - 1)
            prev = probe
            if not (0 < remaining):
                break

    # ---- insertion path (0x4217c2..0x421853) ----
    # 0x4217c2-0x4217d2: *result_index_cell = probe_index;
    #                    remaining = (count - probe_index) + 1
    result_index_cell.value = probe_index
    remaining = _i32(_i32(count - probe_index) + 1)
    if 0 < remaining:
        # shift elements j = count-1 down to probe_index up by one slot in
        # both tables (native unrolled by 4; same data motion):
        #   aux[j+1] = aux[j]; sorted_table[j+1] = sorted_table[j]
        j = _i32(count - 1)
        while 0 < remaining:
            aux_table[j + 1] = aux_table[j]
            sorted_table[j + 1] = sorted_table[j]
            j = _i32(j - 1)
            remaining = _i32(remaining - 1)
    # 0x42183b-0x421853: sorted_table[probe_index-1] = insert_value;
    #                    aux[probe_index-1] = *payload_cell;
    #                    *count_cell = count + 1
    sorted_table[probe_index - 1] = insert_value
    aux_table[probe_index - 1] = payload_cell.value
    count_cell.value = _i32(count + 1)
    # 0x421858-0x421874: epilogue; RET 0x18
    return


FUN_0042173e = sorted_table_insert_aux  # legacy alias for callers
