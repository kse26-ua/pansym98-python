"""query_bracket_interpolate_emit (FUN_004342c8) — readable translation of
Pansym98.exe code at 0x4342c8.

Native address range: 0x4342c8 .. 0x4346ae (exclusive end), 998 addresses,
23 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004342c8(int param_1, int *param_2,
                   int *param_3, int param_4, int param_5, int *param_6,
                   int *param_7, int *param_8)  [cdecl]
Callers:           0x432360.
Callees:           guarded_linear_interpolate (0x4346ae, this batch).
Constants:         double@0x47ab10 = 1e-5 (inside guarded_linear_interpolate).
Globals:           double@0x6027d0 (linear_interp_result, interpolation
                   scratch, shared with guarded_linear_interpolate writes).

Semantics: for every query double in the param_1 grid (row stride 8
bytes, column stride 100 elements), scan the assembled_records_m1 rows
for the bracket row whose [start, start+0x4b0) span contains the query;
run the four guarded_linear_interpolate calls to form one emit record in
emit_region, then finish with the trailing backward copy of the last
records into the negative-offset slots and the count fixup
*param_8 -= row_stride.

Translation notes (carried from the raw):
- Bracket scan verified against the listing: AND AH,0x5/JNZ at
  0x434338-0x43433d advances to the next row iff query < row start or
  unordered; AND AH,0x41/JNP at 0x434343-0x434348 enters the copy iff
  query < row start + 0x4b0 ordered. Ghidra's rendering is exact. The row
  stride is local_c*8 BYTES (ADD EDI,[EBP-0x28] with [EBP-0x28] =
  local_c*8; [EBP-8] = local_c elements).
- param_1 is a raw double address (row stride 8 bytes, column stride 100
  ELEMENTS per the pseudo's `local_34 + 100`); param_4/param_5 are raw
  dword addresses (row stride 4 bytes, column stride 100 dwords). All
  three are modelled through absolute-addressed memory tables.
- The trailing backward copy matches the column_pack_resample_emit
  pattern (element offsets -900/-600/-300/-827/-525/-225 and
  -750/-450/-150/-675/-375/-75).
- *param_8 = iVar1 - local_c at the end (native SUB EDI,[EBP-8] with
  [EBP-8] = local_c, NOT local_c*8).
- float10 modelled as binary64.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_004342c8.py`` to
``pansym/geometry/query_bracket_interpolate_emit.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004342c8.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.geometry.interpolation import guarded_linear_interpolate
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        self.cells[idx] = float(v)


class _I32Mem:
    """Absolute-dword-addressed int memory (for raw pointer params)."""

    __slots__ = ("cells",)

    def __init__(self):
        self.cells = {}

    def __getitem__(self, addr):
        return self.cells.get(addr, 0)

    def __setitem__(self, addr, v):
        self.cells[addr] = int(v)


class _F64Mem:
    """Absolute-byte-addressed double memory (for the raw param_1)."""

    __slots__ = ("cells",)

    def __init__(self):
        self.cells = {}

    def __getitem__(self, addr):
        return self.cells.get(addr, 0.0)

    def __setitem__(self, addr, v):
        self.cells[addr] = float(v)


MEM32 = _I32Mem()                        # raw dword memory (param_4/5)
MEMD = _F64Mem()                         # raw double memory (param_1)

assembled_records_m1 = _SF64Arr(0x24EA9D8)  # @ 0x24ea9d8 (row source) (arena-backed: shared native array)
emit_region = _SF64Arr(0x24F8AD8)     # @ 0x24f8ad8 (emit records) (arena-backed: shared native array)
emit_region_p1 = _SF64Arr(0x24F8AE0)  # @ 0x24f8ae0 (trailing copy base) (arena-backed: shared native array)


class _F64:
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
linear_interp_result = _F64(0.0)         # @ 0x6027d0


def _interp(p1, p2, p3, p4, q):
    """One guarded_linear_interpolate(&p1,&p2,&p3,&p4,&q,&0x6027d0) call.

    The native passes addresses of caller locals for p1..p5 and the
    global 0x6027d0 for p6 (the only cell the callee writes)."""
    cell = [0.0]
    guarded_linear_interpolate([p1], [p2], [p3], [p4], [q], cell)
    linear_interp_result.value = cell[0]
    return cell[0]


def query_bracket_interpolate_emit(param_1: int, param_2: list,
                                   param_3: list, param_4: int,
                                   param_5: int, param_6: list,
                                   param_7: list, param_8: list) -> None:
    """Bracket-scan + interpolation emit pass (native 0x4342c8..0x4346a9)."""
    param_8[0] = 0
    row_stride = param_7[0] - 1            # local_c (elements per record row)
    scan_rows = param_3[0] - 1             # local_18
    outer_rows = param_2[0]                # local_1c
    if 0 < outer_rows:
        inner_cols = param_6[0]            # local_28
        row = 0                            # 0-based outer row
        while True:
            cols_left = inner_cols
            if 0 < inner_cols:
                col = 0                    # 0-based inner column
                while True:
                    query_addr = param_1 + 8 * row + 800 * col   # local_34
                    query = MEMD[query_addr]
                    row_start = MEM32[param_4 + 4 * row + 400 * col]
                    iVar6 = 1
                    if 0 < scan_rows:
                        r = 0              # 0-based scan row
                        rows_left = scan_rows
                        while True:
                            base = row_start + r * row_stride   # element of D8
                            if assembled_records_m1[base] <= query \
                                    < assembled_records_m1[base + 0x4b0]:
                                span = MEM32[param_5 + 4 * row
                                             + 400 * col] - row_start
                                if 0 < span:
                                    for m in range(span):
                                        local_14 = query
                                        s = base + m       # record element
                                        # call 1 -> in_ST2
                                        in_ST2 = _interp(
                                            assembled_records_m1[s + 0x12c0],
                                            assembled_records_m1[s],
                                            assembled_records_m1[s + 0x1c20],
                                            assembled_records_m1[s + 0x960],
                                            local_14)
                                        # call 2 -> in_ST3
                                        in_ST3 = _interp(
                                            assembled_records_m1[s + 0x2580],
                                            assembled_records_m1[s],
                                            assembled_records_m1[s + 12000],
                                            assembled_records_m1[s + 0x960],
                                            local_14)
                                        # call 3 -> in_ST4
                                        in_ST4 = _interp(
                                            assembled_records_m1[s + 6000],
                                            assembled_records_m1[s + 0x4b0],
                                            assembled_records_m1[s + 0x20d0],
                                            assembled_records_m1[s + 0xe10],
                                            local_14)
                                        # call 4 -> 0x6027d0
                                        _interp(
                                            assembled_records_m1[s + 0x2a30],
                                            assembled_records_m1[s + 0x4b0],
                                            assembled_records_m1[s + 0x3390],
                                            assembled_records_m1[s + 0xe10],
                                            local_14)
                                        query = local_14
                                        b = param_8[0]
                                        param_8[0] = param_8[0] + 1
                                        emit_region[b + 1] = local_14
                                        emit_region[b + 1201] = in_ST2
                                        emit_region[b + 3001] = in_ST3
                                        emit_region[b + 601] = local_14
                                        emit_region[b + 1501] = in_ST4
                                        emit_region[b + 3401] = \
                                            linear_interp_result.value
                                break
                            iVar6 = iVar6 + 1
                            r += 1
                            rows_left = rows_left - 1
                            if not (0 < rows_left):
                                break
                    col += 1
                    cols_left = cols_left - 1
                    if not (0 < cols_left):
                        break
            row += 1
            outer_rows = outer_rows - 1
            if not (0 < outer_rows):
                break
    # ==================================================================
    # 0x4345fd..0x434695: trailing backward copy + count fixup.
    # ==================================================================
    emit_count = param_8[0]
    if 0 < emit_count:
        front = 0                          # front cursor into emit_region_p1
        shifted = row_stride               # shifted cursor
        left = emit_count
        while True:
            emit_region_p1[front - 900] = emit_region_p1[front]
            emit_region_p1[front - 600] = emit_region_p1[front + 0x960]
            emit_region_p1[front - 300] = emit_region_p1[front + 0x12c0]
            emit_region_p1[front - 827] = emit_region_p1[front + 600]
            emit_region_p1[front - 525] = emit_region_p1[front + 3000]
            emit_region_p1[front - 225] = emit_region_p1[front + 0x1518]
            emit_region_p1[front - 750] = emit_region_p1[shifted]
            emit_region_p1[front - 450] = emit_region_p1[shifted + 0x960]
            emit_region_p1[front - 150] = emit_region_p1[shifted + 0x12c0]
            emit_region_p1[front - 675] = emit_region_p1[shifted + 600]
            emit_region_p1[front - 375] = emit_region_p1[shifted + 3000]
            emit_region_p1[front - 75] = emit_region_p1[shifted + 0x1518]
            front += 1
            shifted += 1
            left -= 1
            if not (0 < left):
                break
    param_8[0] = emit_count - row_stride
    return


FUN_004342c8 = query_bracket_interpolate_emit  # legacy alias (FUN_00432360)
