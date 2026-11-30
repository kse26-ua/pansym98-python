"""column_pack_resample_emit (FUN_00434713) — readable translation of
Pansym98.exe code at 0x434713.

Native address range: 0x434713 .. 0x434cc3 (exclusive end), 1456 addresses,
34 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00434713(int *param_1, int *param_2,
                   int *param_3, int *param_4, int param_5, int param_6,
                   int *param_7, int *param_8)  [cdecl]
Callers:           0x432360.
Callees:           even_arc_resample_curve (0x434cc3, this batch),
                   decimate_and_resample_curve (0x42acaa, polished).

Semantics: per outer row and per column, pack the column's source records
into the 0x602180/0x6024a0 scratch records (from assembled_records for the
last column, from record_family_05 for interior columns, with the cap
record taken from record_family_04/06/08/10/12 or packed_lab_d /
assembled_records_m1), then — gated on *param_4 — resample the scratch
pair (even_arc_resample_curve when *param_4 == 1,
decimate_and_resample_curve when *param_4 == 2) and emit the
resampled records into emit_region.  Finishes with the trailing backward
copy of the last records and the count fixup *param_8 -= row_records-1.

Translation notes (carried from the raw):
- Count gates verified against the listing: local_48 = (*param_4 < 3)
  (SETL), local_4c = (*param_4 != 1), local_50 = (*param_4 != 2) (SETNZ);
  even_arc_resample_curve is called iff local_4c == 0 and
  decimate_and_resample_curve iff local_50 == 0, both inside
  `local_48 != 0` (JZ 0x434baf skip).
- param_5/param_6 are raw dword addresses; modelled as an absolute-
  addressed int cell table (MEM32). local_3c advances one dword per
  column: address param_5 + (row-1)*400 + (col-1)*4.
- The 0x602180/0x6024a0 scratch records use the same 0x64-element field
  stride as the FUN_0042b357 copies; the cap record carries the
  CONCAT44(uStack_58, local_5c) dword pair, i.e. the double read from
  0x24ee218/0x24ea9d8 at index DAT_006027c8.
- The trailing block copies the 0x24f8ae0 records BACKWARD into the
  negative-offset slots (element offsets -900/-600/-300/-827/-525/-225
  from the front cursor and -750/-450/-150/-675/-375/-75 from the
  local_14-shifted cursor), then *param_8 -= local_14.
- Unrolled-by-4 loops modelled as range loops (store indices verified
  against the pseudo, which matches the verified idiom).
- float10 modelled as binary64.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_00434713.py`` to
``pansym/geometry/column_pack_resample_emit.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00434713.py``
is now a module-alias transition shim resolving to this
module object."""

try:
    from pansym.geometry.interpolation import even_arc_resample_curve  # native 0x434cc3 (this batch)
except ImportError:
    def even_arc_resample_curve(*args):
        raise NotImplementedError(
            "FUN_00434cc3 (0x434cc3) is a pending export")
from pansym.geometry.decimate_and_resample_curve import decimate_and_resample_curve  # native 0x42acaa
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


class _View:
    """Element-shifted view of an _F64Arr (for &base[1] callee args)."""

    __slots__ = ("arr", "off")

    def __init__(self, arr, off):
        self.arr = arr
        self.off = off

    def __getitem__(self, idx):
        return self.arr[self.off + idx]

    def __setitem__(self, idx, v):
        self.arr[self.off + idx] = v


MEM32 = _I32Mem()                        # raw-addressed dword memory

assembled_records_m1 = _SF64Arr(0x24EA9D8)   # @ 0x24ea9d8 (arena-backed: shared native array)
assembled_records = _SF64Arr(0x24EA9E0)         # @ 0x24ea9e0 (arena-backed: shared native array)
record_family_04 = _SF64Arr(0x24EE220)   # @ 0x24ee220 (0x24ee218 = elem -1) (arena-backed: shared native array)
record_family_05 = _SF64Arr(0x24EF4E0)   # @ 0x24ef4e0 (0x24ef4d8 = elem -1) (arena-backed: shared native array)
record_family_06 = _SF64Arr(0x24F07A0)   # @ 0x24f07a0 (0x24f0798 = elem -1) (arena-backed: shared native array)
record_family_08 = _SF64Arr(0x24F2D20)   # @ 0x24f2d20 (0x24f2d18 = elem -1) (arena-backed: shared native array)
record_family_10 = _SF64Arr(0x24F52A0)   # @ 0x24f52a0 (0x24f5298 = elem -1) (arena-backed: shared native array)
record_family_12 = _SF64Arr(0x24F7820)   # @ 0x24f7820 (0x24f7818 = elem -1) (arena-backed: shared native array)
emit_region = _SF64Arr(0x24F8AD8)             # @ 0x24f8ad8 (arena-backed: shared native array)
emit_region_p1 = _SF64Arr(0x24F8AE0)       # @ 0x24f8ae0 (arena-backed: shared native array)
packed_record_scratch_a = _SF64Arr(0x602180)  # @ 0x602180 (arena-backed: shared native array)
packed_record_scratch_b = _SF64Arr(0x6024A0)  # @ 0x6024a0 (arena-backed: shared native array)


class _Cell32:
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = int(value)


last_written_record_index = _Cell32(0)   # @ 0x6027c8 (last written index)


def column_pack_resample_emit(param_1: list, param_2: list, param_3: list,
                              param_4: list, param_5: int, param_6: int,
                              param_7: list, param_8: list) -> None:
    """Column pack + gated resample + emit pass (native 0x434713..0x434cc3)."""
    row_records = param_3[0]               # local_10
    local_14 = row_records - 1
    columns_total = param_1[0]             # local_1c
    scan_rows = param_2[0] - 1             # local_18
    outer_rows = param_7[0]                # local_20
    if 0 < outer_rows:
        row_base_off = (columns_total - 2) * scan_rows   # local_28
        col_dword_off = 400                  # local_24
        a2c_off = row_base_off               # element offset into assembled_records
        while True:                            # outer rows
            cols_left = columns_total        # local_34
            col = 1                          # local_38
            if 0 < columns_total:
                local_44 = 0
                do_resample = 1 if param_4[0] < 3 else 0      # local_48
                not_kind1 = 1 if param_4[0] != 1 else 0       # local_4c
                is_kind2 = 1 if param_4[0] != 2 else 0        # local_50
                while True:                    # inner columns
                    packed_count = [0]         # local_c
                    iVar4 = MEM32[param_5 + col_dword_off - 400
                                  + (col - 1) * 4]
                    n = (MEM32[param_6 + col_dword_off - 400
                                + (col - 1) * 4] - 1) - iVar4 + 1
                    if col == columns_total:
                        # ---------------- last column: copy from the
                        # assembled_records row region (elements +0xe0f...)
                        if 0 < n:
                            iVar6 = row_base_off + iVar4
                            for m in range(n):
                                last_written_record_index.value = iVar6
                                s = a2c_off + iVar4 + 0xe0f + m
                                packed_record_scratch_a[1 + m] = \
                                    assembled_records[s]
                                packed_record_scratch_b[1 + m] = \
                                    assembled_records[s + 0x960]
                                iVar6 += 1
                            # native local_c advances 1 per record (net n)
                            packed_count[0] = n
                        iVar4 = last_written_record_index.value
                        packed_count[0] = packed_count[0] + 1
                        cap_val = record_family_04[iVar4 - 1]   # 0x24ee218 pair
                        packed_record_scratch_a[packed_count[0]] = \
                            record_family_08[iVar4 - 1]
                        packed_record_scratch_b[packed_count[0]] = \
                            record_family_12[iVar4 - 1]
                    else:
                        # ---------------- interior column: copy from the
                        # record_family_05 region (element -1 + iVar4 + local_44)
                        if 0 < n:
                            iVar6 = local_44 + iVar4
                            for m in range(n):
                                last_written_record_index.value = iVar6
                                s = -1 + iVar4 + local_44 + m
                                packed_record_scratch_a[1 + m] = \
                                    record_family_05[s]
                                packed_record_scratch_b[1 + m] = \
                                    record_family_05[s + 0x960]
                                iVar6 += 1
                            packed_count[0] = n
                        iVar4 = last_written_record_index.value
                        packed_count[0] = packed_count[0] + 1
                        cap_val = assembled_records_m1[iVar4]
                        packed_record_scratch_a[packed_count[0]] = \
                            record_family_06[iVar4 - 1]
                        packed_record_scratch_b[packed_count[0]] = \
                            record_family_10[iVar4 - 1]
                    # ---------------- resample + emit (gated by *param_4)
                    if do_resample != 0:
                        stations = [row_records]               # local_54
                        if not_kind1 == 0:
                            even_arc_resample_curve(
                                _View(packed_record_scratch_a, 1),
                                _View(packed_record_scratch_b, 1),
                                packed_count, stations)
                        if is_kind2 == 0:
                            decimate_and_resample_curve(
                                _View(packed_record_scratch_a, 1),
                                _View(packed_record_scratch_b, 1),
                                packed_count, stations)
                        if 0 < local_14:
                            left = local_14
                            scratch_elem = 0                   # scratch_a elem
                            while True:
                                b = param_8[0]
                                emit_region[b + 1] = cap_val
                                emit_region[b + 601] = cap_val
                                emit_region[b + 1201] = \
                                    packed_record_scratch_a[1 + scratch_elem]
                                emit_region[b + 1501] = \
                                    packed_record_scratch_a[2 + scratch_elem]
                                emit_region[b + 3001] = \
                                    packed_record_scratch_a[100 + scratch_elem]
                                emit_region[b + 3401] = \
                                    packed_record_scratch_a[0x65 + scratch_elem]
                                param_8[0] = param_8[0] + 1
                                scratch_elem += 1
                                left -= 1
                                if not (0 < left):
                                    break
                    # ---------------- column tail
                    col = col + 1
                    local_44 = scan_rows + local_44
                    cols_left = cols_left - 1
                    if not (0 < cols_left):
                        break
            # ---------------- outer tail
            col_dword_off = col_dword_off + 400
            outer_rows = outer_rows - 1
            if not (0 < outer_rows):
                break
    # ==================================================================
    # 0x434c0d..0x434c88: trailing backward copy + count fixup.
    # ==================================================================
    emit_count = param_8[0]
    if 0 < emit_count:
        front = 0                              # front cursor into emit_region_p1
        shifted = local_14                     # shifted cursor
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
            shifted += 1
            front += 1
            left -= 1
            if not (0 < left):
                break
    param_8[0] = emit_count - local_14
    return


FUN_00434713 = column_pack_resample_emit  # legacy alias (FUN_00432360)
