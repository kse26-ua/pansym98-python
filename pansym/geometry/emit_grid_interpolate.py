"""emit_grid_interpolate (FUN_00440def) — readable translation of
Pansym98.exe code at 0x440def.

Native address range: 0x440def .. 0x441498 (exclusive end), 1705 addresses,
51 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00440def()  [unknown; body shows
                   void FUN_00440def(int *param_1, int *param_2,
                   int *param_3, int *param_4, double *param_5)]
Callers:           0x43b8a1, 0x42b357, 0x435e68.
Callees:           math_wait_stub_op20 (0x44c133, polished — WAIT stub,
                   ST0-preserving, modelled inline);
                   guarded_linear_interpolate (0x4346ae, polished);
                   three_axis_point_rotation (0x42aa02, polished);
                   FUN_0044360d (0x44360d, pending).

Semantics:
  Emit-grid interpolation between panel sections.  Pre-rotates four
  column triples of running_element_index (0x24ea9d8) through
  three_axis_point_rotation about the pivot built from
  row_summary_first_x (0x63f380), then for each of local_8 column steps
  interpolates the x-side and z-side grids (guarded_linear_interpolate
  with the 1e-5 equality-edge match gates verified against the assembly)
  writing the two half-grids into emit_region (0x24f8ad8), and finishes
  with the 12-destination copy loop plus a second rotation pass.

Constants:         double@0x47ab50 = 0.0, double@0x47ab10 = 1e-5,
                   double@0x47ab30 = UNRESOLVED runtime value.
Translation notes (preserved verbatim from the raw translation):
- VERIFIED DIVERGENCE (equality-edge): the match gates of both inner
  loops use FCOMP + AND AH,0x41 + JNP, i.e. the match arm runs iff
  ST0 <= source ORDERED (equality included; unordered falls through).
  Ghidra renders the strict `x < y != (x == y)` idiom for all three
  sub-tests (fVar7 vs in_ST4, |fVar7-in_ST4| vs in_ST5,
  |fVar7-fVar6| vs in_ST5).  Translated per ASSEMBLY with <=.
  The first conjunct (FCOMP fVar6 + AND AH,0x5 + JNZ advance) is an
  exact match: advance iff fVar7 < fVar6 or unordered, i.e. the match
  arm requires fVar6 <= fVar7 ordered -- Ghidra correct there.
- FUN_0044c133 is a WAIT stub (per iteration-10 finding: it preserves
  ST0), so local_24 = _DAT_0063f3a8 - _DAT_0063f390 (the value at the
  call); translated directly, independent of the callee module.
- The emit region accesses are all views of the shared running_element_index
  / emit_region arrays (family bases 600 elem apart, see FUN_0042f99e and
  FUN_00435e68 headers): pdVar3 fields at
  running_element_index[4800+local_30+...] (first loop) and
  [6000+local_30+...] (second loop); pdVar5 at
  emit_region[local_30 + {0,2400,4800}] and [1200+local_30 + ...];
  pdVar4 at emit_region[600+local_30-local_28 + ...] and
  [1800+local_30-local_28 + ...].  Callers/tests may inject shared
  arrays into this module's namespace (running_element_index / emit_region).
- The shared 0x1dc3240..0x1dc3280 block is injected into
  three_axis_point_rotation's module namespace at each call (same idiom
  as FUN_0042b357/2f99e).
- The final 12-destination copy loop maps
  emit_region[1+k+{2400,4800,600,3000,5400,1200,3600,6000,4200,6600,1800}]
  onto emit_region[1+k-{7200,4800,2400,6600,4200,1800,6000,3600,1200,
  5400,3000,600}] (elem offsets; twelve destinations/sources per the
  pseudo lines 220-231, translated literally below).
- float10 modelled as binary64.


Moved from the flat ``port_sync/FUN_00440def.py`` to
``pansym/geometry/emit_grid_interpolate.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00440def.py``
is now a module-alias transition shim resolving to this
module object."""

try:
    from pansym.geometry.interpolation import guarded_linear_interpolate as _interp
    from pansym.geometry.interpolation import FUN_004346ae  # legacy alias of the same
except ImportError:
    def FUN_004346ae(*args):
        raise NotImplementedError("FUN_004346ae (0x4346ae) pending export")
try:
    from pansym.geometry.three_axis_point_rotation import three_axis_point_rotation as _rotate
    from pansym.geometry.three_axis_point_rotation import FUN_0042aa02  # legacy alias of the same
except ImportError:
    def FUN_0042aa02(*args):
        raise NotImplementedError("FUN_0042aa02 (0x42aa02) pending export")
try:
    from pansym.geometry.strip_even_field_box_smooth import FUN_0044360d  # native 0x44360d (pending)
except ImportError:
    def FUN_0044360d(*args):
        raise NotImplementedError("FUN_0044360d (0x44360d) is a pending export")

import pansym.geometry.three_axis_point_rotation as _M_2AA02
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

C_ZERO = 0.0             # double @ 0x47ab50
C_1EM5 = 1e-05           # double @ 0x47ab10
C_47AB30 = 0.0           # double @ 0x47ab30 (UNRESOLVED runtime value)


class _F64:
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float):
        self.cells[idx] = float(v)


class _Pair8:
    """8-byte slot as two dwords (lo, hi) plus a double view."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = lo
        self.hi = hi

    def as_double(self) -> float:
        import struct
        return struct.unpack("<d", struct.pack("<ii", self.lo, self.hi))[0]

    def set_double(self, v: float):
        import struct
        self.lo, self.hi = struct.unpack("<ii", struct.pack("<d", float(v)))


running_element_index = _SF64Arr(0x24EA9D8)  # @ 0x24ea9d8 (arena-backed: shared native array)
                                 # (emit records; views:
                                 # 0x24ea9e0=[1+k], 0x24ebca0=[601+k],
                                 # 0x24ecf60=[1201+k], 0x24ee220=[1801+k],
                                 # 0x24ef4e0=[2401+k], 0x24f07a0=[3001+k],
                                 # 0x24f1a60=[3601+k], 0x24f2d20=[4201+k],
                                 # 0x24f3fe0=[4801+k], 0x24f52a0=[5401+k],
                                 # 0x24f6560=[6001+k], 0x24f7820=[6601+k])
emit_region = _SF64Arr(0x24F8AD8)  # @ 0x24f8ad8 (y-side strip; views: (arena-backed: shared native array)
                                 # 0x24f8ae0=[1+k], 0x24f9d98=[600+k],
                                 # 0x24fb058=[1200+k], 0x24fc318=[1800+k],
                                 # 0x24fd5d8=[2400+k], 0x24fe898=[3000+k],
                                 # 0x24ffb58=[3600+k], 0x2500e18=[4200+k],
                                 # 0x25020d8=[4800+k], 0x2503398=[5400+k],
                                 # 0x2504658=[6000+k], 0x2505918=[6600+k])
row_summary_first_x = _SF64Arr(0x63F380)  # @ 0x63f380 ([j]; (arena-backed: shared native array)
                                 # 0x63f390=[2], 0x63f3a8=[5])
interp_out_cell = _SF64(0x600308)         # @ 0x600308 (guarded_linear_interpolate (arena-backed: shared native cell)
                                 # out-cell)


def _share_1dc32():
    # Inject this module's 0x1dc3240..0x1dc3280 block into
    # three_axis_point_rotation's namespace (idiom from FUN_0042b357 /
    # FUN_0042f99e; direction: this function WRITES the block before each
    # rotation call).
    M = _M_2AA02
    for name in ("_DAT_01dc3240", "_DAT_01dc3248", "_DAT_01dc3250",
                 "_DAT_01dc3258", "_DAT_01dc3260", "_DAT_01dc3268",
                 "_DAT_01dc3270", "_DAT_01dc3278", "_DAT_01dc3280"):
        setattr(M, name, globals()[name])
    return M


# Late-bound shared block cells (resolved at first call; tests may
# pre-populate either module's namespace).
_DAT_01dc3240 = _Pair8()
_DAT_01dc3248 = _Pair8()
_DAT_01dc3250 = _Pair8()
_DAT_01dc3258 = _F64()
_DAT_01dc3260 = _F64()
_DAT_01dc3268 = _F64()
_DAT_01dc3270 = _F64()
_DAT_01dc3278 = _F64()
_DAT_01dc3280 = _F64()


def emit_grid_interpolate(param_1, param_2, param_3, param_4,
                          param_5) -> None:
    """Native 0x440def..0x441497.  See module docstring for semantics."""
    span_minus_1 = param_3[0] + -1         # local_c
    column_count = param_4[0]              # local_18
    col_minus_1 = column_count + -1        # local_1c
    steps_total = param_2[0] + -1          # local_8
    cell8 = [steps_total]
    FUN_0044360d(param_1, cell8)
    steps_total = cell8[0]
    # 0x440e42: FUN_0044c133 is a WAIT stub -> ST0 at the call:
    fVar6 = row_summary_first_x[5] - row_summary_first_x[2]
    pivot_span = fVar6                     # local_24
    _DAT_01dc3240.set_double(C_ZERO)
    _DAT_01dc3248.set_double(C_ZERO)
    _DAT_01dc3250.set_double(C_ZERO)
    _DAT_01dc3258.value = row_summary_first_x[0]
    _DAT_01dc3260.value = row_summary_first_x[1]
    _DAT_01dc3268.value = row_summary_first_x[2]
    _DAT_01dc3270.value = -pivot_span
    _DAT_01dc3278.value = C_ZERO
    _DAT_01dc3280.value = C_ZERO
    _share_1dc32()
    FUN_0042aa02(param_1, _View(running_element_index, 1),
                 _View(running_element_index, 2401),
                 _View(running_element_index, 4801))
    FUN_0042aa02(param_1, _View(running_element_index, 601),
                 _View(running_element_index, 3001),
                 _View(running_element_index, 5401))
    FUN_0042aa02(param_1, _View(running_element_index, 1201),
                 _View(running_element_index, 3601),
                 _View(running_element_index, 6001))
    FUN_0042aa02(param_1, _View(running_element_index, 1801),
                 _View(running_element_index, 4201),
                 _View(running_element_index, 6601))
    local_28 = steps_total
    steps_left = steps_total               # local_2c
    col_i = 1                              # local_30
    if 0 < steps_total:
        top_i = 1                          # &running_element_index [1+k]
        has_columns = 1 if column_count < 1 else 0    # local_3c
        stride = steps_total               # local_40 (stride in elems)
        tail_base = 5401 + (span_minus_1 + -1) * steps_total  # [5401+k] base
        while True:  # steps_left iterations
            fVar8 = running_element_index[4800 + top_i]   # [4801+k]
            inner_left = column_count                     # local_44
            fVar9 = running_element_index[tail_base]      # *tail_base
            cell_i = 1                                    # local_48
            if has_columns == 0:
                p5_i = 0                                  # param_5 index
                p5_base = 5400 + col_i                    # emit_region base
                p4_base = 600 + col_i - local_28          # emit_region base
                while True:  # inner_left iterations
                    fVar7 = (fVar9 - fVar8) * param_5[p5_i] + fVar8
                    if 0 < span_minus_1:
                        p3 = 4800 + col_i                 # pdVar3 elem base
                        scan_left = span_minus_1
                        while True:  # scan_left iterations
                            fVar6 = running_element_index[p3]
                            in_ST4 = running_element_index[p3 + 600]
                            in_ST5 = abs(fVar6 - in_ST4) * C_1EM5
                            matched = False
                            # sub-test 1: advance iff fVar7 < fVar6 or
                            # unordered (JNZ) -> match needs
                            # fVar6 <= fVar7 ordered
                            if fVar6 <= fVar7:
                                # sub-test 2 (JNP -> <= ordered):
                                if fVar7 <= in_ST4:
                                    matched = True
                            if not matched:
                                if abs(fVar7 - in_ST4) <= in_ST5:
                                    matched = True
                            if not matched:
                                if abs(fVar7 - fVar6) <= in_ST5:
                                    matched = True
                            if matched:
                                query = [fVar7]
                                lo_c = [running_element_index[p3 - 4800]]
                                hi_c = [running_element_index[p3 - 4200]]
                                hi_s = [running_element_index[p3 + 600]]
                                lo_s = [running_element_index[p3]]
                                out6 = [interp_out_cell.value]
                                FUN_004346ae(lo_c, lo_s, hi_c,
                                             hi_s, query, out6)
                                interp_out_cell.value = out6[0]
                                in_ST4b = interp_out_cell.value
                                lo_c = [running_element_index[p3 - 2400]]
                                hi_c = [running_element_index[p3 - 1800]]
                                FUN_004346ae(lo_c, lo_s, hi_c,
                                             hi_s, query, out6)
                                interp_out_cell.value = out6[0]
                                fVar7 = query[0]
                                if cell_i != column_count:
                                    emit_region[p5_base] = in_ST4b
                                    emit_region[p5_base + 2400] = \
                                        interp_out_cell.value
                                    emit_region[p5_base + 4800] = query[0]
                                if cell_i != 1:
                                    emit_region[p4_base] = in_ST4b
                                    emit_region[p4_base + 2400] = \
                                        interp_out_cell.value
                                    emit_region[p4_base + 4800] = query[0]
                                break
                            p3 += stride
                            scan_left = scan_left + -1
                            if not (0 < scan_left):
                                break
                    cell_i = cell_i + 1
                    p5_i = p5_i + 1
                    p5_base += stride
                    p4_base += stride
                    inner_left = inner_left + -1
                    if not (0 < inner_left):
                        break
            # ---- second inner loop (0x4411e7..): the 0x4b0 fields
            cell_i = 1
            in_ST2 = running_element_index[top_i + 6000]  # [4801+k]+1200
            in_ST3 = running_element_index[tail_base + 1200]
            inner_left = column_count
            if has_columns == 0:
                p5_i = 0
                p5_base = 1200 + col_i
                p4_base = 1800 + col_i - local_28
                while True:  # inner_left iterations
                    fVar7 = (in_ST3 - in_ST2) * param_5[p5_i] + in_ST2
                    if 0 < span_minus_1:
                        p3 = 6000 + col_i
                        scan_left = span_minus_1
                        while True:  # scan_left iterations
                            fVar6 = running_element_index[p3]
                            in_ST4 = running_element_index[p3 + 600]
                            in_ST5 = abs(fVar6 - in_ST4) * C_47AB30
                            matched = False
                            if fVar6 <= fVar7:
                                if fVar7 <= in_ST4:
                                    matched = True
                            if not matched:
                                if abs(fVar7 - in_ST4) <= in_ST5:
                                    matched = True
                            if not matched:
                                if abs(fVar7 - fVar6) <= in_ST5:
                                    matched = True
                            if matched:
                                query = [fVar7]
                                lo_c = [running_element_index[p3 - 4800]]
                                hi_c = [running_element_index[p3 - 4200]]
                                hi_s = [running_element_index[p3 + 600]]
                                lo_s = [running_element_index[p3]]
                                out6 = [interp_out_cell.value]
                                FUN_004346ae(lo_c, lo_s, hi_c,
                                             hi_s, query, out6)
                                interp_out_cell.value = out6[0]
                                in_ST4b = interp_out_cell.value
                                lo_c = [running_element_index[p3 - 2400]]
                                hi_c = [running_element_index[p3 - 1800]]
                                FUN_004346ae(lo_c, lo_s, hi_c,
                                             hi_s, query, out6)
                                interp_out_cell.value = out6[0]
                                fVar7 = query[0]
                                if cell_i != column_count:
                                    emit_region[p5_base] = in_ST4b
                                    emit_region[p5_base + 2400] = \
                                        interp_out_cell.value
                                    emit_region[p5_base + 4800] = query[0]
                                if cell_i != 1:
                                    emit_region[p4_base] = in_ST4b
                                    emit_region[p4_base + 2400] = \
                                        interp_out_cell.value
                                    emit_region[p4_base + 4800] = query[0]
                                break
                            p3 += stride
                            scan_left = scan_left + -1
                            if not (0 < scan_left):
                                break
                    cell_i = cell_i + 1
                    p5_i = p5_i + 1
                    p5_base += stride
                    p4_base += stride
                    inner_left = inner_left + -1
                    if not (0 < inner_left):
                        break
            col_i = col_i + 1
            top_i = top_i + 1
            tail_base = tail_base + 1
            steps_left = steps_left + -1
            if not (0 < steps_left):
                break
    total = col_minus_1 * local_28
    param_1[0] = total
    # final 12-destination copy loop over emit_region (0x441375..)
    if 0 < total:
        for k in range(total):
            b = 1 + k
            emit_region[b - 7200] = emit_region[b]       # [-0x1c20]
            emit_region[b - 4800] = emit_region[b + 2400]
            emit_region[b - 2400] = emit_region[b + 4800]
            emit_region[b - 6600] = emit_region[b + 600]
            emit_region[b - 4200] = emit_region[b + 3000]
            emit_region[b - 1800] = emit_region[b + 5400]
            emit_region[b - 6000] = emit_region[b + 1200]
            emit_region[b - 3600] = emit_region[b + 3600]
            emit_region[b - 1200] = emit_region[b + 6000]
            emit_region[b - 5400] = emit_region[b + 4200]
            emit_region[b - 3000] = emit_region[b + 6600]
            emit_region[b - 600] = emit_region[b + 1800]
    _DAT_01dc3270.value = pivot_span
    FUN_0042aa02(param_1, _View(running_element_index, 1),
                 _View(running_element_index, 2401),
                 _View(running_element_index, 4801))
    FUN_0042aa02(param_1, _View(running_element_index, 601),
                 _View(running_element_index, 3001),
                 _View(running_element_index, 5401))
    FUN_0042aa02(param_1, _View(running_element_index, 1201),
                 _View(running_element_index, 3601),
                 _View(running_element_index, 6001))
    FUN_0042aa02(param_1, _View(running_element_index, 1801),
                 _View(running_element_index, 4201),
                 _View(running_element_index, 6601))
    return


class _View:
    """Element-shifted view of an _F64Arr (for &base[k] callee args)."""

    __slots__ = ("arr", "off")

    def __init__(self, arr, off: int):
        self.arr = arr
        self.off = off

    def __getitem__(self, idx: int) -> float:
        return self.arr[self.off + idx]

    def __setitem__(self, idx: int, v: float):
        self.arr[self.off + idx] = float(v)


FUN_00440def = emit_grid_interpolate  # legacy alias
