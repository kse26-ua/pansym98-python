"""segments (panel_segment_merge_build, FUN_00427bc1) — readable translation of
Pansym98.exe code at 0x427bc1.

Native address range: 0x427bc1 .. 0x42aa02 (exclusive end), 11841 addresses,
300 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00427bc1()  [cdecl]
Callers:           0x427070 (input_card_dispatch_driver).
Callees:           FUN_004338c5 (0x4338c5, pending — this stream, batch 7
                   raw translated); formatted_write (0x444f80, pending
                   export); write_record_value (0x4455e0, pending export);
                   FUN_00444ae2 (0x444ae2, pending — other stream);
                   FUN_0043f39f (0x43f39f, pending — other stream);
                   FUN_0043a928 (0x43a928, pending — other stream);
                   FUN_0043a944 (0x43a944, pending — other stream).
Semantics:         panel/segment merge build, four sections:
                   (1) per-row panel fill of panel_array from the geometry
                   planes (uniform-panel branch when |row offset| <= 1e-4,
                   per-record branch otherwise with the row_flag_table
                   side-offset adds and the end-record wrap stores);
                   (2) per-point FUN_004338c5 engine pass feeding
                   engine_arg_block and storing its results back into
                   panel_array;
                   (3) per-row point-merge pass: scans existing panels
                   (epsilon 1e-5 on all three coordinates) or creates new
                   ones (FUN_0043a928 / FUN_0043a944 + FUN_0043f39f), marks
                   the element_records_* point->panel maps, runs the
                   kind-4/kind-5 interior fill with the pi/4 angle fan,
                   and handles the FUN_00444ae2 single-point anchors;
                   (4) trailing per-row anchor pass for the enabled rows,
                   then the summary write of link_record_count /
                   iteration_continue_flag and the report.
Constants:         double@0x47ab50 = 0.0, double@0x47ab40 = 1.0,
                   double@0x47ab10 = 1e-5, double@0x47ac20 = 1e-4,
                   double@0x47acc0 = 0.78539818535... (pi/4 as float),
                   double@0x47abd8 = 100.0 (== CONCAT44(0x47abdc,0x47abd8)),
                   token _Pair8(0, 0x26c5b4c) (Ghidra: 5.419870135481287e-297).
Globals (native address in comments; registry names reused):
  int32 cells:
    group_size_table @ 0x24e2e00        row count (registry)
    panel_merge_mode @ 0x26c5de8        mode flag (!=0 selects kind reuse)
    segment_total_count @ 0x26c58e8     panel count (registry)
    record_increment @ 0x675538         record increment
    arg_kind @ 0x603f30                 kind / selector global
    arg_index @ 0x603f34
    arg_row_ref @ 0x603f38
    arg_count @ 0x603f3c
    arg_x_shadow @ 0x603f2c             shadow dword of arg_x
    arg_y_shadow @ 0x603f24             shadow dword of arg_y
    arg_z_shadow @ 0x603f1c             shadow dword of arg_z
    net_geom_head_a @ 0x2673900         dword heads of network_geometry
    net_geom_head_b @ 0x2673904
    plane04_head_a @ 0x26832e0          dword heads (geometry_plane_04 fam.)
    plane04_head_b @ 0x26832e4
    plane10_head_a @ 0x2692cc0          dword heads (geometry_plane_10 fam.)
    plane10_head_b @ 0x2692cc4
  f64 cells:
    pass_count_total @ 0x26c5d48        *100.0 uniform-panel width (registry)
    arg_x @ 0x603f28                    x argument
    arg_y @ 0x603f20                    y argument
    arg_z @ 0x603f18                    z argument
    angle_scratch @ 0x676818            scratch result global (pi/4 fan)
  i32 tables:
    row_point_counts @ 0x24e2e04        row records: [k], [k+0x21c], [k+0x4ec]
    row_merge_flags @ 0x24e3670
    row_point_counts_b @ 0x24e3674
    row_type_flags @ 0x24e4480
    segment_enable_flags @ 0x1e05b04
    iteration_continue_flag @ 0x26080c0
    iteration_scan_table @ 0x26080c4    scan table
    network_type_selectors @ 0x2608158  flag table (0 / 0x28 / 0x32 / ...)
    seg_start_index @ 0x2608540
    panel_index_table @ 0x2608544       panel index table
    seg_end_index @ 0x2608928
    seg_mode_flag @ 0x2608d10
    link_record_count @ 0x26090fc
    aux_index_table @ 0x2609100
    row_type_table @ 0x66d21c           per-row type (-1 anchor marker)
    row_flag_table @ 0x66d220           per-row flag
    element_records_a @ 0x1dc6fdc       point->panel map, x side (registry)
    element_records_c @ 0x1dc8f18       point->panel map, y side
    element_records_b @ 0x1dcae54       (registry)
    element_records_d @ 0x1dcafe4
    segment_bounds @ 0x26c5b4c          token target table (registry)
  f64 tables:
    geometry_plane_02 @ 0x267b5e8       point x coords (registry)
    geometry_plane_03 @ 0x267f460       point x coords, alt set (registry)
    geometry_plane_06 @ 0x268afc8       point y coords (registry)
    geometry_plane_07 @ 0x268ee40       point y coords, alt set (registry)
    geometry_plane_10 @ 0x269a9a8       point z coords (registry)
    geometry_plane_11 @ 0x269e820       point z coords, alt set (registry)
    wake_seg_geometry @ 0x255fcf0       panel x table (registry)
    wake_vertex_y @ 0x2573570           panel y table (registry)
    wake_vertex_z @ 0x2586df0           panel z table (registry)
    source_block_600 @ 0x675540         600-double source block
    record_source_rows @ 0x65c418       record source, 15-field rows
    zero_fill_block_60 @ 0x603ea0       zero-fill block
    panel_array @ 0x6703f8              big panel array, stride 8/point
    input_panel_array @ 0x6707d0        input panel array
    wake_point_x0 @ 0x1dc4258
    wake_point_x1 @ 0x1dc4578
    wake_point_y0 @ 0x1dc4ed8
    wake_point_y1 @ 0x1dc51f8
    wake_point_z0 @ 0x1dc5b58
    wake_point_z1 @ 0x1dc5e78
    row_offset_table @ 0x65c9c0
    engine_arg_block @ 0x65c360         FUN_004338c5 argument block
Translation notes (preserved verbatim from the raw translation):
- Ghidra dword access convention: x._0_4_ = low dword = ._lo, x._4_4_ = high
  dword = ._hi; CONCAT44(hi, lo) builds the 8-byte cell (._hi, ._lo).
- All epsilon-scan loops (AND AH,0x5 + JZ/JZ/JNZ: native 0x428d1c / 0x4291c0 /
  0x429a38 / 0x42a65c), epsilon OR-gates (AND AH,0x5 + JP/JP/JNP: native
  0x428dcb / 0x429ae7), and the 0x28/0x32 flag stores (AND AH,0x41 + JZ:
  native 0x428a35 / 0x429771) were verified against the address-annotated
  instruction listing: Ghidra's pseudo polarity is CORRECT at every one
  (scan-fill iff all three |diff| < 1e-5; create-new iff any |diff| >= 1e-5;
  flag store iff |value| > 1e-5 strictly).  In every scan loop a match jumps
  OVER the corresponding create-new block (modelled with _matched flags).
- VERIFIED DIVERGENCE at the second x-side scan gate (native 0x4299b8-
  0x4299f3, Ghidra pseudo ~line 1138): the native enters the existing-panel
  scan iff NOT(local_c == arg_row_ref && (iVar13 == 2 || iVar13 == 3))
  && 0 < local_10.  Ghidra renders `(local_c != arg_row_ref ||
  (local_44 != 3 && bVar22))` where the reused bool slot bVar22 ([EBP-0x4c],
  stored at 0x428c69 as SETZ(iVar13 == 2)) is mis-associated with the
  earlier bVar22 := (local_44 != 2).  Translated PER ASSEMBLY.
- VERIFIED at 0x4295bb: the y-side kind-5 block gate matches Ghidra
  (enter iff row_type_table[local_c] != -1 && local_c == arg_row_ref &&
  panel_merge_mode != 0 && (iVar13 == 2 || iVar13 == 3)).
- The 20-field record copies (native e.g. 0x428a88-0x428bed, 8 identical
  sites) use source strides {0,100,200,300,400,500} doubles from
  source_block_600 and destination strides {0,10000,...,50000} doubles from
  wake_seg_geometry+iVarN; Ghidra's typed indices match this geometry
  exactly (the LEA +0x20/+0x8 steps between FLD and FSTP account for the
  printed displacements).
- Token at pseudo line ~439: _Pair8(lo=0, hi=0x26c5b4c); the .hi dword is a
  walking dword pointer into segment_bounds (+1 per scan iteration; reads
  [ptr] and [ptr+1]).
- x87: in_STk locals hold float values; the binary computes in 80-bit
  intermediates — binary64 Python rounding may differ (marked).  ffree(...)
  calls are FPU stack housekeeping only (no-ops here).
- arg_x/arg_y/arg_z (0x603f28/20/18) are the x/y/z argument globals;
  arg_x_shadow/arg_y_shadow/arg_z_shadow (0x603f2c/24/1c) are their shadow
  dwords re-read into caller locals after each call.
- UNRESOLVED: none (all branch sites verified against the listing).


Moved from the flat ``port_sync/FUN_00427bc1.py`` to
``pansym/geometry/segments.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00427bc1.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct as _struct
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.geometry.quad_panel_normal_engine import FUN_004338c5  # native 0x4338c5 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004338c5(*args):
        raise NotImplementedError("FUN_004338c5 (0x4338c5) is a pending export")
try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00444f80(*args):
        raise NotImplementedError("FUN_00444f80 (0x444f80) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004455e0(*args):
        raise NotImplementedError("FUN_004455e0 (0x4455e0) is a pending export")
try:
    from pansym.geometry.column_block_pack_dedup import FUN_00444ae2  # native 0x444ae2 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00444ae2(*args):
        raise NotImplementedError("FUN_00444ae2 (0x444ae2) is a pending export")
try:
    from pansym.solver.wake_line_extension_builder import FUN_0043f39f  # native 0x43f39f (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043f39f(*args):
        raise NotImplementedError("FUN_0043f39f (0x43f39f) is a pending export")
try:
    from pansym.geometry.cell_test_positive import FUN_0043a928  # native 0x43a928 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043a928(*args):
        raise NotImplementedError("FUN_0043a928 (0x43a928) is a pending export")
try:
    from pansym.geometry.cell_test_negative import FUN_0043a944  # native 0x43a944 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043a944(*args):
        raise NotImplementedError("FUN_0043a944 (0x43a944) is a pending export")


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _lo(d) -> int:
    return _struct.unpack('<i', _struct.pack('<d', float(d))[0:4])[0]


def _hi(d) -> int:
    return _struct.unpack('<i', _struct.pack('<d', float(d))[4:8])[0]


def _pair2d(p) -> float:
    return _struct.unpack('<d', _struct.pack('<iI', _i32(p.lo),
                                             p.hi & 0xFFFFFFFF))[0]


class _F64:
    """One float64 slot; models a double global or stack cell.  When
    `addr` (a native address) is given the slot is arena-backed: the
    8 bytes live at `addr` in the image arena (same pattern as
    FUN_0042b357._F64)."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: float = 0.0, addr: int = None):
        self._v = float(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        off = self._addr & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return _struct.unpack("<d", b)[0]

    @value.setter
    def value(self, v):
        self._v = float(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            for k, bb in enumerate(_struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb

    # pointer-deref interop: callees modelled with the [0] cell convention
    # read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v


class _I32:
    """One signed 32-bit slot; models an int32 cell.  When `addr` (a
    native address) is given the slot is arena-backed: the dword lives
    at `addr` in the image arena (same pattern as FUN_0042b357._I32)."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: int = 0, addr: int = None):
        self._v = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        off = self._addr & 0xFFFFFFFF
        v = 0
        for k in range(4):
            v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        return _i32(v)

    @value.setter
    def value(self, v):
        self._v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF

    # one-dword cell interop (callees writing through a pointer use the
    # [0] list-cell convention, e.g. FUN_0043a944's *out_cell).
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v


class _Pair8:
    """One 8-byte cell viewed as two dwords (lo = ._0_4_, hi = ._4_4_)."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)


class _F64Arr:
    """Sparse float64 array; index 0 is the named native base address.
    When `base` (a native address) is given the array is arena-backed:
    element i lives at base + i*8 in the image arena (same pattern as
    FUN_0042b357._F64Arr)."""
    __slots__ = ("name", "cells", "_base")

    def __init__(self, name: str, base: int = None):
        self.name = name
        self.cells = {}
        self._base = base

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx: int) -> float:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
            return _struct.unpack("<d", b)[0]
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            for k, bb in enumerate(_struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb
            return
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    """Sparse int32 array; index 0 is the named native base address.
    When `base` (a native address) is given the array is arena-backed:
    element i lives at base + i*4 in the image arena (same pattern as
    FUN_0042b357._I32Arr / FUN_00427070._I32Arr)."""
    __slots__ = ("name", "cells", "_base")

    def __init__(self, name: str, base: int = None):
        self.name = name
        self.cells = {}
        self._base = base

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx: int) -> int:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 4) & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _i32(v)
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 4) & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self.cells[_i32(idx)] = _i32(v)


# ---------------------------------------------------------------- constants
C_ZERO = 0.0            # double at 0x47ab50
C_ONE = 1.0             # double at 0x47ab40
C_EPS = 1e-5            # double at 0x47ab10
C_EPS2 = 1e-4           # double at 0x47ac20
C_PI_4 = 0.78539818535  # double at 0x47acc0 (pi/4 as float32-widened)
C_100 = 100.0           # double at 0x47abd8 (== CONCAT44(0x47abdc, 0x47abd8))

# ------------------------------------------------------------- I32 globals
# RUNNABLE-stage aliasing fix (same pattern as FUN_0042b357/FUN_00427070):
# these dwords live at documented native addresses written by the card
# dispatch and the panel build; all are now arena-backed.
group_size_table = _I32(addr=0x24E2E00)      # @ 0x24e2e00 (row count)
panel_merge_mode = _I32(addr=0x26C5DE8)      # @ 0x26c5de8 (mode flag)
segment_total_count = _I32(addr=0x26C58E8)   # @ 0x26c58e8 (panel count)
record_increment = _I32(addr=0x675538)       # @ 0x675538 (record increment)
arg_kind = _I32(addr=0x603F30)               # @ 0x603f30 (kind / selector global)
arg_index = _I32(addr=0x603F34)              # @ 0x603f34
arg_row_ref = _I32(addr=0x603F38)            # @ 0x603f38
arg_count = _I32(addr=0x603F3C)              # @ 0x603f3c
arg_x_shadow = _I32(addr=0x603F2C)           # @ 0x603f2c (shadow dword of arg_x)
arg_y_shadow = _I32(addr=0x603F24)           # @ 0x603f24 (shadow dword of arg_y)
arg_z_shadow = _I32(addr=0x603F1C)           # @ 0x603f1c (shadow dword of arg_z)
net_geom_head_a = _I32(addr=0x2673900)       # @ 0x2673900
net_geom_head_b = _I32(addr=0x2673904)       # @ 0x2673904
plane04_head_a = _I32(addr=0x26832E0)        # @ 0x26832e0
plane04_head_b = _I32(addr=0x26832E4)        # @ 0x26832e4
plane10_head_a = _I32(addr=0x2692CC0)        # @ 0x2692cc0
plane10_head_b = _I32(addr=0x2692CC4)        # @ 0x2692cc4

# ------------------------------------------------------------- F64 globals
pass_count_total = _F64(addr=0x26C5D48)      # @ 0x26c5d48
arg_x = _F64(addr=0x603F28)                  # @ 0x603f28 (x argument)
arg_y = _F64(addr=0x603F20)                  # @ 0x603f20 (y argument)
arg_z = _F64(addr=0x603F18)                  # @ 0x603f18 (z argument)
angle_scratch = _F64(addr=0x676818)          # @ 0x676818 (scratch result global)

# ------------------------------------------------------------- I32 tables
row_point_counts = _SI32Arr(0x24E2E04)   # @ 0x24e2e04 (row records)
# Section-3 loop head reads the counts as (&group_size_table)[local_c]
# (native 0x4285a0: MOV EBX,[EAX*4 + 0x24e2e00], EAX = local_c which is
# 1-based) — one element EARLIER than row_point_counts[local_c].  Section 1
# and the wake arms use the 0x24e2e04 base via an EDI/EBX pointer with a
# 0-based row cursor (native 0x427cbd / 0x429df3 LEA).
group_view_counts = _SI32Arr(0x24E2E00)   # @ 0x24e2e00 = &group_size_table
row_merge_flags = _SI32Arr(0x24E3670)     # @ 0x24e3670
row_point_counts_b = _SI32Arr(0x24E3674)  # @ 0x24e3674
row_type_flags = _SI32Arr(0x24E4480)       # @ 0x24e4480
segment_enable_flags = _SI32Arr(0x1E05B04)  # @ 0x1e05b04
iteration_continue_flag = _SI32Arr(0x26080C0)  # @ 0x26080c0 (arena-backed: read by FUN_004018c8 inner loop / FUN_0042b357)
iteration_scan_table = _SI32Arr(0x26080C4)  # @ 0x26080c4
network_type_selectors = _SI32Arr(0x2608158)  # @ 0x2608158
seg_start_index = _SI32Arr(0x2608540)     # @ 0x2608540
panel_index_table = _SI32Arr(0x2608544)  # @ 0x2608544
seg_end_index = _SI32Arr(0x2608928)         # @ 0x2608928
seg_mode_flag = _SI32Arr(0x2608D10)         # @ 0x2608d10
link_record_count = _SI32Arr(0x26090FC)   # @ 0x26090fc
aux_index_table = _SI32Arr(0x2609100)     # @ 0x2609100
row_type_table = _SI32Arr(0x66D21C)       # @ 0x66d21c (per-row type)
row_flag_table = _SI32Arr(0x66D220)       # @ 0x66d220 (per-row flag)
element_records_a = _SI32Arr(0x1DC6FDC)  # @ 0x1dc6fdc (point->
                                                 # panel map, x side)
element_records_c = _SI32Arr(0x1DC8F18)  # @ 0x1dc8f18 (point->
                                                 # panel map, y side)
element_records_b = _SI32Arr(0x1DCAE54)  # @ 0x1dcae54
element_records_d = _SI32Arr(0x1DCAFE4)  # @ 0x1dcafe4
segment_bounds = _SI32Arr(0x26C5B4C)       # @ 0x26c5b4c (token
                                                 # target table)

# ------------------------------------------------------------- F64 tables
geometry_plane_02 = _SF64Arr(0x267B5E8)  # @ 0x267b5e8 (point x)
geometry_plane_03 = _SF64Arr(0x267F460)  # @ 0x267f460 (point x,
                                                  # alt set)
geometry_plane_06 = _SF64Arr(0x268AFC8)  # @ 0x268afc8 (point y)
geometry_plane_07 = _SF64Arr(0x268EE40)  # @ 0x268ee40 (point y,
                                                  # alt set)
geometry_plane_10 = _SF64Arr(0x269A9A8)  # @ 0x269a9a8 (point z)
geometry_plane_11 = _SF64Arr(0x269E820)  # @ 0x269e820 (point z,
                                                  # alt set)
wake_seg_geometry = _SF64Arr(0x255FCF0)  # @ 0x255fcf0 (panel x)
wake_vertex_y = _SF64Arr(0x2573570)          # @ 0x2573570 (panel y)
wake_vertex_z = _SF64Arr(0x2586DF0)          # @ 0x2586df0 (panel z)
source_block_600 = _SF64Arr(0x675540)    # @ 0x675540 (600-double
                                                  # source block)
record_source_rows = _SF64Arr(0x65C418)  # @ 0x65c418 (record
                                                  # source, 15-field rows)
zero_fill_block_60 = _SF64Arr(0x603EA0)  # @ 0x603ea0
panel_array = _SF64Arr(0x6703F8)              # @ 0x6703f8 (big panel
                                                  # array, stride 8/point)
input_panel_array = _SF64Arr(0x6707D0)  # @ 0x6707d0
wake_point_x0 = _SF64Arr(0x1DC4258)          # @ 0x1dc4258
wake_point_x1 = _SF64Arr(0x1DC4578)          # @ 0x1dc4578
wake_point_y0 = _SF64Arr(0x1DC4ED8)          # @ 0x1dc4ed8
wake_point_y1 = _SF64Arr(0x1DC51F8)          # @ 0x1dc51f8
wake_point_z0 = _SF64Arr(0x1DC5B58)          # @ 0x1dc5b58
wake_point_z1 = _SF64Arr(0x1DC5E78)          # @ 0x1dc5e78
row_offset_table = _SF64Arr(0x65C9C0)    # @ 0x65c9c0
engine_arg_block = _SF64Arr(0x65C360)    # @ 0x65c360 (FUN_004338c5
                                                  # argument block)

# Format-descriptor globals: address-only opaque cells (carry `.addr` so
# the I/O runtime can materialise the arena bytes; same _FmtRef convention
# as FUN_0042b357).
class _FmtRef:
    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr

    def __repr__(self):
        return "_FmtRef(0x%08x)" % self.addr


DAT_0047ab18 = _FmtRef(0x47AB18)   # @ 0x47ab18
DAT_0047ab20 = _FmtRef(0x47AB20)   # @ 0x47ab20
DAT_00482b00 = _FmtRef(0x482B00)   # @ 0x482b00

# panel_array field offsets in ELEMENTS from the per-point base (native
# byte offsets per the listing: 8, 0x3e0, 0x7b8, 0xb90, 0xf68, 0x1340,
# 0x1718, 0x1af0, 0x1ec8, 0x22a0, 0x2678, 0x2a50, then 0x2e28, 0x3200,
# 0x35d8, 0x39b0, 0x3d88, 0x4160, 0x4910; read offset -0x3d0).
_P_FIELDS = (1, 124, 247, 370, 493, 616, 739, 862, 985, 1108, 1231, 1354)
_P_T812 = {0x2e28: 1469, 0x3200: 1600, 0x35d8: 1715, 0x39b0: 1830,
           0x3d88: 1945, 0x4160: 2092, 0x4910: 2338}


def _copy_panel_record(dst_elem: int, count: int) -> None:
    """Native 20-field record copy (e.g. 0x428a88-0x428bed, 8 identical sites).

    For j in 0..count-1: wake_seg_geometry[dst_elem + s*10000 + j] =
    source_block_600[s*100 + j] for s in 0..5 (strides verified
    per-instruction against the listing; Ghidra's typed indices
    puVar9[j + {0,10000..50000}] = puVar10[{0,100..500} + j] match
    exactly).
    """
    for j in range(count):
        wake_seg_geometry[dst_elem + j] = source_block_600[j]
        wake_seg_geometry[dst_elem + 10000 + j] = source_block_600[100 + j]
        wake_seg_geometry[dst_elem + 20000 + j] = source_block_600[200 + j]
        wake_seg_geometry[dst_elem + 30000 + j] = source_block_600[300 + j]
        wake_seg_geometry[dst_elem + 40000 + j] = source_block_600[400 + j]
        wake_seg_geometry[dst_elem + 50000 + j] = source_block_600[500 + j]


def panel_segment_merge_build() -> None:
    """Mirror of 0x427bc1..0x42a9f3."""
    # ===== 0x427bc1-0x427c1e: zero the 60-double block at 0x603ea0 ======
    iVar6 = 0xf
    pdVar16 = 0          # element index into zero_fill_block_60
    while True:
        local_18 = group_size_table.value
        iVar6 = iVar6 + -5
        zero_fill_block_60[pdVar16] = C_ZERO
        zero_fill_block_60[pdVar16 + -0x1e] = C_ZERO
        zero_fill_block_60[pdVar16 + -0xf] = C_ZERO
        zero_fill_block_60[pdVar16 + 1] = C_ZERO
        zero_fill_block_60[pdVar16 + -0x1d] = C_ZERO
        zero_fill_block_60[pdVar16 + -0xe] = C_ZERO
        zero_fill_block_60[pdVar16 + 2] = C_ZERO
        zero_fill_block_60[pdVar16 + -0x1c] = C_ZERO
        zero_fill_block_60[pdVar16 + -0xd] = C_ZERO
        zero_fill_block_60[pdVar16 + 3] = C_ZERO
        zero_fill_block_60[pdVar16 + -0x1b] = C_ZERO
        zero_fill_block_60[pdVar16 + -0xc] = C_ZERO
        zero_fill_block_60[pdVar16 + 4] = C_ZERO
        zero_fill_block_60[pdVar16 + -0x1a] = C_ZERO
        zero_fill_block_60[pdVar16 + -0xb] = C_ZERO
        pdVar16 = pdVar16 + 5
        if not (0 < iVar6):
            break
    # ===== 0x427c21-0x42825d: per-row panel fill (section 1) ============
    local_14 = 0
    local_1c = local_18
    piStack_20 = 1
    local_10 = 0
    if 0 < local_18:
        piStack_28 = 0                     # &row_point_counts
        local_2c = 0                       # &row_offset_table
        piStack_30 = 0                     # &row_flag_table
        while True:  # do { ... } while (0 < local_1c)
            local_14 = _i32(local_14 + row_point_counts[piStack_28])
            if row_point_counts[piStack_28 + 0x21c] == 1 or \
                    row_point_counts[piStack_28 + 0x21c] == 2:
                # 0x427d0e: local_3c = pass_count_total * 100.0 (80-bit)
                _d = pass_count_total.value * C_100
                local_3c = _Pair8(_lo(_d), _hi(_d))
                iVar6 = row_point_counts[piStack_28 + 0x4ec]
                if _d == C_ZERO:           # 0x427d1a FCOMP 0.0; JZ
                    local_3c = _Pair8(_lo(C_100), _hi(C_100))
                _loc3c = _pair2d(local_3c)  # float10 value in native
                in_ST1 = row_offset_table[local_2c]  # FLD *local_2c
                arg_count.value = iVar6
                # 0x427d4a: if (ABS(in_ST1) <= 1e-4)  [AND AH,0x41; JNZ
                # else]
                if abs(in_ST1) <= C_EPS2:
                    if 0 < iVar6:
                        in_ST1 = C_ONE
                        local_44 = _Pair8(_lo(geometry_plane_02[local_14]),
                                          _hi(geometry_plane_02[local_14]))
                        puVar20 = local_10         # element base of
                                                   # panel_array
                        local_4c = _Pair8(
                            _lo(geometry_plane_03[local_14]),
                            _hi(geometry_plane_03[local_14]))
                        dVar1 = geometry_plane_06[local_14]
                        dVar2 = geometry_plane_07[local_14]
                        in_ST5 = dVar2
                        dVar3 = geometry_plane_10[local_14]
                        in_ST6 = dVar3
                        uVar5_d = geometry_plane_11[local_14]  # undefined8
                        if 3 < iVar6:
                            in_ST3 = _pair2d(local_44)
                            while True:  # unrolled-by-4 (0x427daa+)
                                local_10 = local_10 + 4
                                fVar24 = (in_ST1 - C_ONE) * _loc3c  # 80-bit
                                panel_array[puVar20 + 1] = in_ST3 + fVar24
                                in_ST4 = _pair2d(local_4c)
                                panel_array[puVar20 + 124] = in_ST4 + fVar24
                                panel_array[puVar20 + 247] = \
                                    in_ST3 + _loc3c * in_ST1
                                panel_array[puVar20 + 370] = \
                                    in_ST4 + _loc3c * in_ST1
                                in_ST2 = dVar1
                                panel_array[puVar20 + 493] = dVar1
                                panel_array[puVar20 + 616] = dVar2
                                panel_array[puVar20 + 739] = dVar1
                                panel_array[puVar20 + 862] = dVar2
                                panel_array[puVar20 + 985] = dVar3
                                panel_array[puVar20 + 1108] = uVar5_d
                                panel_array[puVar20 + 1231] = dVar3
                                panel_array[puVar20 + 1354] = uVar5_d
                                fVar25 = C_ONE + in_ST1
                                fVar24 = (fVar25 - C_ONE) * _loc3c
                                panel_array[puVar20 + 2] = in_ST3 + fVar24
                                panel_array[puVar20 + 125] = in_ST4 + fVar24
                                panel_array[puVar20 + 248] = \
                                    in_ST3 + _loc3c * fVar25
                                panel_array[puVar20 + 371] = \
                                    in_ST4 + _loc3c * fVar25
                                panel_array[puVar20 + 494] = dVar1
                                panel_array[puVar20 + 617] = dVar2
                                panel_array[puVar20 + 740] = dVar1
                                panel_array[puVar20 + 863] = dVar2
                                panel_array[puVar20 + 986] = dVar3
                                panel_array[puVar20 + 1109] = uVar5_d
                                panel_array[puVar20 + 1232] = dVar3
                                panel_array[puVar20 + 1355] = uVar5_d
                                fVar25 = fVar25 + C_ONE
                                fVar24 = (fVar25 - C_ONE) * _loc3c
                                panel_array[puVar20 + 3] = in_ST3 + fVar24
                                panel_array[puVar20 + 126] = in_ST4 + fVar24
                                panel_array[puVar20 + 249] = \
                                    in_ST3 + _loc3c * fVar25
                                panel_array[puVar20 + 372] = \
                                    in_ST4 + _loc3c * fVar25
                                panel_array[puVar20 + 495] = dVar1
                                panel_array[puVar20 + 618] = dVar2
                                panel_array[puVar20 + 741] = dVar1
                                panel_array[puVar20 + 864] = dVar2
                                panel_array[puVar20 + 987] = dVar3
                                panel_array[puVar20 + 1110] = uVar5_d
                                panel_array[puVar20 + 1233] = dVar3
                                panel_array[puVar20 + 1356] = uVar5_d
                                in_ST0 = fVar25 + C_ONE
                                fVar24 = (in_ST0 - C_ONE) * _loc3c
                                panel_array[puVar20 + 4] = in_ST3 + fVar24
                                panel_array[puVar20 + 127] = in_ST4 + fVar24
                                panel_array[puVar20 + 250] = \
                                    in_ST3 + _loc3c * in_ST0
                                panel_array[puVar20 + 373] = \
                                    in_ST4 + _loc3c * in_ST0
                                panel_array[puVar20 + 496] = dVar1
                                panel_array[puVar20 + 619] = dVar2
                                panel_array[puVar20 + 742] = dVar1
                                panel_array[puVar20 + 865] = dVar2
                                panel_array[puVar20 + 988] = dVar3
                                panel_array[puVar20 + 1111] = uVar5_d
                                panel_array[puVar20 + 1234] = dVar3
                                panel_array[puVar20 + 1357] = uVar5_d
                                puVar20 = puVar20 + 0x20
                                iVar6 = iVar6 + -4
                                in_ST1 = in_ST0 + C_ONE
                                if not (3 < iVar6):
                                    break
                        # scalar tail (0x427f8f+) — also the only path when
                        # iVar6 <= 3 (Ghidra's do-while at pseudo line 198;
                        # native skips it entirely when iVar6 < 1 after
                        # the unrolled loop: JLE 0x42825d).
                        if 0 < iVar6:
                            while True:
                                local_10 = local_10 + 1
                                fVar24 = (in_ST1 - C_ONE) * _loc3c
                                panel_array[puVar20 + 1] = \
                                    _pair2d(local_44) + fVar24
                                panel_array[puVar20 + 124] = \
                                    _pair2d(local_4c) + fVar24
                                in_ST0 = _loc3c * in_ST1
                                panel_array[puVar20 + 247] = \
                                    _pair2d(local_44) + in_ST0
                                panel_array[puVar20 + 370] = \
                                    _pair2d(local_4c) + in_ST0
                                panel_array[puVar20 + 493] = dVar1
                                panel_array[puVar20 + 616] = dVar2
                                panel_array[puVar20 + 739] = dVar1
                                panel_array[puVar20 + 862] = dVar2
                                panel_array[puVar20 + 985] = dVar3
                                panel_array[puVar20 + 1108] = uVar5_d
                                panel_array[puVar20 + 1231] = dVar3
                                panel_array[puVar20 + 1354] = uVar5_d
                                puVar20 = puVar20 + 8
                                iVar6 = iVar6 + -1
                                in_ST1 = C_ONE + in_ST1
                                if not (0 < iVar6):
                                    break
                else:
                    # 0x427f19: ABS(in_ST1) > 1e-4 branch (per-record fill)
                    local_34 = row_flag_table[piStack_30]
                    iVar7 = 1
                    if 0 < iVar6:
                        pdVar16 = piStack_20    # element base of
                                                # record_source_rows
                        dVar1 = geometry_plane_06[local_14]
                        in_ST1 = dVar1
                        dVar2 = geometry_plane_07[local_14]
                        in_ST2 = dVar2
                        dVar3 = geometry_plane_10[local_14]
                        in_ST3 = dVar3
                        dVar4 = geometry_plane_11[local_14]
                        in_ST4 = dVar4
                        puVar20 = local_10
                        iVar18 = iVar6
                        while True:
                            local_10 = local_10 + 1
                            in_ST5 = geometry_plane_02[local_14] \
                                + record_source_rows[pdVar16]
                            panel_array[puVar20 + 1] = in_ST5
                            in_ST6 = geometry_plane_03[local_14] \
                                + record_source_rows[pdVar16]
                            panel_array[puVar20 + 124] = in_ST6
                            panel_array[puVar20 + 247] = \
                                geometry_plane_02[local_14] \
                                + record_source_rows[pdVar16 + 0xb4]
                            panel_array[puVar20 + 370] = \
                                geometry_plane_03[local_14] \
                                + record_source_rows[pdVar16 + 0xb4]
                            panel_array[puVar20 + 493] = dVar1
                            panel_array[puVar20 + 616] = dVar2
                            panel_array[puVar20 + 739] = dVar1
                            panel_array[puVar20 + 862] = dVar2
                            panel_array[puVar20 + 985] = dVar3
                            panel_array[puVar20 + 1108] = dVar4
                            panel_array[puVar20 + 1231] = dVar3
                            panel_array[puVar20 + 1354] = dVar4
                            if local_34 != 0:
                                if local_34 < 0:
                                    panel_array[puVar20 + 616] = \
                                        in_ST2 + record_source_rows[
                                            pdVar16 + 0xa8c]
                                    panel_array[puVar20 + 862] = \
                                        in_ST2 + record_source_rows[
                                            pdVar16 + 0xb40]
                                    panel_array[puVar20 + 1108] = \
                                        in_ST4 + record_source_rows[
                                            pdVar16 + 0x1518]
                                    panel_array[puVar20 + 1354] = \
                                        in_ST4 + record_source_rows[
                                            pdVar16 + 0x15cc]
                                else:
                                    panel_array[puVar20 + 493] = \
                                        in_ST1 + record_source_rows[
                                            pdVar16 + 0xa8c]
                                    panel_array[puVar20 + 739] = \
                                        in_ST1 + record_source_rows[
                                            pdVar16 + 0xb40]
                                    panel_array[puVar20 + 985] = \
                                        in_ST3 + record_source_rows[
                                            pdVar16 + 0x1518]
                                    panel_array[puVar20 + 1231] = \
                                        in_ST3 + record_source_rows[
                                            pdVar16 + 0x15cc]
                            if iVar7 == iVar6:
                                panel_array[puVar20 + 247] = \
                                    _loc3c + in_ST5
                                panel_array[puVar20 + 370] = \
                                    _loc3c + in_ST6
                                panel_array[puVar20 + 739] = \
                                    panel_array[puVar20 + 493]
                                panel_array[puVar20 + 862] = \
                                    panel_array[puVar20 + 616]
                                panel_array[puVar20 + 1231] = \
                                    panel_array[puVar20 + 985]
                                panel_array[puVar20 + 1354] = \
                                    panel_array[puVar20 + 1108]
                            iVar7 = iVar7 + 1
                            pdVar16 = pdVar16 + 0xb4
                            iVar18 = iVar18 + -1
                            puVar20 = puVar20 + 8
                            if not (0 < iVar18):
                                break
            # ---- LAB_0042825d: advance to next row ----
            piStack_20 = piStack_20 + 1
            piStack_28 = piStack_28 + 1
            local_2c = local_2c + 1
            piStack_30 = piStack_30 + 1
            local_1c = local_1c + -1
            if not (0 < local_1c):
                break
    # ===== 0x42825d-0x4283c7: per-point FUN_004338c5 pass (section 2) ====
    iVar6 = 0
    local_10 = local_18
    if 0 < local_18:
        local_14 = 0                         # &row_point_counts_b
        local_24 = 0                         # (int*)0x0 (unused)
        while True:
            iVar7 = row_point_counts_b[local_14 + -0x168]
            if iVar7 != 0 and 0 < iVar7:
                puVar20 = iVar6              # element base of
                                             # input_panel_array
                while True:
                    engine_arg_block[6] = input_panel_array[puVar20 + 1]
                    iVar6 = iVar6 + 1
                    engine_arg_block[7] = input_panel_array[puVar20 + -124]
                    engine_arg_block[8] = input_panel_array[puVar20 + 247]
                    engine_arg_block[9] = input_panel_array[puVar20 + 124]
                    engine_arg_block[10] = input_panel_array[puVar20 + 493]
                    engine_arg_block[11] = input_panel_array[puVar20 + 370]
                    engine_arg_block[12] = input_panel_array[puVar20 + 739]
                    engine_arg_block[13] = input_panel_array[puVar20 + 616]
                    engine_arg_block[14] = input_panel_array[puVar20 + 985]
                    engine_arg_block[15] = input_panel_array[puVar20 + 862]
                    engine_arg_block[16] = input_panel_array[puVar20 + 1231]
                    engine_arg_block[17] = input_panel_array[puVar20 + 1108]
                    # ffree(in_ST6)..ffree(in_ST0): FPU housekeeping only
                    FUN_004338c5()
                    panel_array[puVar20 + 1354] = engine_arg_block[0]
                    panel_array[puVar20 + 1469] = engine_arg_block[1]
                    panel_array[puVar20 + 1600] = engine_arg_block[2]
                    panel_array[puVar20 + 1715] = engine_arg_block[3]
                    panel_array[puVar20 + 1830] = engine_arg_block[4]
                    panel_array[puVar20 + 1945] = engine_arg_block[5]
                    panel_array[puVar20 + 2092] = engine_arg_block[18]
                    in_ST0 = engine_arg_block[19]
                    panel_array[puVar20 + 2338] = abs(in_ST0)
                    puVar20 = puVar20 + 8
                    iVar7 = iVar7 + -1
                    if not (0 < iVar7):
                        break
            local_10 = local_10 + -1
            local_14 = local_14 + 1
            if not (0 < local_10):
                break
    # ===== 0x4283c7-0x428445: conditional zero of iteration_scan_table ==
    if panel_merge_mode.value == 0 and 0 < segment_total_count.value:
        puVar12 = 0
        iVar6 = segment_total_count.value
        if 3 < segment_total_count.value:
            while True:
                iteration_scan_table[puVar12] = 0
                iteration_scan_table[puVar12 + 1] = 0
                iteration_scan_table[puVar12 + 2] = 0
                iteration_scan_table[puVar12 + 3] = 0
                puVar12 = puVar12 + 4
                iVar6 = iVar6 + -4
                if not (3 < iVar6):
                    break
        if 0 < iVar6:          # LAB_00428439 tail (also the <=3 path)
            while True:
                iteration_scan_table[puVar12] = 0
                puVar12 = puVar12 + 1
                iVar6 = iVar6 + -1
                if not (0 < iVar6):
                    break
    # ===== 0x428445-0x42858d: zero six 1250-dword tables ================
    iteration_continue_flag[0] = 0
    link_record_count[0] = 0
    for arr in (network_type_selectors, panel_index_table, seg_end_index,
                seg_mode_flag, aux_index_table):
        puVar12 = 0
        iVar6 = 0xfa
        while True:
            arr[puVar12] = 0
            arr[puVar12 + 1] = 0
            arr[puVar12 + 2] = 0
            arr[puVar12 + 3] = 0
            arr[puVar12 + 4] = 0
            puVar12 = puVar12 + 5
            iVar6 = iVar6 + -5
            if not (0 < iVar6):
                break
    # ===== 0x42858d-0x429dbd: per-row point-merge pass (section 3) =======
    local_14 = 0
    local_18 = 0
    local_10 = 0
    local_c = [1]
    local_24 = net_geom_head_a.value
    piStack_20 = net_geom_head_b.value
    local_2c = plane04_head_a.value
    piStack_28 = plane04_head_b.value
    local_34 = plane10_head_a.value
    piStack_30 = plane10_head_b.value
    local_1c = group_size_table.value
    while 0 < local_1c:
        iVar18 = local_18 + 1
        iVar6 = group_view_counts[local_c[0]]   # native [local_c*4 + 0x24e2e00]
        local_3c = _Pair8(iVar6, iVar18)   # CONCAT44(iVar18, iVar6)
        local_18 = local_18 + iVar6
        iVar7 = _i32(local_18 + -1 + iVar18 +
                     (1 if (iVar18 + local_18 + -1 < 0) else 0)) >> 1
        # local_44 = CONCAT44(iVar7, (int)local_44): the lo dword keeps its
        # previous stack slot value here (undefined per Ghidra) and is
        # fully overwritten by the iVar13 assignment below before any
        # later use.
        local_44 = _Pair8(0, iVar7)
        if row_type_flags[local_c[0]] != 1 \
                and row_merge_flags[local_c[0]] == 1:
            if 0 < segment_total_count.value:
                piVar21 = 0
                local_4c = _Pair8(0, 0x26C5B4C)   # token (len=0,
                                                  # ptr=segment_bounds)
                iVar13 = segment_total_count.value
                iVar15 = 1
                while True:
                    arg_index.value = iVar15
                    arg_count.value = segment_bounds[local_4c.hi - 0x26C5B4C]
                    arg_row_ref.value = group_size_table.value
                    if iteration_scan_table[piVar21] == 1:
                        arg_row_ref.value = group_size_table.value + -1
                    if iteration_scan_table[piVar21] == 2:
                        arg_row_ref.value = arg_row_ref.value + -1
                    uVar17 = 1 if iteration_scan_table[piVar21] != 3 else 0
                    local_4c = _Pair8(uVar17, local_4c.hi)
                    if uVar17 == 0:
                        arg_row_ref.value = arg_row_ref.value + -2
                    if arg_index.value < segment_total_count.value:
                        arg_row_ref.value = segment_bounds[
                            local_4c.hi - 0x26C5B4C + 1] + -1
                        if iteration_scan_table[piVar21] == 1:
                            arg_row_ref.value = segment_bounds[
                                local_4c.hi - 0x26C5B4C + 1] + -2
                        iVar15 = arg_row_ref.value
                        if iteration_scan_table[piVar21] == 2:
                            iVar15 = arg_row_ref.value + -1
                        if arg_index.value < segment_total_count.value:
                            arg_row_ref.value = iVar15
                        iVar15 = arg_row_ref.value
                        if uVar17 == 0:
                            iVar15 = arg_row_ref.value + -2
                        if arg_index.value < segment_total_count.value:
                            arg_row_ref.value = iVar15
                    # 0x428741: break iff local_c <= arg_row_ref &&
                    #           arg_count <= local_c
                    if local_c[0] <= arg_row_ref.value and \
                            arg_count.value <= local_c[0]:
                        break
                    piVar21 = piVar21 + 1
                    iVar13 = iVar13 + -1
                    local_4c = _Pair8(uVar17, local_4c.hi + 1)
                    iVar15 = arg_index.value + 1
                    if not (0 < iVar13):
                        break
            iVar13 = iteration_continue_flag[arg_index.value]
            local_44 = _Pair8(iVar13, iVar7)   # CONCAT44(iVar7, iVar13)
            if local_c[0] != 0 and local_c[0] == arg_count.value:
                if row_type_table[local_c[0]] == 1:
                    # ---- 0x4287f0: single-point anchor (FUN_00444ae2) ----
                    arg_x.value = geometry_plane_02[local_18]
                    iVar18 = local_10 + 1
                    arg_y.value = geometry_plane_06[local_18]
                    arg_z.value = geometry_plane_10[local_18]
                    local_4c = _Pair8(local_14 + 1, iVar18)
                    arg_kind.value = 6
                    in_ST0 = FUN_00444ae2(arg_x, arg_y, arg_z, local_c,
                                          local_4c.hi, local_4c)
                    iVar6 = local_14 + 1
                    local_14 = _i32(local_14 + record_increment.value)
                    seg_start_index[iVar18] = iVar6
                    seg_end_index[iVar18] = local_14
                    iVar6 = record_increment.value
                    network_type_selectors[iVar18] = 3
                    iVar7 = (local_18 - local_3c.hi) + 1
                    seg_mode_flag[iVar18] = iVar6
                    if 0 < iVar7:
                        piVar21 = local_3c.hi
                        if 3 < iVar7:
                            while True:
                                iVar7 = iVar7 + -4
                                element_records_a[piVar21] = iVar18
                                element_records_a[piVar21 + 1] = iVar18
                                element_records_a[piVar21 + 2] = iVar18
                                element_records_a[piVar21 + 3] = iVar18
                                piVar21 = piVar21 + 4
                                if not (3 < iVar7):
                                    break
                        if 0 < iVar7:
                            while True:
                                iVar7 = iVar7 + -1
                                element_records_a[piVar21] = iVar18
                                piVar21 = piVar21 + 1
                                if not (0 < iVar7):
                                    break
                    local_24 = arg_x_shadow.value
                    piStack_20 = arg_x_shadow.value
                    local_2c = arg_y_shadow.value
                    piStack_28 = arg_y_shadow.value
                    local_10 = iVar18
                else:
                    # ---- 0x4288bb: interior points (FUN_0043f39f kind 4) --
                    if iVar13 == 3 or iVar13 == 1:
                        iVar7 = (local_18 - iVar18) + 1
                        if 0 < iVar7:
                            pdStack_50 = iVar18     # element of
                                                    # geometry_plane_02
                            local_54 = iVar18       # element of
                                                    # element_records_a
                            iVar6 = ((iVar6 + (1 if iVar6 < 0 else 0))
                                     >> 1) + -1
                            while True:
                                if iVar18 != local_44.hi:
                                    arg_x.value = \
                                        geometry_plane_02[pdStack_50]
                                    arg_kind.value = 4
                                    arg_y.value = \
                                        geometry_plane_06[pdStack_50
                                                          + 0x1f3c]
                                    arg_z.value = \
                                        geometry_plane_10[pdStack_50
                                                          + 0x3e78]
                                    if iVar18 <= local_44.hi:
                                        in_ST0 = iVar18 - local_3c.hi
                                        angle_scratch.value = C_PI_4 \
                                            - (C_PI_4 / iVar6) * in_ST0
                                                                    # 80-bit
                                    if local_44.hi + 1 <= iVar18:
                                        in_ST0 = (iVar18 - local_44.hi) + -1
                                        angle_scratch.value = C_PI_4 \
                                            - (C_PI_4 / iVar6) * in_ST0
                                    in_ST0 = FUN_0043f39f(arg_x, arg_y,
                                                          arg_z, arg_kind)
                                    local_10 = local_10 + 1
                                    iVar13 = local_14 + 1
                                    local_14 = _i32(local_14
                                                    + record_increment.value)
                                    seg_start_index[local_10] = iVar13
                                    seg_end_index[local_10] = local_14
                                    seg_mode_flag[local_10] = \
                                        record_increment.value
                                    bVar22 = arg_kind.value == 4
                                    network_type_selectors[local_10] = 0
                                    link_record_count[local_10] = 0
                                    if bVar22:
                                        in_ST0 = angle_scratch.value
                                        uVar8 = 0
                                        if C_EPS < abs(in_ST0):  # strict >
                                            uVar8 = 0x28
                                        network_type_selectors[local_10] \
                                            = uVar8
                                    iVar15 = (local_14 - iVar13) + 1
                                    element_records_a[local_54] = local_10
                                    if 0 < iVar15:
                                        _copy_panel_record(iVar13, iVar15)
                                iVar18 = iVar18 + 1
                                pdStack_50 = pdStack_50 + 1
                                local_54 = local_54 + 1
                                iVar7 = iVar7 + -1
                                if not (0 < iVar7):
                                    break
                        local_24 = arg_x_shadow.value
                        piStack_20 = arg_x_shadow.value
                        local_2c = arg_y_shadow.value
                        piStack_28 = arg_y_shadow.value
                        element_records_a[local_44.hi] = local_10
                    local_34 = arg_z_shadow.value
                    piStack_30 = arg_z_shadow.value
                # ---- LAB_00428c50: second endpoint handling --------------
                bVar22 = local_44.lo != 2
                if (bVar22 or local_c[0] != arg_row_ref.value) and \
                        (local_44.lo != 3
                         or local_c[0] != arg_row_ref.value):
                    arg_x.value = geometry_plane_02[local_18]
                    arg_y.value = geometry_plane_06[local_18]
                    arg_z.value = geometry_plane_10[local_18]
                    # 0x428cc6 gate: scan iff (local_c != arg_count ||
                    #   (iVar13 != 3 && iVar13 != 1)) && 0 < local_10
                    _matched = False
                    if (local_c[0] != arg_count.value or
                            (local_44.lo != 3 and local_44.lo != 1)) \
                            and 0 < local_10:
                        piVar21 = 0                      # &panel_index_table
                        iVar7 = local_10
                        iVar6 = 1
                        while True:
                            in_ST0 = wake_seg_geometry[
                                panel_index_table[piVar21]]
                            in_ST1 = wake_vertex_y[
                                panel_index_table[piVar21]]
                            # 0x428d1c idiom: match iff all |diff| < 1e-5
                            if abs(arg_z.value - wake_vertex_z[
                                    panel_index_table[piVar21]]) < C_EPS \
                                    and abs(arg_x.value - in_ST0) < C_EPS \
                                    and abs(arg_y.value - in_ST1) < C_EPS:
                                iVar7 = (local_18 - local_3c.hi) + 1
                                if 0 < iVar7:
                                    piVar21 = local_3c.hi
                                    if 3 < iVar7:
                                        while True:
                                            iVar7 = iVar7 + -4
                                            element_records_a[piVar21] \
                                                = iVar6
                                            element_records_a[piVar21 + 1] \
                                                = iVar6
                                            element_records_a[piVar21 + 2] \
                                                = iVar6
                                            element_records_a[piVar21 + 3] \
                                                = iVar6
                                            piVar21 = piVar21 + 4
                                            if not (3 < iVar7):
                                                break
                                    while 0 < iVar7:
                                        element_records_a[piVar21] = iVar6
                                        piVar21 = piVar21 + 1
                                        iVar7 = iVar7 + -1
                                _matched = True
                                break  # goto LAB_004290a1 (skip create)
                            iVar6 = iVar6 + 1
                            piVar21 = piVar21 + 1
                            iVar7 = iVar7 + -1
                            if not (0 < iVar7):
                                break
                    # 0x428dbb idiom: create iff any |diff| >= 1e-5
                    if not _matched and (
                            C_EPS <= abs(arg_z.value - _pair2d(
                                _Pair8(local_34, piStack_30))) or
                            C_EPS <= abs(arg_x.value - _pair2d(
                                _Pair8(local_24, piStack_20))) or
                            C_EPS <= abs(arg_y.value - _pair2d(
                                _Pair8(local_2c, piStack_28)))):
                        Var26 = FUN_0043a928(arg_kind, local_c)
                        iVar6 = 1
                        if panel_merge_mode.value != 0:
                            iVar6 = arg_kind.value
                        arg_kind.value = iVar6
                        in_ST0 = FUN_0043f39f(arg_x, arg_y, arg_z,
                                              arg_kind)
                        local_10 = local_10 + 1
                        iVar7 = local_14 + 1
                        local_14 = _i32(local_14
                                        + record_increment.value)
                        seg_end_index[local_10] = local_14
                        seg_mode_flag[local_10] = record_increment.value
                        seg_start_index[local_10] = iVar7
                        iVar6 = (local_14 - iVar7) + 1
                        network_type_selectors[local_10] = arg_kind.value
                        link_record_count[local_10] = 0
                        if 0 < iVar6:
                            _copy_panel_record(iVar7, iVar6)
                        iVar6 = (local_18 - local_3c.hi) + 1
                        if 0 < iVar6:
                            piVar21 = local_3c.hi
                            if 3 < iVar6:
                                while True:
                                    iVar6 = iVar6 + -4
                                    element_records_a[piVar21] = local_10
                                    element_records_a[piVar21 + 1] \
                                        = local_10
                                    element_records_a[piVar21 + 2] \
                                        = local_10
                                    element_records_a[piVar21 + 3] \
                                        = local_10
                                    piVar21 = piVar21 + 4
                                    if not (3 < iVar6):
                                        break
                            if 0 < iVar6:
                                while True:
                                    iVar6 = iVar6 + -1
                                    element_records_a[piVar21] = local_10
                                    piVar21 = piVar21 + 1
                                    if not (0 < iVar6):
                                        break
                # ---- LAB_004290a1: other-side (y/z) endpoint =============
                iVar6 = local_10
                arg_x.value = geometry_plane_03[local_18]
                arg_y.value = geometry_plane_07[local_18]
                arg_z.value = geometry_plane_11[local_18]
                if local_c[0] == arg_row_ref.value:
                    if row_type_table[local_c[0]] != -1:
                        _matched = False
                        iVar7 = 1
                        if 0 < local_10:
                            piVar21 = 0
                            iVar18 = local_10
                            while True:
                                in_ST0 = wake_seg_geometry[
                                    panel_index_table[piVar21]]
                                in_ST1 = wake_vertex_y[
                                    panel_index_table[piVar21]]
                                if abs(arg_z.value - wake_vertex_z[
                                        panel_index_table[piVar21]]) \
                                        < C_EPS \
                                        and abs(arg_x.value - in_ST0) \
                                        < C_EPS \
                                        and abs(arg_y.value - in_ST1) \
                                        < C_EPS:
                                    iVar6 = (local_18 - local_3c.hi) + 1
                                    if 0 < iVar6:
                                        piVar21 = local_3c.hi
                                        if 3 < iVar6:
                                            while True:
                                                iVar6 = iVar6 + -4
                                                element_records_c[piVar21] \
                                                    = iVar7
                                                element_records_c[
                                                    piVar21 + 1] = iVar7
                                                element_records_c[
                                                    piVar21 + 2] = iVar7
                                                element_records_c[
                                                    piVar21 + 3] = iVar7
                                                piVar21 = piVar21 + 4
                                                if not (3 < iVar6):
                                                    break
                                        while 0 < iVar6:
                                            element_records_c[piVar21] \
                                                = iVar7
                                            piVar21 = piVar21 + 1
                                            iVar6 = iVar6 + -1
                                    _matched = True
                                    break  # goto LAB_00429585
                                iVar7 = iVar7 + 1
                                piVar21 = piVar21 + 1
                                iVar18 = iVar18 + -1
                                if not (0 < iVar18):
                                    break
                        if not _matched:
                            # LAB_00429261 create (FUN_0043a944)
                            Var26 = FUN_0043a944(arg_kind, local_c)
                            iVar7 = 1
                            if panel_merge_mode.value != 0:
                                iVar7 = arg_kind.value
                            arg_kind.value = iVar7
                            in_ST0 = FUN_0043f39f(arg_x, arg_y, arg_z,
                                                  arg_kind)
                            iVar15 = iVar6 + 1
                            iVar13 = local_14 + 1
                            local_14 = _i32(local_14
                                            + record_increment.value)
                            seg_end_index[iVar15] = local_14
                            seg_start_index[iVar15] = iVar13
                            seg_mode_flag[iVar15] = record_increment.value
                            network_type_selectors[iVar15] = arg_kind.value
                            link_record_count[iVar15] = 0
                            iVar18 = (local_14 - iVar13) + 1
                            if 0 < iVar18:
                                _copy_panel_record(iVar13, iVar18)
                            # LAB_0042949d marking
                            local_10 = iVar6 + 1
                            if local_c[0] == arg_row_ref.value:
                                iVar6 = (local_18 - local_3c.hi) + 1
                                if 0 < iVar6:
                                    piVar21 = local_3c.hi
                                    if 3 < iVar6:
                                        while True:
                                            iVar6 = iVar6 + -4
                                            element_records_c[piVar21] \
                                                = local_10
                                            element_records_c[
                                                piVar21 + 1] = local_10
                                            element_records_c[
                                                piVar21 + 2] = local_10
                                            element_records_c[
                                                piVar21 + 3] = local_10
                                            piVar21 = piVar21 + 4
                                            if not (3 < iVar6):
                                                break
                                    if 0 < iVar6:
                                        while True:
                                            iVar6 = iVar6 + -1
                                            element_records_c[piVar21] \
                                                = local_10
                                            piVar21 = piVar21 + 1
                                            if not (0 < iVar6):
                                                break
                    else:
                        # row_type_table[local_c] == -1: FUN_00444ae2 anchor
                        iVar18 = local_10 + 1
                        arg_kind.value = 6
                        local_4c = _Pair8(local_14 + 1, iVar18)
                        in_ST0 = FUN_00444ae2(arg_x, arg_y, arg_z, local_c,
                                              local_4c.hi, local_4c)
                        iVar7 = record_increment.value
                        iVar13 = local_14 + 1
                        local_14 = _i32(local_14
                                        + record_increment.value)
                        seg_start_index[iVar18] = iVar13
                        seg_end_index[iVar18] = local_14
                        seg_mode_flag[iVar18] = iVar7
                        network_type_selectors[iVar18] = 3
                        # LAB_0042949d marking
                        local_10 = iVar6 + 1
                        if local_c[0] == arg_row_ref.value:
                            iVar6 = (local_18 - local_3c.hi) + 1
                            if 0 < iVar6:
                                piVar21 = local_3c.hi
                                if 3 < iVar6:
                                    while True:
                                        iVar6 = iVar6 + -4
                                        element_records_c[piVar21] \
                                            = local_10
                                        element_records_c[piVar21 + 1] \
                                            = local_10
                                        element_records_c[piVar21 + 2] \
                                            = local_10
                                        element_records_c[piVar21 + 3] \
                                            = local_10
                                        piVar21 = piVar21 + 4
                                        if not (3 < iVar6):
                                            break
                                if 0 < iVar6:
                                    while True:
                                        iVar6 = iVar6 + -1
                                        element_records_c[piVar21] \
                                            = local_10
                                        piVar21 = piVar21 + 1
                                        if not (0 < iVar6):
                                            break
                else:
                    # ---- LAB_00429261 (local_c != arg_row_ref): create ====
                    Var26 = FUN_0043a944(arg_kind, local_c)
                    iVar7 = 1
                    if panel_merge_mode.value != 0:
                        iVar7 = arg_kind.value
                    arg_kind.value = iVar7
                    in_ST0 = FUN_0043f39f(arg_x, arg_y, arg_z, arg_kind)
                    iVar15 = iVar6 + 1
                    iVar13 = local_14 + 1
                    local_14 = _i32(local_14 + record_increment.value)
                    seg_end_index[iVar15] = local_14
                    seg_start_index[iVar15] = iVar13
                    seg_mode_flag[iVar15] = record_increment.value
                    network_type_selectors[iVar15] = arg_kind.value
                    link_record_count[iVar15] = 0
                    iVar18 = (local_14 - iVar13) + 1
                    if 0 < iVar18:
                        _copy_panel_record(iVar13, iVar18)
                    # LAB_0042949d marking
                    local_10 = iVar6 + 1
                    if local_c[0] == arg_row_ref.value:
                        iVar6 = (local_18 - local_3c.hi) + 1
                        if 0 < iVar6:
                            piVar21 = local_3c.hi
                            if 3 < iVar6:
                                while True:
                                    iVar6 = iVar6 + -4
                                    element_records_c[piVar21] = local_10
                                    element_records_c[piVar21 + 1] \
                                        = local_10
                                    element_records_c[piVar21 + 2] \
                                        = local_10
                                    element_records_c[piVar21 + 3] \
                                        = local_10
                                    piVar21 = piVar21 + 4
                                    if not (3 < iVar6):
                                        break
                            if 0 < iVar6:
                                while True:
                                    iVar6 = iVar6 + -1
                                    element_records_c[piVar21] = local_10
                                    piVar21 = piVar21 + 1
                                    if not (0 < iVar6):
                                        break
                    else:
                        iVar6 = (local_18 - local_3c.hi) + 1
                        if 0 < iVar6:
                            piVar21 = local_3c.hi
                            piVar19 = local_3c.hi + local_3c.lo
                                                 # + (int)local_3c
                            # VERIFY iteration-22 FIX (capstone 0x4294c6 /
                            # 0x4294d2): native writes BOTH element_records_c
                            # ([EBX*4+0x1dc8f18], index [EBP-0x34]) AND
                            # element_records_a ([ESI*4+0x1dc6fdc], index
                            # [EBP-0x34]+[EBP-0x38]) in this lockstep loop;
                            # the translation had rendered the second target
                            # as element_records_d (0x1dcafe4), so the
                            # a[local_3c.hi+local_3c.lo ..] span was never
                            # filled (native a[59..116]=2 vs port 0 - the
                            # geo-pass dword-table gap that zeroed every
                            # second-call geometric increment).
                            if 3 < iVar6:
                                while True:
                                    element_records_c[piVar21] = local_10
                                    element_records_a[piVar19] = local_10
                                    element_records_a[piVar19 + 1] \
                                        = local_10
                                    element_records_c[piVar21 + 1] \
                                        = local_10
                                    element_records_c[piVar21 + 2] \
                                        = local_10
                                    iVar6 = iVar6 + -4
                                    element_records_c[piVar21 + 3] \
                                        = local_10
                                    element_records_a[piVar19 + 2] \
                                        = local_10
                                    element_records_a[piVar19 + 3] \
                                        = local_10
                                    piVar21 = piVar21 + 4
                                    piVar19 = piVar19 + 4
                                    if not (3 < iVar6):
                                        break
                            if 0 < iVar6:
                                while True:
                                    iVar6 = iVar6 + -1
                                    element_records_c[piVar21] = local_10
                                    element_records_a[piVar19] = local_10
                                    piVar21 = piVar21 + 1
                                    piVar19 = piVar19 + 1
                                    if not (0 < iVar6):
                                        break
                # ---- LAB_00429585: reload shadow dwords ===================
                local_24 = arg_x_shadow.value
                piStack_20 = arg_x_shadow.value
                local_2c = arg_y_shadow.value
                piStack_28 = arg_y_shadow.value
                local_34 = arg_z_shadow.value
                piStack_30 = arg_z_shadow.value
            bVar23 = local_c[0] != arg_row_ref.value
            local_4c = _Pair8(local_4c.lo, bVar23)  # CONCAT14(bVar23,
                                                    # (int)local_4c)
            # 0x4295bb (VERIFIED vs listing): enter iff
            # row_type_table[local_c] != -1 && local_c == arg_row_ref &&
            # panel_merge_mode != 0 && (iVar13 == 3 || == 2)
            if row_type_table[local_c[0]] != -1 and not bVar23 and \
                    panel_merge_mode.value != 0 and \
                    (local_44.lo == 3 or local_44.lo == 2):
                local_4c = _Pair8(local_3c.hi, bVar23)  # CONCAT14(bVar23,
                                                        # local_3c._4_4_)
                iVar6 = (local_18 - local_3c.hi) + 1
                if 0 < iVar6:
                    piVar21 = local_3c.hi
                    pdVar16 = local_3c.hi        # element of
                                                 # geometry_plane_03
                    local_3c = _Pair8(
                        ((local_3c.hi + (1 if local_3c.hi < 0 else 0))
                         >> 1) + -1,
                        local_3c.hi)
                    while True:
                        if local_4c.lo != local_44.hi:
                            arg_x.value = geometry_plane_03[pdVar16]
                            arg_kind.value = 5
                            arg_y.value = geometry_plane_07[pdVar16
                                                            + 0x1f3c]
                            arg_z.value = geometry_plane_11[pdVar16
                                                            + 0x3e78]
                            if local_4c.lo <= local_44.hi:
                                in_ST0 = local_4c.lo - local_3c.hi
                                angle_scratch.value = C_PI_4 \
                                    - (C_PI_4 / local_3c.hi) * in_ST0
                                                                    # 80-bit
                            if local_44.hi + 1 <= local_4c.lo:
                                in_ST0 = (local_4c.lo - local_44.hi) + -1
                                angle_scratch.value = C_PI_4 \
                                    - (C_PI_4 / local_3c.hi) * in_ST0
                            in_ST0 = FUN_0043f39f(arg_x, arg_y, arg_z,
                                                  arg_kind)
                            local_10 = local_10 + 1
                            iVar7 = local_14 + 1
                            local_14 = _i32(local_14
                                            + record_increment.value)
                            seg_start_index[local_10] = iVar7
                            seg_end_index[local_10] = local_14
                            seg_mode_flag[local_10] = record_increment.value
                            bVar23 = arg_kind.value == 5
                            network_type_selectors[local_10] = 0
                            if bVar23:
                                in_ST0 = angle_scratch.value
                                uVar8 = 0
                                if C_EPS < abs(in_ST0):   # strict >
                                    uVar8 = 0x32
                                network_type_selectors[local_10] = uVar8
                            element_records_c[piVar21] = local_10
                            iVar18 = (local_14 - iVar7) + 1
                            link_record_count[local_10] = 0
                            if 0 < iVar18:
                                _copy_panel_record(iVar7, iVar18)
                        pdVar16 = pdVar16 + 1
                        piVar21 = piVar21 + 1
                        iVar6 = iVar6 + -1
                        local_4c = _Pair8(local_4c.lo + 1, local_4c.hi)
                        if not (0 < iVar6):
                            break
                    local_24 = arg_x_shadow.value
                    piStack_20 = arg_x_shadow.value
                    local_2c = arg_y_shadow.value
                    piStack_28 = arg_y_shadow.value
                    local_34 = arg_z_shadow.value
                    piStack_30 = arg_z_shadow.value
                    element_records_c[local_44.hi] = local_10
            if local_4c.hi == 0:
                arg_x.value = geometry_plane_03[local_18]
                arg_y.value = geometry_plane_07[local_18]
                arg_z.value = geometry_plane_11[local_18]
                # 0x4299b8 VERIFIED DIVERGENCE (module docstring): native
                # enters the scan iff NOT(local_c == arg_row_ref &&
                # (iVar13 == 2 || iVar13 == 3)) && 0 < local_10.
                _matched = False
                if not (local_c[0] == arg_row_ref.value and
                        (local_44.lo == 2 or local_44.lo == 3)) \
                        and 0 < local_10:
                    piVar21 = 0
                    iVar7 = local_10
                    iVar6 = 1
                    while True:
                        in_ST0 = wake_seg_geometry[
                            panel_index_table[piVar21]]
                        in_ST1 = wake_vertex_y[
                            panel_index_table[piVar21]]
                        if abs(arg_z.value - wake_vertex_z[
                                panel_index_table[piVar21]]) < C_EPS \
                                and abs(arg_x.value - in_ST0) < C_EPS \
                                and abs(arg_y.value - in_ST1) < C_EPS:
                            iVar7 = (local_18 - local_3c.hi) + 1
                            if 0 < iVar7:
                                piVar21 = local_3c.hi
                                if 3 < iVar7:
                                    while True:
                                        iVar7 = iVar7 + -4
                                        element_records_c[piVar21] = iVar6
                                        element_records_c[piVar21 + 1] \
                                            = iVar6
                                        element_records_c[piVar21 + 2] \
                                            = iVar6
                                        element_records_c[piVar21 + 3] \
                                            = iVar6
                                        piVar21 = piVar21 + 4
                                        if not (3 < iVar7):
                                            break
                                while 0 < iVar7:
                                    element_records_c[piVar21] = iVar6
                                    piVar21 = piVar21 + 1
                                    iVar7 = iVar7 + -1
                            _matched = True
                            break  # goto LAB_00429dbd
                        iVar6 = iVar6 + 1
                        piVar21 = piVar21 + 1
                        iVar7 = iVar7 + -1
                        if not (0 < iVar7):
                            break
                # 0x429ae7 idiom: create iff any |diff| >= 1e-5
                if not _matched and (
                        C_EPS <= abs(arg_z.value - _pair2d(
                            _Pair8(local_34, piStack_30))) or
                        C_EPS <= abs(arg_x.value - _pair2d(
                            _Pair8(local_24, piStack_20))) or
                        C_EPS <= abs(arg_y.value - _pair2d(
                            _Pair8(local_2c, piStack_28)))):
                    Var26 = FUN_0043a944(arg_kind, local_c)
                    iVar6 = 1
                    if panel_merge_mode.value != 0:
                        iVar6 = arg_kind.value
                    arg_kind.value = iVar6
                    in_ST0 = FUN_0043f39f(arg_x, arg_y, arg_z, arg_kind)
                    local_10 = local_10 + 1
                    iVar7 = local_14 + 1
                    local_14 = _i32(local_14 + record_increment.value)
                    seg_end_index[local_10] = local_14
                    seg_mode_flag[local_10] = record_increment.value
                    seg_start_index[local_10] = iVar7
                    iVar6 = (local_14 - iVar7) + 1
                    network_type_selectors[local_10] = arg_kind.value
                    link_record_count[local_10] = 0
                    if 0 < iVar6:
                        _copy_panel_record(iVar7, iVar6)
                    iVar6 = (local_18 - local_3c.hi) + 1
                    if 0 < iVar6:
                        piVar21 = local_3c.hi
                        if 3 < iVar6:
                            while True:
                                iVar6 = iVar6 + -4
                                element_records_c[piVar21] = local_10
                                element_records_c[piVar21 + 1] = local_10
                                element_records_c[piVar21 + 2] = local_10
                                element_records_c[piVar21 + 3] = local_10
                                piVar21 = piVar21 + 4
                                if not (3 < iVar6):
                                    break
                        if 0 < iVar6:
                            while True:
                                iVar6 = iVar6 + -1
                                element_records_c[piVar21] = local_10
                                piVar21 = piVar21 + 1
                                if not (0 < iVar6):
                                    break
        # ---- LAB_00429dbd: next row =======================================
        local_c[0] = local_c[0] + 1
        local_1c = local_1c + -1
    # ===== 0x429dbd-0x42a964: trailing per-row anchor pass (section 4) =====
    local_18 = 0
    local_1c = group_size_table.value
    if 0 < group_size_table.value:
        piStack_20 = 0                     # &segment_enable_flags
        local_24 = 0                       # &row_point_counts
        while True:
            iVar6 = local_10
            if segment_enable_flags[piStack_20] != 0:
                if segment_enable_flags[piStack_20] < 0:
                    iVar13 = local_18 + 1
                    local_18 = row_point_counts[local_24] + local_18
                    arg_kind.value = 1
                    arg_x.value = wake_point_x0[local_18]
                    arg_y.value = wake_point_y0[local_18]
                    arg_z.value = wake_point_z0[local_18]
                    in_ST0 = FUN_0043f39f(arg_x, arg_y, arg_z, arg_kind)
                    iVar7 = local_10
                    iVar6 = local_10 + 1
                    iVar15 = local_14 + 1
                    local_14 = _i32(local_14 + record_increment.value)
                    seg_start_index[iVar6] = iVar15
                    seg_end_index[iVar6] = local_14
                    seg_mode_flag[iVar6] = record_increment.value
                    network_type_selectors[iVar6] = 10
                    iVar18 = (local_14 - iVar15) + 1
                    link_record_count[iVar6] = 0
                    if 0 < iVar18:
                        _copy_panel_record(iVar15, iVar18)
                    piStack_28 = (local_18 - iVar13) + 1
                    local_2c = 1 if piStack_28 < 1 else 0
                                                 # (double*)(uint)
                    if local_2c == 0:
                        piVar21 = iVar13          # &element_records_b
                        uVar17 = piStack_28
                        if 3 < piStack_28:
                            while True:
                                uVar17 = uVar17 - 4
                                element_records_b[piVar21] = iVar6
                                element_records_b[piVar21 + 1] = iVar6
                                element_records_b[piVar21 + 2] = iVar6
                                element_records_b[piVar21 + 3] = iVar6
                                piVar21 = piVar21 + 4
                                if not (3 < uVar17):
                                    break
                        if 0 < uVar17:
                            while True:
                                uVar17 = uVar17 - 1
                                element_records_b[piVar21] = iVar6
                                piVar21 = piVar21 + 1
                                if not (0 < uVar17):
                                    break
                    arg_x.value = wake_point_x1[local_18]
                    arg_y.value = wake_point_y1[local_18]
                    arg_z.value = wake_point_z1[local_18]
                    _matched = False
                    if 0 < iVar6:
                        piVar21 = 0              # &panel_index_table
                        iVar18 = iVar6
                        while True:
                            in_ST0 = wake_seg_geometry[
                                panel_index_table[piVar21]]
                            in_ST1 = wake_vertex_y[
                                panel_index_table[piVar21]]
                            if abs(arg_z.value - wake_vertex_z[
                                    panel_index_table[piVar21]]) < C_EPS \
                                    and abs(arg_x.value - in_ST0) < C_EPS \
                                    and abs(arg_y.value - in_ST1) < C_EPS:
                                if local_2c == 0:
                                    piVar21 = iVar13  # &element_records_d
                                    uVar17 = piStack_28
                                    if 3 < piStack_28:
                                        while True:
                                            uVar17 = uVar17 - 4
                                            element_records_d[piVar21] \
                                                = local_10
                                            element_records_d[
                                                piVar21 + 1] = local_10
                                            element_records_d[
                                                piVar21 + 2] = local_10
                                            element_records_d[
                                                piVar21 + 3] = local_10
                                            piVar21 = piVar21 + 4
                                            if not (3 < uVar17):
                                                break
                                    if 0 < uVar17:
                                        while True:
                                            uVar17 = uVar17 - 1
                                            element_records_d[piVar21] \
                                                = local_10
                                            piVar21 = piVar21 + 1
                                            if not (0 < uVar17):
                                                break
                                _matched = True
                                break  # goto LAB_0042a964
                            iVar18 = iVar18 + -1
                            piVar21 = piVar21 + 1
                            if not (0 < iVar18):
                                break
                    if not _matched:
                        arg_kind.value = 1
                        if panel_merge_mode.value != 0:
                            arg_kind.value = 2
                        local_10 = iVar6
                        in_ST0 = FUN_0043f39f(arg_x, arg_y, arg_z, arg_kind)
                        iVar6 = iVar7 + 2
                        iVar7 = local_14 + 1
                        local_14 = _i32(local_14 + record_increment.value)
                        seg_mode_flag[iVar6] = record_increment.value
                        seg_start_index[iVar6] = iVar7
                        seg_end_index[iVar6] = local_14
                        network_type_selectors[iVar6] = 2
                        iVar18 = (local_14 - iVar7) + 1
                        link_record_count[iVar6] = 0
                        if 0 < iVar18:
                            _copy_panel_record(iVar7, iVar18)
                        if local_2c == 0:
                            piVar21 = iVar13          # &element_records_d
                            piVar19 = piStack_28
                            if 3 < piStack_28:
                                while True:
                                    piVar19 = piVar19 - 4
                                    element_records_d[piVar21] = iVar6
                                    element_records_d[piVar21 + 1] = iVar6
                                    element_records_d[piVar21 + 2] = iVar6
                                    element_records_d[piVar21 + 3] = iVar6
                                    piVar21 = piVar21 + 4
                                    if not (3 < piVar19):
                                        break
                            if 0 < piVar19:
                                while True:
                                    piVar19 = piVar19 - 1
                                    element_records_d[piVar21] = iVar6
                                    piVar21 = piVar21 + 1
                                    if not (0 < piVar19):
                                        break
                else:
                    iVar18 = local_18 + 1
                    local_18 = local_18 + row_point_counts[local_24]
                    arg_x.value = wake_point_x1[local_18]
                    arg_kind.value = 1
                    arg_y.value = wake_point_y1[local_18]
                    arg_z.value = wake_point_z1[local_18]
                    Var26 = FUN_0043f39f(arg_x, arg_y, arg_z, arg_kind)
                    local_10 = local_10 + 1
                    iVar13 = local_14 + 1
                    iVar7 = _i32(local_14 + record_increment.value)
                    seg_start_index[local_10] = iVar13
                    iVar6 = record_increment.value
                    seg_end_index[local_10] = iVar7
                    seg_mode_flag[local_10] = iVar6
                    network_type_selectors[local_10] = 10
                    link_record_count[local_10] = 0
                    iVar6 = (iVar7 - iVar13) + 1
                    if 0 < iVar6:
                        _copy_panel_record(iVar13, iVar6)
                    iVar13 = (local_18 - iVar18) + 1
                    piStack_28 = 1 if iVar13 < 1 else 0
                    if piStack_28 == 0:
                        piVar21 = iVar18          # &element_records_d
                        iVar6 = iVar13
                        if 3 < iVar13:
                            while True:
                                iVar6 = iVar6 + -4
                                element_records_d[piVar21] = local_10
                                element_records_d[piVar21 + 1] = local_10
                                element_records_d[piVar21 + 2] = local_10
                                element_records_d[piVar21 + 3] = local_10
                                piVar21 = piVar21 + 4
                                if not (3 < iVar6):
                                    break
                        if 0 < iVar6:
                            while True:
                                iVar6 = iVar6 + -1
                                element_records_d[piVar21] = local_10
                                piVar21 = piVar21 + 1
                                if not (0 < iVar6):
                                    break
                    arg_x.value = wake_point_x0[local_18]
                    arg_y.value = wake_point_y0[local_18]
                    arg_kind.value = 1
                    arg_z.value = wake_point_z0[local_18]
                    if panel_merge_mode.value != 0:
                        arg_kind.value = 2
                    in_ST0 = FUN_0043f39f(arg_x, arg_y, arg_z, arg_kind)
                    iVar6 = local_10 + 1
                    iVar15 = iVar7 + 1
                    local_14 = _i32(iVar7 + record_increment.value)
                    seg_start_index[iVar6] = iVar15
                    seg_end_index[iVar6] = local_14
                    seg_mode_flag[iVar6] = record_increment.value
                    network_type_selectors[iVar6] = 2
                    iVar7 = (local_14 - iVar15) + 1
                    link_record_count[iVar6] = 0
                    if 0 < iVar7:
                        _copy_panel_record(iVar15, iVar7)
                    if piStack_28 == 0:
                        piVar21 = iVar18          # &element_records_b
                        if 3 < iVar13:
                            while True:
                                iVar13 = iVar13 + -4
                                element_records_b[piVar21] = iVar6
                                element_records_b[piVar21 + 1] = iVar6
                                element_records_b[piVar21 + 2] = iVar6
                                element_records_b[piVar21 + 3] = iVar6
                                piVar21 = piVar21 + 4
                                if not (3 < iVar13):
                                    break
                        if 0 < iVar13:
                            while True:
                                iVar13 = iVar13 + -1
                                element_records_b[piVar21] = iVar6
                                piVar21 = piVar21 + 1
                                if not (0 < iVar13):
                                    break
            # ---- LAB_0042a964: next row ===================================
            local_10 = iVar6
            piStack_20 = piStack_20 + 1
            local_24 = local_24 + 1
            local_1c = local_1c + -1
            if not (0 < local_1c):
                break
    # ===== 0x42a985-0x42a9f3: summary write + reports (VERIFIED tail) ======
    iteration_continue_flag[0] = local_10
    link_record_count[0] = local_14
    piStack_30 = 0
    # native keeps the high dword of the dead stack slot (undefined
    # residue); the FUN_00444f80 value-token convention is (value, 0)
    # (same shape as FUN_0042b357's T_47AB20 write).
    local_3c = _Pair8(local_10, 0)   # local_3c._0_4_ = local_10
    # one shared &piStack_30 cell for the call pair: the first call's
    # acquire writes the cb at +4 (native *(param_1 + 4)); a fresh list
    # literal per call would lose that link.
    link_cell = [piStack_30]
    FUN_00444f80(link_cell, 0x42, 0x784FF00, DAT_0047ab20,
                 local_3c, DAT_00482b00)
    local_3c = _Pair8(link_record_count[0], local_3c.hi)  # = link_record_count
                                                         # (just stored)
    FUN_004455e0(link_cell, DAT_0047ab18, local_3c)
    return


FUN_00427bc1 = panel_segment_merge_build  # legacy alias for callers

