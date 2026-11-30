"""row_splice_kind2 (FUN_00435e68) — readable translation of Pansym98.exe
code at 0x435e68.

Native address range: 0x435e68 .. 0x43a67e (exclusive end), 18454 addresses,
427 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_00435e68()  [unknown; body shows
                   void FUN_00435e68(int *param_1, int *param_2)  [cdecl]]
Callers:           0x43a7d9 (kind-2 gate of panel_normal_dispatch_scan).
Callees:           FUN_00435034 (0x435034, polished: chord_table_interpolate_3d);
                   FUN_00443caf (0x443caf, pending);
                   FUN_0044400f (0x44400f, pending);
                   FUN_004338c5 (0x4338c5, polished: quad_panel_normal_engine);
                   FUN_0044c058 (0x44c058, pending x87 ST0-arg helper);
                   FUN_004455e0 (0x4455e0, pending);
                   FUN_00454120 (0x454120, pending);
                   FUN_00440def (0x440def, pending);
                   FUN_00444f80 (0x444f80, pending).
Constants:         double@0x47ab50/54 = 0.0 (dword pair).  0x47ab78,
                   0x47ac20, 0x47ac38, 0x47ac48 = runtime .data doubles
                   (UNRESOLVED value; prior banking: 0x47ab78 UNRESOLVED
                   (iter 10), 0x47ac20 = 1e-4 (FUN_00435034 bank)).
Translation notes:
- VERIFIED DIVERGENCE 1 (min-search gate, native 0x4391f0-0x439229 vs
  pseudo lines 1794-1800): native is
      fVar38 = FUN_0044c058(<3-square sum>); nearest_dist_last = fVar38
      FCOMP [nearest_dist_min]; FNSTSW; AND AH,0x41; JZ 0x43921a(error)
  i.e. ERROR (FUN_00444f80 token 0x48322c, then return) iff fVar38 >
  nearest_dist_min ORDERED; otherwise nearest_dist_min = nearest_dist_last,
  nearest_min_index = run_idx, and the loop EXITS when y_runs == 1
  (CMP [EBP-0x54],1; JZ post-loop).  Ghidra renders the inverted
  condition `if ((fVar38 <= nearest_dist_min) && (..., y_runs == 1))
  error` — translated per assembly.
- VERIFIED DIVERGENCE 2 (found gate, native 0x43983a-0x43986a vs pseudo
  line 1977): native FCOMP [EBP-0xd0]; AND AH,0x5; JP found-block, i.e.
  the FOUND stores execute iff (double)CONCAT44(DAT_00675524,DAT_00675520)
  < (double)CONCAT44(uStack_d0,local_d4) STRICTLY (ordered); Ghidra
  renders `<=` (differs on equality only) — translated per assembly.
  (The structurally identical gate at pseudo line 1881 uses AND AH,0x41;
  JZ = ordered `<` and MATCHES Ghidra.)
- VERIFIED MATCH: selection at pseudo line 936 (native AND AH,0x5; JNP
  after FCOMP fVar39 vs fVar38) = `if (fVar37 <= fVar39)` exactly.
  VERIFIED MATCH: pseudo line 2388 gate (AND AH,0x41; JNP) = Ghidra's
  (NAN || fVar38 < fVar37 == (fVar38 == fVar37)) semantics (body iff
  fVar38 > 0x47ac20 ordered, or unordered).  VERIFIED MATCH: the
  nearest_dist_min < nearest_dist_last min gates (SETZ after AND AH,0x41,
  e.g. pseudo lines 979/1032) — Ghidra correct.  All twelve
  nearest_query_found == 1 / != 0 FUN_0044400f found-flag blocks match
  the assembly (CMP [0x24e47f8],1; JZ found / CMP ...,0; J(N)Z found).
- Emit region modelled as ONE physical array per region (the native
  copies slide BOTH src and dst by 8 bytes per row, so consecutive
  rows overlap data-dependently; ADD EDI,0x8 / ADD ECX,0x8 verified in
  the listing):
    geometry_plane_00 @ 0x26738f8: source panel, 12 fields stride 1999
      elem {0,1999,...,21989}, row slide +1 elem.  Views: 0x26832d8 =
      [7996+k] (field 4), 0x2692cb8 = [15992+k] (field 8),
      0x26a2698 = [23988+k] (sum columns, fields {0,1999,3998}).
    packed_record_scratch @ 0x2506bd8: strip copy (x side), 12 fields
      stride 600 elem at {1+600*j}, row slide +1.  Views: 0x2506be0=[1+k],
      0x2509158=[1200+k], 0x250b6d8=[2400+k], 0x250b6e0=[2401+k],
      0x25101e0=[4801+k].
    emit_region @ 0x24f8ad8: strip copy (y side), same layout.  Views:
      0x24f8ae0=[1+k], 0x24f9d98=[600+k], 0x24fb058=[1200+k],
      0x24fc318=[1800+k], 0x24fd5d8=[2400+k], 0x24fe898=[3000+k],
      0x24ffb58=[3600+k], 0x24ffb60=[3601+k], 0x2500e18=[4200+k],
      0x25020d8=[4800+k], 0x2503398=[5400+k], 0x2504658=[6000+k],
      0x2505918=[6600+k]  (same convention as FUN_0042f99e).
    running_element_index @ 0x24ea9d8: emit columns; the 12 named family
      bases are EXACTLY 600 elem apart (0x12c0 bytes), i.e. one 12-field
      record array, family j = [600*j + i].  Final-load bases:
      0x24ea9e0=[1+i], 0x24ebca0=[601+i], 0x24ecf60=[1201+i],
      0x24ee220=[1801+i], 0x24ef4e0=[2401+i], 0x24f07a0=[3001+i],
      0x24f1a60=[3601+i], 0x24f2d20=[4201+i], 0x24f3fe0=[4801+i],
      0x24f52a0=[5401+i], 0x24f6560=[6001+i], 0x24f7820=[6601+i].
- splice_row_work @ 0x6521b8: 100-elem-stride record arrays, fields
  {0,100,200} and {1,101,201}; views 0x6521c0=[1+k], 0x6524d8=[100+k],
  0x6524e0=[101+k], 0x6527f8=[200+k], 0x652800=[201+k].  The
  pseudo-line-900 override reads (&0x658f18 + count*8 bytes) alias
  splice_row_work[3500+count+{0,40,80}] (same byte address; adjacent
  regions).
- splice_w_panel @ 0x6533e0: W panel; views 0x653520=[40+k],
  0x653e20=[328+k], 0x654060=[400+k], 0x6541a0=[440+k], 0x654ce0=[800+k],
  0x654e20=[840+k], 0x655958=[1199+k], 0x655960=[1200+k],
  0x655a98=[1239+k], 0x6532a0=[-40+k].
- splice_e_panel @ 0x6583e0: 40-elem records, fields {0,40,80}; views
  0x658520=[40+k], 0x658660=[80+k], 0x658798=[119+k], 0x6587a0=[120+k],
  0x6588d8=[159+k], 0x6588e0=[160+k], 0x658a18=[199+k], 0x658a20=[200+k].
- splice_n_panel @ 0x658b58: 40-elem records, fields {1,41,81}; view
  0x658020=[-359+k].  splice_top_rows @ 0x658f18: fields {1,41,81} via
  0x658f20=[1+k], 0x659058=[40+k], 0x659198=[80+k].
- chord_work_area @ 0x600c98: FUN_00435034/00440def work area (views
  0x600f18=[80+k], 0x601198=[160+k], 0x601418=[240+k],
  0x601698=[320+k], 0x601918=[400+k], 0x601e18=[560+k],
  0x602098=[640+k]).  second_difference_scratch @ 0x601b98: small 2x3
  scratch; named aliases 0x601b98=[0], 0x601ba0=[1], 0x601c10=[14],
  0x601c18=[15], 0x601c88=[28], 0x601c90=[29].
  row_summary_group_a @ 0x63c8b8: [row_x_index + 38*j].
  row_summary_rows @ 0x63cef0: [row_x_index*60 + j].
  row_summary_first_x @ 0x63f380: [j], j=0..5.
- FUN_0044c058 is called with a value on the x87 stack; per
  iteration-6/8/10 convention the reconstructed ST0 argument (full
  sum of squares per the FLD/FSUB/FMUL/FADDP sequences in the listing)
  is passed positionally.
- Slot-reuse locals slot_count / slot_scan / slot_aux / slot_acc1 /
  slot_acc2 / slot_acc3 are modelled as _Pair8 (lo dword / hi dword
  with a double view); (undefined *)slot reads .lo, slot._4_4_ reads
  .hi, (undefined8 *)slot reads .lo, CONCAT44(a,b) -> hi=a,lo=b,
  CONCAT14(a,b) -> lo=b, hi=(a&0xFF)<<24.
- The raw dword pairs (local_6c/uStack_68, ...) are lo/hi dwords
  reassembled via CONCAT44 into the same stored double; modelled as
  plain double values (documented as identity).
- float10 modelled as binary64 (x87 80-bit rounding differences
  possible — marked inline where the sums are long).
- ffree(...) / extraout_ST1 / in_STx lines are dead x87-register
  artifacts; modelled as comments.
- The pending callees are imported under their legacy names so the real
  modules shadow the stubs once polished (cross-stream convention).
- UNRESOLVED: values of C_47AB78 (0x47ab78), C_47AC20 (0x47ac20,
  banked 1e-4 elsewhere), C_47AC38 (0x47ac38), C_47AC48 (0x47ac48) —
  runtime .data doubles.


Moved from the flat ``port_sync/FUN_00435e68.py`` to
``pansym/geometry/row_splice_kind2.py`` (deep-refactor step 22,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00435e68.py``
is now a module-alias transition shim resolving to this
module object."""

import struct
from typing import Dict, List, Optional, Union
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.geometry.chord_table_interpolate_3d import chord_table_interpolate_3d as _chord_interp
    from pansym.geometry.chord_table_interpolate_3d import FUN_00435034  # legacy alias of the same
except ImportError:
    def FUN_00435034(*args):
        raise NotImplementedError("FUN_00435034 (0x435034) pending export")
try:
    from pansym.geometry.quad_panel_normal_engine import quad_panel_normal_engine as _normal_engine
    from pansym.geometry.quad_panel_normal_engine import FUN_004338c5  # legacy alias of the same
except ImportError:
    def FUN_004338c5(*args):
        raise NotImplementedError("FUN_004338c5 (0x4338c5) pending export")
try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending)
except ImportError:
    def FUN_00444f80(*args):
        raise NotImplementedError("FUN_00444f80 (0x444f80) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending)
except ImportError:
    def FUN_004455e0(*args):
        raise NotImplementedError("FUN_004455e0 (0x4455e0) is a pending export")
try:
    from pansym.geometry.block_candidate_pack_normals import FUN_00443caf  # native 0x443caf (pending)
except ImportError:
    def FUN_00443caf(*args):
        raise NotImplementedError("FUN_00443caf (0x443caf) is a pending export")
try:
    from pansym.geometry.ray_block_intersect_scan import FUN_0044400f  # native 0x44400f (pending)
except ImportError:
    def FUN_0044400f(*args):
        raise NotImplementedError("FUN_0044400f (0x44400f) is a pending export")
try:
    from pansym.native.crtmath import FUN_0044c058  # native 0x44c058 (pending, ST0 arg)
except ImportError:
    def FUN_0044c058(*args):
        raise NotImplementedError("FUN_0044c058 (0x44c058) is a pending export")
try:
    from pansym.native.ipow_square_multiply import FUN_00454120  # native 0x454120 (pending)
except ImportError:
    def FUN_00454120(*args):
        raise NotImplementedError("FUN_00454120 (0x454120) is a pending export")
try:
    from pansym.geometry.emit_grid_interpolate import FUN_00440def  # native 0x440def (pending)
except ImportError:
    def FUN_00440def(*args):
        raise NotImplementedError("FUN_00440def (0x440def) is a pending export")


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _div(a: int, b: int) -> int:
    """C int division (truncation toward zero)."""
    a, b = _i32(a), _i32(b)
    if b == 0:
        raise ZeroDivisionError("native idiv would fault")
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q


def _lo_dword(v: float) -> int:
    return struct.unpack("<I", struct.pack("<d", float(v))[:4])[0]


def _hi_dword(v: float) -> int:
    return struct.unpack("<I", struct.pack("<d", float(v))[4:])[0]


def _mk_double(hi: int, lo: int) -> float:
    return struct.unpack("<d", struct.pack("<II", _u32(lo), _u32(hi)))[0]


class _Cell32:
    """One 4-byte cell passed by reference (int* / out-param holder)."""

    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _i32(value)


class _Pair8:
    """One 8-byte slot viewed as two dwords (lo, hi) plus a double view."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0) -> None:
        self.lo = _i32(lo)
        self.hi = _i32(hi)

    def as_double(self) -> float:
        return _mk_double(self.hi, self.lo)

    def set_double(self, v: float) -> None:
        self.lo, self.hi = struct.unpack("<ii", struct.pack("<d", float(v)))

    def concat44(self, hi: int, lo: int) -> None:
        """CONCAT44(a, b): a = high dword, b = low dword."""
        self.hi = _i32(hi)
        self.lo = _i32(lo)

    def concat14(self, byte7: int, val_lo: int) -> None:
        """CONCAT14(a, b): a in bits 56..63, b (32-bit) in bits 0..31."""
        self.lo = _i32(val_lo)
        self.hi = _i32((byte7 & 0xFF) << 24)


class _F64:
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0) -> None:
        self.value = float(value)


class _I32:
    __slots__ = ("value",)

    def __init__(self, value: int = 0) -> None:
        self.value = _i32(value)


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells: Dict[int, float] = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str) -> None:
        self.name = name
        self.cells: Dict[int, int] = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


class _View:
    """Element-shifted view of an _F64Arr (for &base[k] callee args)."""

    __slots__ = ("arr", "off")

    def __init__(self, arr: _F64Arr, off: int) -> None:
        self.arr = arr
        self.off = off

    def __getitem__(self, idx: int) -> float:
        return self.arr[self.off + idx]

    def __setitem__(self, idx: int, v: float) -> None:
        self.arr[self.off + idx] = float(v)


C_ZERO = 0.0             # double @ 0x47ab50 (hi dword 0x47ab54)
C_47AB78 = _F64(2.0)     # double @ 0x47ab78 (image value, was UNRESOLVED)
C_47AC20 = _F64(1e-4)    # double @ 0x47ac20 (banked 1e-4 in FUN_00435034)
C_47AC38 = _F64(0.0)     # double @ 0x47ac38 (UNRESOLVED runtime value)
C_47AC48 = _F64(0.0)     # double @ 0x47ac48 (UNRESOLVED runtime value)

# Format-descriptor / string globals: address-only opaque cells.
FMT_47AB60 = object()    # @ 0x47ab60
FMT_47AB20 = object()    # @ 0x47ab20
FMT_47AB18 = object()    # @ 0x47ab18
FMT_4832C0 = object()    # @ 0x4832c0
FMT_48326C = object()    # @ 0x48326c
FMT_48322C = object()    # @ 0x48322c
FMT_4831F0 = object()    # @ 0x4831f0
FMT_483184 = object()    # @ 0x483184
record_source_rows: Optional[_F64Arr] = None  # @ 0x65c418 (late-bound;
                                         # see _ensure_record_source_rows)

# ------------------------------------------------------------- dword globals
panel_count = _SI32(0x26C58E0)     # @ 0x26c58e0 (panel count) (arena-backed: shared native cell)
panel_build_enable = _SI32(0x26C58E4)  # @ 0x26c58e4 (running removed-row total) (arena-backed: shared native cell)
segment_total_count = _SI32(0x26C58E8)  # @ 0x26c58e8 (panel count mirror) (arena-backed: shared native cell)
row_first_x = _SI32(0x601E10)     # @ 0x601e10 (first row, x side) (arena-backed: shared native cell)
row_first_y = _SI32(0x601E08)     # @ 0x601e08 (first row, y side) (arena-backed: shared native cell)
current_group_index = _SI32(0x601DE8)  # @ 0x601de8 (row_record_start_table[row_x]) (arena-backed: shared native cell)
group_dispatch_kind = _SI32(0x601DD4)  # @ 0x601dd4 (group_dispatch_table[...]) (arena-backed: shared native cell)
selector_sign = _SI32(0x601DC8)   # @ 0x601dc8 (selector ±1) (arena-backed: shared native cell)
row_scan_cursor = _SI32(0x601DC4)  # @ 0x601dc4 (row cursor) (arena-backed: shared native cell)
splice_found_count = _SI32(0x601DB8)  # @ 0x601db8 (uStack_68 final) (arena-backed: shared native cell)
nearest_min_index = _SI32(0x601D98)  # @ 0x601d98 (min-search index) (arena-backed: shared native cell)
splice_row_count = _SI32(0x601D84)  # @ 0x601d84 (y_half + 1) (arena-backed: shared native cell)
current_row_last = _SI32(0x601D74)  # @ 0x601d74 (current_group_index + x_runs - 1) (arena-backed: shared native cell)
current_row_first = _SI32(0x601D70)  # @ 0x601d70 (first_table_view[-1]) (arena-backed: shared native cell)
selected_row_index = _SI32(0x601D6C)  # @ 0x601d6c (arena-backed: shared native cell)
rows_removed_run = _SI32(0x601D60)  # @ 0x601d60 (arena-backed: shared native cell)
next_row_base = _SI32(0x601D9C)   # @ 0x601d9c (T26C58EC[row_x]) (arena-backed: shared native cell)
shared_state_block = _Cell32()  # @ 0x601dcc (shared state block, opaque)

pack_param_k = _Cell32()  # @ 0x601da0 (FUN_00440def out-param, int)
pack_param_m = _Cell32()  # @ 0x601da4
pack_param_n = _Cell32()  # @ 0x601da8
group_size_current = _Cell32()  # @ 0x601d7c (row_group_size_table[...])

# ------------------------------------------------------------- double cells
nearest_dist_min = _SF64(0x601D40)   # @ 0x601d40 (min accumulator) (arena-backed: shared native cell)
nearest_dist_last = _SF64(0x601D38)  # @ 0x601d38 (arena-backed: shared native cell)
nearest_dist_alt_a = _SF64(0x601D30)  # @ 0x601d30 (arena-backed: shared native cell)
nearest_dist_alt_b = _SF64(0x601D28)  # @ 0x601d28 (arena-backed: shared native cell)
# small scratch block 0x601b98..0x601cb8 (see header)
second_difference_scratch = _SF64Arr(0x601B98)  # @ 0x601b98 (arena-backed: shared native array)
# shared 0x65c380/0x65c388 pair (written by quad_panel_normal_engine)
panel_normal_y = _SF64(0x65C380)  # @ 0x65c380 (arena-backed: shared native cell)
panel_normal_z = _SF64(0x65C388)  # @ 0x65c388 (arena-backed: shared native cell)
# shared 0x65c390..0x65c3e8 block (filled below; consumed by FUN_004338c5)
corner1_block = [_F64() for _ in range(12)]  # @ 0x65c390 + 8*k, k=0..11

# --------------------------------------------------------- int table globals
row_first_index_table = _SI32Arr(0x26C58E8)  # @ 0x26c58e8 (arena-backed: shared native array)
row_first_index_table_p1 = _SI32Arr(0x26C58EC)  # @ 0x26c58ec (arena-backed: shared native array)
                                         # (== row_first_index_table[k+1])
row_total_points_table = _SI32Arr(0x26C5980)  # @ 0x26c5980 (arena-backed: shared native array)
row_record_start_table = _SI32Arr(0x26C5B48)  # @ 0x26c5b48 (arena-backed: shared native array)
group_size_table = _SI32Arr(0x24E2E00)  # @ 0x24e2e00 (count mirror) (arena-backed: shared native array)
group_dispatch_table = _SI32Arr(0x24E33A0)  # @ 0x24e33a0 (arena-backed: shared native array)
row_fill_table = _SI32Arr(0x24E30D0)  # @ 0x24e30d0 (arena-backed: shared native array)
row_group_size_table = _SI32Arr(0x24E41B0)  # @ 0x24e41b0 (arena-backed: shared native array)
row_point_end_table = _SI32Arr(0x26C5AB0)  # @ 0x26c5ab0 (arena-backed: shared native array)
running_count_table = _SI32Arr(0x26C5A1C)  # @ 0x26c5a1c (arena-backed: shared native array)
                                         # ([0x26] = +38)
row_type_table = _SI32Arr(0x66D21C)  # @ 0x66d21c (arena-backed: shared native array)

# ------------------------------------------------------ double array globals
geometry_plane_00 = _SF64Arr(0x26738F8)  # @ 0x26738f8 (source (arena-backed: shared native array)
                                         # panel, 12 fields stride 1999,
                                         # row slide +1; views:
                                         # 0x26832d8=[7996+k],
                                         # 0x2692cb8=[15992+k],
                                         # 0x26a2698=[23988+k])
packed_record_scratch = _SF64Arr(0x2506BD8)  # @ 0x2506bd8 (arena-backed: shared native array)
                                         # (x-side strip; views:
                                         # 0x2506be0=[1+k], 0x2509158=
                                         # [1200+k], 0x250b6d8=[2400+k],
                                         # 0x250b6e0=[2401+k],
                                         # 0x25101e0=[4801+k])
emit_region = _SF64Arr(0x24F8AD8)     # @ 0x24f8ad8 (y-side strip; views: (arena-backed: shared native array)
                                         # 0x24f8ae0=[1+k], 0x24f9d98=
                                         # [600+k], 0x24fb058=[1200+k],
                                         # 0x24fc318=[1800+k],
                                         # 0x24fd5d8=[2400+k],
                                         # 0x24fe898=[3000+k],
                                         # 0x24ffb58=[3600+k],
                                         # 0x24ffb60=[3601+k],
                                         # 0x2500e18=[4200+k],
                                         # 0x25020d8=[4800+k],
                                         # 0x2503398=[5400+k],
                                         # 0x2504658=[6000+k],
                                         # 0x2505918=[6600+k])
running_element_index = _SF64Arr(0x24EA9D8)  # @ 0x24ea9d8 (emit (arena-backed: shared native array)
                                         # records; family j = [600*j + i];
                                         # final-load bases: 0x24ea9e0=
                                         # [1+i], 0x24ebca0=[601+i],
                                         # 0x24ecf60=[1201+i],
                                         # 0x24ee220=[1801+i],
                                         # 0x24ef4e0=[2401+i],
                                         # 0x24f07a0=[3001+i],
                                         # 0x24f1a60=[3601+i],
                                         # 0x24f2d20=[4201+i],
                                         # 0x24f3fe0=[4801+i],
                                         # 0x24f52a0=[5401+i],
                                         # 0x24f6560=[6001+i],
                                         # 0x24f7820=[6601+i])
splice_row_work = _SF64Arr(0x6521B8)  # @ 0x6521b8 (100-stride (arena-backed: shared native array)
                                         # records, fields {0,100,200} and
                                         # {1,101,201}; views: 0x6521c0=
                                         # [1+k], 0x6524d8=[100+k],
                                         # 0x6524e0=[101+k], 0x6527f8=
                                         # [200+k], 0x652800=[201+k])
splice_w_panel = _SF64Arr(0x6533E0)  # @ 0x6533e0 (W panel; views: (arena-backed: shared native array)
                                         # 0x6532a0=[-40+k], 0x653520=
                                         # [40+k], 0x653e20=[328+k],
                                         # 0x654060=[400+k], 0x6541a0=
                                         # [440+k], 0x654ce0=[800+k],
                                         # 0x654e20=[840+k], 0x655958=
                                         # [1199+k], 0x655960=[1200+k],
                                         # 0x655a98=[1239+k])
splice_e_panel = _SF64Arr(0x6583E0)  # @ 0x6583e0 (40-elem records; (arena-backed: shared native array)
                                         # views: 0x658520=[40+k],
                                         # 0x658660=[80+k], 0x658798=
                                         # [119+k], 0x6587a0=[120+k],
                                         # 0x6588d8=[159+k], 0x6588e0=
                                         # [160+k], 0x658a18=[199+k],
                                         # 0x658a20=[200+k])
splice_n_panel = _SF64Arr(0x658B58)  # @ 0x658b58 (40-elem records, (arena-backed: shared native array)
                                         # fields {1,41,81}; view
                                         # 0x658020=[-359+k])
splice_top_rows = _SF64Arr(0x658F18)  # @ 0x658f18 (fields {1,41,81}; (arena-backed: shared native array)
                                         # views: 0x658f20=[1+k],
                                         # 0x659058=[40+k], 0x659198=[80+k])
chord_work_area = _SF64Arr(0x600C98)  # @ 0x600c98 (FUN_00435034/ (arena-backed: shared native array)
                                         # 00440def area; views 0x600f18=
                                         # [80+k], 0x601198=[160+k],
                                         # 0x601418=[240+k], 0x601698=
                                         # [320+k], 0x601918=[400+k],
                                         # 0x601e18=[560+k], 0x602098=
                                         # [640+k])
row_summary_group_a = _SF64Arr(0x63C8B8)  # @ 0x63c8b8 (arena-backed: shared native array)
                                         # ([row_x_index + 38*j])
row_summary_rows = _SF64Arr(0x63CEF0)  # @ 0x63cef0 (arena-backed: shared native array)
                                         # ([row_x_index*60 + j])
row_summary_first_x = _SF64Arr(0x63F380)  # @ 0x63f380 ([j], j=0..5) (arena-backed: shared native array)

# FUN_0044400f argument block @ 0x24e4800 (six doubles + flag dword)
nearest_query_arg = [_F64() for _ in range(6)]  # @ 0x24e4800 + 8*k
nearest_query_found = _SI32(0x24E47F8)  # @ 0x24e47f8 (found flag out-param) (arena-backed: shared native cell)
# FUN_0044400f found values (double triple at 0x675520)
nearest_query_result = _SF64Arr(0x675520)  # @ 0x675520 (arena-backed: shared native array)
                                         # ([0]=x, [1]=y @0x675528,
                                         # [2]=z @0x675530)


def _ensure_record_source_rows() -> None:
    """Late binder: record_source_rows @ 0x65c418 (record stride 0xb4
    elems, fields {0, 0xa8c=2700, 0x1518=5400})."""
    global record_source_rows
    if record_source_rows is None:
        record_source_rows = _F64Arr("record_source_rows")


# 12-field source/dest field offsets (elem)
_F12_SRC = [1999 * j for j in range(12)]          # geometry_plane_00 fields
_F12_DST = [1 + 600 * j for j in range(12)]       # strip fields


def _nearest_args_a(k: int, region: _F64Arr, f: List[int]) -> None:
    """First-call argument load: arg3=[k], arg0=[k+600], arg2=[k+1200],
    arg1=[k+1800], arg4=[k+2400], arg5=[k+3000]."""
    nearest_query_arg[3].value = region[k + f[0]]
    nearest_query_arg[0].value = region[k + f[1]]
    nearest_query_arg[2].value = region[k + f[2]]
    nearest_query_arg[1].value = region[k + f[3]]
    nearest_query_arg[4].value = region[k + f[4]]
    nearest_query_arg[5].value = region[k + f[5]]


def _nearest_args_b(k: int, region: _F64Arr, f: List[int]) -> None:
    """Second-call swapped load: arg0=[k], arg3=[k+600], arg1=[k+1200],
    arg4=[k+1800], arg5=[k+2400], arg2=[k+3000]."""
    nearest_query_arg[0].value = region[k + f[0]]
    nearest_query_arg[3].value = region[k + f[1]]
    nearest_query_arg[1].value = region[k + f[2]]
    nearest_query_arg[4].value = region[k + f[3]]
    nearest_query_arg[5].value = region[k + f[4]]
    nearest_query_arg[2].value = region[k + f[5]]


def _nearest_args_b_copy(k: int, region: _F64Arr, f: List[int]) -> None:
    """Second-call load, scan B shape: arg3=old arg0, arg4=old arg1,
    arg5=old arg2, arg0=[k], arg1=[k+1200], arg2=[k+2400]."""
    nearest_query_arg[3].value = nearest_query_arg[0].value
    nearest_query_arg[4].value = nearest_query_arg[1].value
    nearest_query_arg[5].value = nearest_query_arg[2].value
    nearest_query_arg[0].value = region[k + f[0]]
    nearest_query_arg[1].value = region[k + f[2]]
    nearest_query_arg[2].value = region[k + f[3]]


def _nearest_args_c1(k: int, region: _F64Arr) -> None:
    """First-call load, loop C / scan D shape: arg0=[k+1], arg3=[k+601],
    arg1=[k+1201], arg4=[k+1801], arg5=[k+2401], arg2=[k+3001]."""
    nearest_query_arg[0].value = region[k + 1]
    nearest_query_arg[3].value = region[k + 601]
    nearest_query_arg[1].value = region[k + 1201]
    nearest_query_arg[4].value = region[k + 1801]
    nearest_query_arg[5].value = region[k + 2401]
    nearest_query_arg[2].value = region[k + 3001]


def _nearest_args_c2(k: int, region: _F64Arr, f: List[int]) -> None:
    """Second-call load, loop C shape: arg0=old arg3, arg1=old arg4,
    arg2=old arg5, arg3=[k+f0], arg4=[k+f4], arg2->arg5=[k+f8]."""
    nearest_query_arg[0].value = nearest_query_arg[3].value
    nearest_query_arg[1].value = nearest_query_arg[4].value
    nearest_query_arg[2].value = nearest_query_arg[5].value
    nearest_query_arg[3].value = region[k + f[0]]
    nearest_query_arg[4].value = region[k + f[4]]
    nearest_query_arg[5].value = region[k + f[8]]


def _nearest_args_d2(k: int, region: _F64Arr, f: List[int]) -> None:
    """Second-call load, scan D shape: arg0=old arg3, arg1=old arg4,
    arg2=old arg5, arg3=[k+f1], arg4=[k+f5], arg5=[k+f9]."""
    nearest_query_arg[0].value = nearest_query_arg[3].value
    nearest_query_arg[1].value = nearest_query_arg[4].value
    nearest_query_arg[2].value = nearest_query_arg[5].value
    nearest_query_arg[3].value = region[k + f[1]]
    nearest_query_arg[4].value = region[k + f[5]]
    nearest_query_arg[5].value = region[k + f[9]]


def _nearest_args_e1(k: int) -> None:
    """First-call load, scan E shape (packed_record_scratch, fields
    {1+600j}): arg3=[k+1], arg0=[k+601], arg2=[k+1201], arg1=[k+1801],
    arg4=[k+2401], arg5=[k+3001]."""
    nearest_query_arg[3].value = packed_record_scratch[k + 1]
    nearest_query_arg[0].value = packed_record_scratch[k + 601]
    nearest_query_arg[2].value = packed_record_scratch[k + 1201]
    nearest_query_arg[1].value = packed_record_scratch[k + 1801]
    nearest_query_arg[4].value = packed_record_scratch[k + 2401]
    nearest_query_arg[5].value = packed_record_scratch[k + 3001]


def _nearest_args_f1(k: int) -> None:
    """First-call load, scan F shape (packed_record_scratch at
    0x2509158=[1201+k]): arg3=[k+1201], arg0=[k+1801], arg2=[k+2401],
    arg1=[k+3001], arg4=[k+3601], arg5=[k+4201]."""
    nearest_query_arg[3].value = packed_record_scratch[k + 1201]
    nearest_query_arg[0].value = packed_record_scratch[k + 1801]
    nearest_query_arg[2].value = packed_record_scratch[k + 2401]
    nearest_query_arg[1].value = packed_record_scratch[k + 3001]
    nearest_query_arg[4].value = packed_record_scratch[k + 3601]
    nearest_query_arg[5].value = packed_record_scratch[k + 4201]


def row_splice_kind2(param_1: List[int], param_2: List[int]) -> None:
    """Kind-2 row splice: fill the x/y strip copies from the source panel,
    locate nearest column points through the FUN_0044400f query block,
    assemble and smooth the spliced rows (chord_table_interpolate_3d),
    emit the result back into the panel and repair the row tables."""
    # ===================== 0x435e68: entry guard (pseudo lines 151-156)
    if 1999 < panel_count.value:
        FUN_00444f80([0], 0x42, 0x784ff00, FMT_47AB60, 0, FMT_4832C0, 0)
        return

    # ===================== strip fill, x side (pseudo lines 157-183)
    row_x_index = param_1[0]
    # first_table_view = &0x26c58ec + row_x_index (int* view;
    # first_table_view[-1] == row_first_index_table[row_x_index])
    first_table_view = row_first_index_table_p1
    row_first_x.value = row_first_index_table[row_x_index]
    x_rows_filled = 0
    x_row_count = (row_total_points_table[row_x_index]
                   - row_first_x.value) + 1
    if 0 < x_row_count:
        for k in range(x_row_count):
            x_rows_filled += 1
            src = row_first_x.value + k   # src row base (slide +1 elem)
            dst = 1 + k                   # dst row base (slide +1 elem)
            for j in range(12):
                packed_record_scratch[dst + 600 * j] = \
                    geometry_plane_00[src + _F12_SRC[j]]

    # ===================== strip fill, y side (pseudo lines 184-211)
    row_y_index = param_2[0]
    y_rows_filled = 0
    row_first_y.value = row_first_index_table[row_y_index]
    y_row_count = (row_total_points_table[row_y_index]
                   - row_first_y.value) + 1
    y_empty = 1 if y_row_count < 1 else 0
    if y_empty == 0:
        for k in range(y_row_count):
            y_rows_filled += 1
            src = row_first_y.value + k
            dst = 1 + k
            for j in range(12):
                emit_region[dst + 600 * j] = \
                    geometry_plane_00[src + _F12_SRC[j]]

    # ===================== table setup (pseudo lines 212-222)
    current_group_index.value = row_record_start_table[row_x_index]
    group_size_y = group_size_table[row_record_start_table[row_y_index]]
    emit_count = 0
    y_half = _i32((_u32(group_size_y) + (1 if group_size_y < 0 else 0))) >> 1  # SAR
    y_runs = _div(y_rows_filled, group_size_y)
    group_size_x = group_size_table[current_group_index.value]
    x_half = _i32((_u32(group_size_x) + (1 if group_size_x < 0 else 0))) >> 1  # SAR
    x_runs = _div(x_rows_filled, group_size_x)
    group_dispatch_kind.value = \
        group_dispatch_table[current_group_index.value]
    x_empty = 1 if x_rows_filled < 1 else 0
    run_len = x_rows_filled

    # ========== x-side emit-column filter (pseudo lines 223-257)
    if x_empty == 0:
        for i in range(x_rows_filled):
            keep = False
            if group_dispatch_kind.value == 2:
                keep = True
            else:
                probe = FUN_00454120(-1, _div(i, x_half) + 2)
                if -1 < probe:
                    keep = True
            if keep:
                emit_count += 1
                for j in range(12):
                    running_element_index[emit_count + 600 * j] = \
                        packed_record_scratch[1 + i + 600 * j]

    # ===================== 0x4361c9 (pseudo lines 258-262)
    FUN_00443caf(_Cell32(emit_count), shared_state_block)

    # ========== x-side column sums (pseudo lines 263-291)
    sum_x = C_ZERO
    sum_y = C_ZERO
    sum_z = C_ZERO
    if x_empty == 0:
        base = 23988 + row_first_x.value
        for r in range(run_len):
            k = base + r
            sum_x += geometry_plane_00[k]
            sum_y += geometry_plane_00[k + 1999]
            sum_z += geometry_plane_00[k + 0xf9e]
    # LAB_004362e8
    y_none = 1 if y_rows_filled < 1 else 0
    slot_acc1 = _Pair8()
    slot_acc2 = _Pair8()
    slot_acc3 = _Pair8()
    slot_count = _Pair8()
    slot_scan = _Pair8()
    slot_aux = _Pair8()
    slot_acc1.set_double(C_ZERO)
    slot_acc2.set_double(C_ZERO)
    slot_acc3.set_double(C_ZERO)
    slot_count.set_double(sum_x / run_len)
    slot_scan.set_double(sum_y / run_len)
    slot_aux.set_double(sum_z / run_len)
    # ---- y-side means, pass 1 (pseudo lines 300-321)
    if y_none == 0:
        base = 23988 + row_first_y.value
        for i in range(y_rows_filled):
            probe = FUN_00454120(-1, _div(i, y_half) + 2)
            if -1 < probe:
                slot_acc1.set_double(
                    (geometry_plane_00[base + i] / y_rows_filled)
                    * C_47AB78.value + slot_acc1.as_double())
                slot_acc2.set_double(
                    (geometry_plane_00[base + i + 1999] / y_rows_filled)
                    * C_47AB78.value + slot_acc2.as_double())
                slot_acc3.set_double(
                    (geometry_plane_00[base + i + 0xf9e] / y_rows_filled)
                    * C_47AB78.value + slot_acc3.as_double())
    # ---- y-side means, pass 2 (pseudo lines 322-346)
    mean2_x = C_ZERO
    mean2_y = C_ZERO
    mean2_z = C_ZERO
    if y_none == 0:
        base = 23988 + row_first_y.value
        for i in range(y_rows_filled):
            probe = FUN_00454120(-1, _div(i, y_half) + 1)
            if -1 < probe:
                mean2_x = (geometry_plane_00[base + i] / y_rows_filled) \
                    * C_47AB78.value + mean2_x
                mean2_y = (geometry_plane_00[base + i + 1999] / y_rows_filled) \
                    * C_47AB78.value + mean2_y
                mean2_z = (geometry_plane_00[base + i + 0xf9e] / y_rows_filled) \
                    * C_47AB78.value + mean2_z

    # ========== 3-D distances and selector (pseudo lines 347-372)
    selector = -1
    # 0x4364a3-0x4364d5: dist1 = FUN_0044c058(sum of squares vs
    # (slot_acc1, slot_acc2, slot_acc3))
    st0 = ((slot_aux.as_double() - slot_acc3.as_double()) *
           (slot_aux.as_double() - slot_acc3.as_double()) +
           (slot_count.as_double() - slot_acc1.as_double()) *
           (slot_count.as_double() - slot_acc1.as_double()) +
           (slot_scan.as_double() - slot_acc2.as_double()) *
           (slot_scan.as_double() - slot_acc2.as_double()))
    dist1 = FUN_0044c058(st0)
    # 0x4364dd-0x43650f: dist2 = FUN_0044c058(... vs (mean2_x, mean2_y, mean2_z))
    st0 = ((slot_aux.as_double() - mean2_z) * (slot_aux.as_double() - mean2_z) +
           (slot_count.as_double() - mean2_x) * (slot_count.as_double() - mean2_x) +
           (slot_scan.as_double() - mean2_y) * (slot_scan.as_double() - mean2_y))
    dist2 = FUN_0044c058(st0)
    # 0x436512-0x436529: FCOMP dist2 vs dist1; AND AH,0x41; SETZ ->
    # selector = 1 iff dist1 < dist2 (ordered) -- VERIFIED MATCH.
    if dist1 < dist2:
        selector = 1
    slot_count.lo = 1
    scan_span = y_half
    if selector != 1:
        slot_count.lo = y_half + 1
        scan_span = group_size_y
    slot_count.hi = 0
    scan_steps = scan_span + (1 - slot_count.lo)
    slot_aux.concat44(scan_steps, slot_count.lo)
    slot_scan.concat14(1 if selector != 1 else 0, scan_steps)
    scan_active = 0 < y_runs
    selector_sign.value = selector

    # ========== cursor loop A (pseudo lines 376-421)
    if 0 < scan_steps:
        cur = 0                               # splice_row_work cursor (elems)
        while True:
            if scan_active:
                k = slot_aux.lo
                for c in range(y_runs):
                    _nearest_args_a(k, emit_region, _F12_DST)
                    FUN_0044400f(shared_state_block)
                    if nearest_query_found.value == 1:
                        # LAB_00436720 found block
                        splice_row_work[cur + 1] = nearest_query_result[0]
                        slot_count.hi = _i32(slot_count.hi + 1)
                        splice_row_work[cur + 101] = nearest_query_result[1]
                        splice_row_work[cur + 201] = nearest_query_result[2]
                        cur += 1
                        break
                    _nearest_args_b(k, emit_region, _F12_DST)
                    FUN_0044400f(shared_state_block)
                    if nearest_query_found.value != 0:
                        splice_row_work[cur + 1] = nearest_query_result[0]
                        slot_count.hi = _i32(slot_count.hi + 1)
                        splice_row_work[cur + 101] = nearest_query_result[1]
                        splice_row_work[cur + 201] = nearest_query_result[2]
                        cur += 1
                        break
                    k += group_size_y
            steps_left = _i32(slot_aux.hi + -1)
            row_scan_cursor.value = slot_aux.lo
            slot_aux.concat44(steps_left, _i32(slot_aux.lo + 1))
            if not (0 < steps_left):
                break

    # ========== row scan B (pseudo lines 422-459)
    puVar20 = group_size_y
    if scan_active:
        k = 1200 + row_scan_cursor.value      # &DAT_024fb058 base
        for c in range(y_runs):
            _nearest_args_a(k, emit_region, _F12_DST)
            FUN_0044400f(shared_state_block)
            if nearest_query_found.value == 1:
                # LAB_00436863
                slot_count.hi = _i32(slot_count.hi + 1)
                splice_row_work[slot_count.hi] = nearest_query_result[0]
                splice_row_work[slot_count.hi + 100] = nearest_query_result[1]
                splice_row_work[slot_count.hi + 200] = nearest_query_result[2]
                break
            _nearest_args_b_copy(k, emit_region, _F12_DST)
            FUN_0044400f(shared_state_block)
            if nearest_query_found.value != 0:
                slot_count.hi = _i32(slot_count.hi + 1)
                splice_row_work[slot_count.hi] = nearest_query_result[0]
                splice_row_work[slot_count.hi + 100] = nearest_query_result[1]
                splice_row_work[slot_count.hi + 200] = nearest_query_result[2]
                break
            k += puVar20
    slot_aux.hi = 0x6521c0 + slot_count.hi * 8   # &DAT_006521c0 + hi (bytes)
    slot_aux.lo = slot_count.hi

    # ========== group_dispatch_kind != 2 section (pseudo lines 462-599)
    if group_dispatch_kind.value != 2:
        emit_count = 0
        if x_empty == 0:
            for i in range(run_len):
                probe = FUN_00454120(-1, _div(i, x_half) + 1)
                if -1 < probe:
                    emit_count += 1
                    for j in range(12):
                        running_element_index[emit_count + 600 * j] = \
                            packed_record_scratch[1 + i + 600 * j]
        FUN_00443caf(_Cell32(emit_count), shared_state_block)
        puVar20 = group_size_y
        x_empty = slot_count.hi
        # ---- cursor loop C (pseudo lines 504-551)
        if 0 < scan_steps:
            ptr = slot_aux.hi                 # byte pointer &splice_row_work[1+hi]
            while True:
                if scan_active:
                    k = slot_count.lo
                    for c in range(y_runs):
                        _nearest_args_c1(k, emit_region)
                        FUN_0044400f(shared_state_block)
                        if nearest_query_found.value == 1:
                            # LAB_00436aed
                            e = (ptr - 0x6521b8) // 8
                            splice_row_work[e + 1] = nearest_query_result[0]
                            x_empty = _i32(x_empty + 1)
                            splice_row_work[e + 101] = nearest_query_result[1]
                            splice_row_work[e + 201] = nearest_query_result[2]
                            ptr += 8
                            break
                        _nearest_args_c2(k, emit_region, _F12_DST)
                        FUN_0044400f(shared_state_block)
                        if nearest_query_found.value != 0:
                            e = (ptr - 0x6521b8) // 8
                            splice_row_work[e + 1] = nearest_query_result[0]
                            x_empty = _i32(x_empty + 1)
                            splice_row_work[e + 101] = nearest_query_result[1]
                            splice_row_work[e + 201] = nearest_query_result[2]
                            ptr += 8
                            break
                        k += puVar20
                scan_steps = _i32(slot_count.lo + 1)
                steps_left = _i32(slot_scan.lo + -1)  # (int)(undefined8 *)slot_scan = lo
                row_scan_cursor.value = slot_count.lo
                slot_scan.hi = steps_left
                slot_count.lo = scan_steps
                if not (0 < steps_left):
                    break
        # ---- row scan D (pseudo lines 552-597)
        puVar20 = group_size_y
        if scan_active:
            k = 1200 + row_scan_cursor.value
            for c in range(y_runs):
                _nearest_args_c1(k, emit_region)
                FUN_0044400f(shared_state_block)
                if nearest_query_found.value == 1:
                    # LAB_00436c34
                    FUN_00444f80([0], 0x42, 0x784ff00, FMT_47AB60, 0,
                                 FMT_48326C, 0)
                    if nearest_query_found.value == 1:
                        return
                    x_empty = _i32(x_empty + 1)
                    splice_row_work[x_empty] = nearest_query_result[0]
                    splice_row_work[x_empty + 100] = nearest_query_result[1]
                    splice_row_work[x_empty + 200] = nearest_query_result[2]
                    break
                _nearest_args_d2(k, emit_region, _F12_DST)
                FUN_0044400f(shared_state_block)
                if nearest_query_found.value != 0:
                    FUN_00444f80([0], 0x42, 0x784ff00, FMT_47AB60, 0,
                                 FMT_48326C, 0)
                    if nearest_query_found.value == 1:
                        return
                    x_empty = _i32(x_empty + 1)
                    splice_row_work[x_empty] = nearest_query_result[0]
                    splice_row_work[x_empty + 100] = nearest_query_result[1]
                    splice_row_work[x_empty + 200] = nearest_query_result[2]
                    break
                k += puVar20
        splice_found_count.value = x_empty

    # ========== y-side emit-column filter (pseudo lines 600-632)
    emit_count = 0
    if y_none == 0:
        for i in range(y_rows_filled):
            probe = FUN_00454120(-1, _div(i, y_half))
            if selector_sign.value == probe:
                emit_count += 1
                for j in range(12):
                    running_element_index[emit_count + 600 * j] = \
                        emit_region[1 + i + 600 * j]
    FUN_00443caf(_Cell32(emit_count), shared_state_block)

    # ========== scan E over x-side strip (pseudo lines 638-685)
    puVar20 = group_size_x
    y_none = 1 if x_runs < 1 else 0
    found_e = False
    xv = yv = zv = C_ZERO   # CONCAT44(uStack_*, local_*) reassembled doubles
    if y_none == 0:
        for r in range(x_runs):
            k = 1 + r * group_size_x          # &DAT_02506be0 row base
            _nearest_args_e1(k)
            FUN_0044400f(shared_state_block)
            if nearest_query_found.value == 1:
                # LAB_00436ebd: save raw dwords of the found triple
                xv = nearest_query_result[0]
                yv = nearest_query_result[1]
                zv = nearest_query_result[2]
                found_e = True
                break
            # second-call load (pseudo lines 667-672)
            nearest_query_arg[0].value = packed_record_scratch[k + 1]
            nearest_query_arg[3].value = packed_record_scratch[k + 601]
            nearest_query_arg[1].value = packed_record_scratch[k + 1201]
            nearest_query_arg[5].value = packed_record_scratch[k + 2401]
            nearest_query_arg[2].value = packed_record_scratch[k + 3001]
            nearest_query_arg[4].value = packed_record_scratch[k + 3601]
            FUN_0044400f(shared_state_block)
            if nearest_query_found.value == 1:
                xv = nearest_query_result[0]
                yv = nearest_query_result[1]
                zv = nearest_query_result[2]
                found_e = True
                break
    if not found_e:
        # 0x436f2e defaults from the strip head record (pseudo lines 680-685)
        xv = packed_record_scratch[1]
        yv = packed_record_scratch[2401]
        zv = packed_record_scratch[4801]

    # ========== scan F + row assembly (pseudo lines 686-751)
    puVar20 = group_size_x
    slot_count.concat44(slot_count.hi, 0x24ea9e0 + group_size_x * 8)  # lo = byte ptr
    found_f = False
    xd = yd = zd = C_ZERO   # second triple (raw dwords reassembled)
    if y_none == 0:
        for r in range(x_runs):
            k = 1201 + group_size_x + r * group_size_x  # &DAT_02509158 row base
            _nearest_args_f1(k - 1201)
            FUN_0044400f(shared_state_block)
            if nearest_query_found.value == 1:
                # LAB_0043703e
                xd = nearest_query_result[0]
                yd = nearest_query_result[1]
                zd = nearest_query_result[2]
                found_f = True
                break
            # second-call load (pseudo lines 714-719)
            nearest_query_arg[3].value = nearest_query_arg[0].value
            nearest_query_arg[4].value = nearest_query_arg[1].value
            nearest_query_arg[5].value = nearest_query_arg[2].value
            nearest_query_arg[0].value = packed_record_scratch[k]
            nearest_query_arg[1].value = packed_record_scratch[k + 1200]
            nearest_query_arg[2].value = packed_record_scratch[k + 1800]
            FUN_0044400f(shared_state_block)
            if nearest_query_found.value == 1:
                xd = nearest_query_result[0]
                yd = nearest_query_result[1]
                zd = nearest_query_result[2]
                found_f = True
                break
    if not found_f:
        # 0x370be defaults: raw dwords at 0x2506bd8 + group_size_x*8 + {0,2400,4800}
        b = group_size_x + 14399              # 0x1c1f8 bytes = 14399 elem
        xd = packed_record_scratch[b]
        yd = packed_record_scratch[b + 2400]
        zd = packed_record_scratch[b + 4800]
    # 0x4370d3 row assembly (pseudo lines 733-751)
    splice_row_work[1] = xv                 # DAT_006521c0
    splice_row_work[101] = yv               # DAT_006524e0
    row_idx = _i32(slot_count.hi + 1)
    slot_count.hi = row_idx
    splice_row_work[201] = zv               # DAT_00652800
    e = (slot_aux.hi - 0x6521b8) // 8       # slot_aux._4_4_ cursor (elems)
    splice_row_work[e - 1] = xd
    splice_row_work[e + 99] = yd
    slot_scan.concat44(slot_scan.hi, 0x6521c0 + row_idx * 8)  # lo = byte ptr
    splice_row_work[e + 199] = zd
    found_bytes = splice_found_count.value * 8
    prev_count = _i32(slot_count.hi + -1)
    splice_row_work[found_bytes // 8] = xv
    splice_row_work[found_bytes // 8 + 100] = yv
    splice_row_work[found_bytes // 8 + 200] = zv
    splice_row_work[splice_found_count.value] = xd
    splice_row_work[splice_found_count.value + 100] = yd
    splice_row_work[splice_found_count.value + 200] = zd
    splice_w_panel[-40] = C_ZERO            # DAT_006532a0 = 0.0

    # ========== length pass 1 over assembled rows (pseudo lines 753-770)
    # The ST0 arg is the 2-D sum (X[r+1]-X[r])^2 + (Y[r+1]-Y[r])^2
    # (Z-column reads dead).
    if 0 < prev_count:
        for r in range(prev_count):
            st0 = ((splice_row_work[2 + r] - splice_row_work[1 + r]) *
                   (splice_row_work[2 + r] - splice_row_work[1 + r]) +
                   (splice_row_work[102 + r] - splice_row_work[101 + r]) *
                   (splice_row_work[102 + r] - splice_row_work[101 + r]))
            seg_len = FUN_0044c058(st0)
            splice_row_work[542 + r] = seg_len + splice_row_work[541 + r]

    # ========== length pass 2 (pseudo lines 771-790)
    splice_w_panel[0] = C_ZERO                # DAT_006533e0 = 0.0
    if 0 < prev_count:
        k2 = (slot_aux.hi - 0x6521b8) // 8 + 100   # elem cursor
        for r in range(prev_count):
            k = k2 + r
            st0 = ((splice_row_work[k + 2] - splice_row_work[k + 1]) *
                   (splice_row_work[k + 2] - splice_row_work[k + 1]) +
                   (splice_row_work[k + 101] - splice_row_work[k]) *
                   (splice_row_work[k + 101] - splice_row_work[k]))
            seg_len = FUN_0044c058(st0)
            splice_w_panel[1 + r] = seg_len + splice_w_panel[r]

    # ========== selector + copy-out (pseudo lines 791-826)
    selector_valid = selector_sign.value != -1
    if selector_valid:
        mean2_y = slot_acc2.as_double()
        mean2_z = slot_acc3.as_double()
        mean2_x = slot_acc1.as_double()
    if 0 < slot_count.hi:
        # 0x43744e..0x4374ff: 4x-unrolled copy to the 3020-block
        # (dst stride 1; translated as the equivalent scalar loop)
        for r in range(slot_count.hi):
            splice_row_work[3020 + r] = splice_row_work[1 + r]
            splice_row_work[3060 + r] = splice_row_work[101 + r]
            splice_row_work[3100 + r] = splice_row_work[201 + r]

    # ========== copy rows to splice_top_rows (pseudo lines 827-863)
    row_copied = 0
    copy_count = (splice_found_count.value - slot_count.lo) + 1
    if 0 < copy_count:
        s = ((slot_scan.lo - 8) - 0x6521b8) // 8  # src elem base (hi+1)
        for r in range(copy_count):
            splice_top_rows[1 + r] = splice_row_work[s + r]
            row_copied += 1
            splice_top_rows[41 + r] = splice_row_work[s + 100 + r]
            splice_top_rows[81 + r] = splice_row_work[s + 200 + r]
        row_copied = copy_count

    # ========== splice_row_work reload, first half (pseudo lines 864-888)
    prev_count = 1
    reload_count = x_half + 1
    slot_scan.concat44(slot_scan.hi, reload_count)  # slot_scan.lo = reload_count
    slot_count.lo = 0
    if 0 < reload_count:
        for r in range(reload_count):
            splice_row_work[1 + r] = splice_n_panel[-359 + r]
            slot_count.lo = _i32(slot_count.lo + 1)
            splice_row_work[101 + r] = splice_n_panel[-359 + r + 40]
            splice_row_work[201 + r] = splice_n_panel[-359 + r + 80]
            if slot_count.hi < prev_count:
                e = (slot_aux.hi - 0x6521b8) // 8
                splice_row_work[1 + r] = splice_row_work[e + 3019]
                splice_row_work[101 + r] = splice_row_work[e + 3059]
                splice_row_work[201 + r] = splice_row_work[e + 3099]
            prev_count += 1

    # ========== splice_row_work reload, second half (pseudo lines 889-909)
    prev_count = 1
    record_count = row_copied                     # record count (pre-SHL)
    if 0 < reload_count:
        iVar9 = row_copied * 8
        for r in range(reload_count):
            b = slot_count.lo
            splice_row_work[b + 1] = splice_top_rows[1 + r]
            slot_count.lo = _i32(slot_count.lo + 1)
            splice_row_work[b + 101] = splice_top_rows[41 + r]
            splice_row_work[b + 201] = splice_top_rows[81 + r]
            if slot_count.hi < prev_count:
                # (&0x658f18 + iVar9 bytes) aliases splice_row_work[3500+count]
                splice_row_work[b + 1] = splice_row_work[3500 + record_count]
                splice_row_work[b + 101] = splice_row_work[3500 + record_count + 40]
                splice_row_work[b + 201] = splice_row_work[3500 + record_count + 80]
            prev_count += 1

    # ========== row_summary_group_a reads + closest-triple selection
    # (pseudo lines 910-940)
    dVar2 = row_summary_group_a[row_x_index]
    dVar3 = row_summary_group_a[row_x_index + 38]
    dVar4 = row_summary_group_a[row_x_index + 76]
    dVar5 = row_summary_group_a[row_x_index + 114]
    dVar6 = row_summary_group_a[row_x_index + 152]
    dVar7 = row_summary_group_a[row_x_index + 190]
    # 0x43798d..0x4379f5: dist2 = FUN_0044c058(sum vs (mean2_x,mean2_y,mean2_z))
    st0 = ((dVar4 - mean2_z) * (dVar4 - mean2_z) +
           (dVar2 - mean2_x) * (dVar2 - mean2_x) +
           (dVar3 - mean2_y) * (dVar3 - mean2_y))
    row_summary_first_x[0] = dVar2
    row_summary_first_x[1] = dVar3
    row_summary_first_x[2] = dVar4
    row_summary_first_x[3] = dVar5
    row_summary_first_x[4] = dVar6
    row_summary_first_x[5] = dVar7
    dist2 = FUN_0044c058(st0)
    # 0x4379f7..0x437a3b: dist1 = FUN_0044c058(sum vs (dVar5,dVar6,dVar7))
    st0 = ((dVar7 - mean2_z) * (dVar7 - mean2_z) +
           (dVar5 - mean2_x) * (dVar5 - mean2_x) +
           (dVar6 - mean2_y) * (dVar6 - mean2_y))
    dist1 = FUN_0044c058(st0)
    mean2_z = dVar7
    mean2_y = dVar6
    mean2_x = dVar5
    # 0x437a4b-0x437a6a: AND AH,0x5; JNP -> swap iff dist1 <= dist2
    # (VERIFIED MATCH)
    if dist1 <= dist2:
        mean2_z = dVar4
        mean2_y = dVar3
        mean2_x = dVar2

    # ========== comparison fill loop 1 (pseudo lines 941-1074)
    slot_count.lo = x_runs
    if y_none == 0:
        slot_acc1.lo = 0
        slot_acc1.hi = 1
        slot_acc2.hi = 0x140
        while True:  # outer: slot_count.lo iterations
            slot_acc2.lo = x_half
            if 0 < x_half:
                last_run = slot_acc1.hi == x_runs
                slot_acc3.lo = 0x6524d8       # &DAT_006524e0 (byte ptr)
                slot_acc3.hi = 1
                p22 = slot_acc2.hi // 8       # &DAT_006533e0 + slot_acc2.hi
                p28 = 40 + p22                # &DAT_00653520 + slot_acc2.hi
                p13 = 2401 + slot_acc1.lo     # &DAT_0250b6e0 + slot_acc1*8
                first_iter = 2
                while True:  # inner: x_half iterations
                    if first_iter == 2:
                        e9c = (slot_acc3.lo - 0x6521b8) // 8
                        st0 = ((splice_row_work[e9c + 200] - mean2_z) *
                               (splice_row_work[e9c + 200] - mean2_z) +
                               (splice_row_work[e9c] - mean2_x) *
                               (splice_row_work[e9c] - mean2_x) +
                               (splice_row_work[e9c + 100] - mean2_y) *
                               (splice_row_work[e9c + 100] - mean2_y))
                        nearest_dist_min.value = FUN_0044c058(st0)
                        st0 = ((packed_record_scratch[p13 + 2400] - mean2_z) *
                               (packed_record_scratch[p13 + 2400] - mean2_z) +
                               (packed_record_scratch[p13 - 2400] - mean2_x) *
                               (packed_record_scratch[p13 - 2400] - mean2_x) +
                               (packed_record_scratch[p13] - mean2_y) *
                               (packed_record_scratch[p13] - mean2_y))
                        nearest_dist_last.value = FUN_0044c058(st0)
                    take_work = nearest_dist_min.value < nearest_dist_last.value
                    if take_work:
                        iVar9 = slot_acc3.hi
                        if slot_count.hi < slot_acc3.hi:
                            iVar9 = slot_count.hi
                        splice_w_panel[p22] = splice_row_work[iVar9]
                        splice_w_panel[p22 + 400] = splice_row_work[100 + iVar9]
                        dVar2 = splice_row_work[200 + iVar9]
                    else:
                        splice_w_panel[p22] = packed_record_scratch[p13]
                        splice_w_panel[p22 + 400] = packed_record_scratch[p13 + 1200]
                        dVar2 = packed_record_scratch[p13 + 2400]
                    splice_w_panel[p22 + 800] = dVar2
                    at_inner_end = slot_acc3.hi == x_half
                    if at_inner_end:
                        if take_work:
                            e = (slot_aux.hi - 0x6521b8) // 8
                            splice_w_panel[p22 + 1] = splice_row_work[e - 1]
                            splice_w_panel[p22 + 0x191] = splice_row_work[e + 99]
                            dVar2 = splice_row_work[e + 199]
                        else:
                            splice_w_panel[p22 + 1] = packed_record_scratch[p13 - 1200]
                            splice_w_panel[p22 + 0x191] = packed_record_scratch[p13 + 1200]
                            dVar2 = packed_record_scratch[p13 + 3600]
                        splice_w_panel[p22 + 0x321] = dVar2
                    if last_run:
                        if first_iter == 2:
                            e9c = (slot_acc3.lo - 0x6521b8) // 8
                            st0 = ((splice_row_work[e9c + 200] - mean2_z) *
                                   (splice_row_work[e9c + 200] - mean2_z) +
                                   (splice_row_work[e9c] - mean2_x) *
                                   (splice_row_work[e9c] - mean2_x) +
                                   (splice_row_work[e9c + 100] - mean2_y) *
                                   (splice_row_work[e9c + 100] - mean2_y))
                            nearest_dist_alt_a.value = FUN_0044c058(st0)
                            st0 = ((packed_record_scratch[p13 + 3000] - mean2_z) *
                                   (packed_record_scratch[p13 + 3000] - mean2_z) +
                                   (packed_record_scratch[p13 - 1800] - mean2_x) *
                                   (packed_record_scratch[p13 - 1800] - mean2_x) +
                                   (packed_record_scratch[p13 + 600] - mean2_y) *
                                   (packed_record_scratch[p13 + 600] - mean2_y))
                            nearest_dist_alt_b.value = FUN_0044c058(st0)
                        if nearest_dist_alt_a.value < nearest_dist_alt_b.value:
                            iVar9 = slot_acc3.hi
                            if slot_count.hi < slot_acc3.hi:
                                iVar9 = slot_count.hi
                            splice_w_panel[p28] = splice_row_work[iVar9]
                            splice_w_panel[p28 + 400] = splice_row_work[100 + iVar9]
                            splice_w_panel[p28 + 800] = splice_row_work[200 + iVar9]
                            if at_inner_end:
                                splice_w_panel[p28 + 1] = splice_row_work[e9c - 99]
                                splice_w_panel[p28 + 0x191] = splice_row_work[e9c + 1]
                                dVar2 = splice_row_work[e9c + 101]
                                splice_w_panel[p28 + 0x321] = dVar2
                        else:
                            splice_w_panel[p28] = packed_record_scratch[p13 - 1800]
                            splice_w_panel[p28 + 400] = packed_record_scratch[p13 + 600]
                            splice_w_panel[p28 + 800] = packed_record_scratch[p13 + 3000]
                            if at_inner_end:
                                splice_w_panel[p28 + 1] = packed_record_scratch[p13 - 600]
                                splice_w_panel[p28 + 0x191] = packed_record_scratch[p13 + 1800]
                                dVar2 = packed_record_scratch[p13 + 4200]
                                splice_w_panel[p28 + 0x321] = dVar2
                    slot_acc3.hi = _i32(slot_acc3.hi + 1)
                    p22 += 1
                    p13 += 1
                    slot_acc3.lo = _i32(slot_acc3.lo + 8)
                    p28 += 1
                    first_iter += 1
                    slot_acc2.lo = _i32(slot_acc2.lo + -1)
                    if not (0 < slot_acc2.lo):
                        break
            slot_acc1.hi = _i32(slot_acc1.hi + 1)
            slot_acc1.lo = _i32(group_size_x + slot_acc1.lo)
            slot_acc2.hi = _i32(slot_acc2.hi + 0x140)
            slot_count.lo = _i32(slot_count.lo + -1)
            if not (0 < slot_count.lo):
                break

    # ========== comparison fill loop 2 (pseudo lines 1075-1215)
    slot_count.lo = x_runs
    if y_none == 0:
        iVar9 = group_size_x + (1 - slot_scan.lo)
        iVar14 = slot_scan.lo - x_half
        slot_acc1.lo = 0
        slot_acc1.hi = 1
        slot_acc2.hi = 0x140
        while True:  # outer: slot_count.lo iterations
            col_ec = slot_scan.lo
            if 0 < iVar9:
                p22 = 1199 + iVar14 + slot_acc2.hi // 8   # &0x655958 + off
                p28 = 1239 + iVar14 + slot_acc2.hi // 8   # &0x655a98 + off
                last_run = slot_acc1.hi == x_runs
                p13 = 2400 + slot_acc1.lo + slot_scan.lo   # &0x250b6d8 base
                first_iter = iVar9
                pf0 = 100 + iVar14                       # &0x6524d8 + off
                iVar10 = iVar14
                run_cursor = slot_scan.lo
                while True:  # inner: iVar9 iterations
                    run_cursor = _i32(run_cursor + 1)
                    next_f4 = iVar10 + 1
                    first_col = col_ec == slot_scan.lo
                    if first_col:
                        st0 = ((splice_row_work[pf0 + 100] - mean2_z) *
                               (splice_row_work[pf0 + 100] - mean2_z) +
                               (splice_row_work[pf0] - mean2_x) *
                               (splice_row_work[pf0] - mean2_x) +
                               (splice_row_work[pf0 - 100] - mean2_y) *
                               (splice_row_work[pf0 - 100] - mean2_y))
                        nearest_dist_min.value = FUN_0044c058(st0)
                        st0 = ((packed_record_scratch[p13 + 2400] - mean2_z) *
                               (packed_record_scratch[p13 + 2400] - mean2_z) +
                               (packed_record_scratch[p13 - 2400] - mean2_x) *
                               (packed_record_scratch[p13 - 2400] - mean2_x) +
                               (packed_record_scratch[p13] - mean2_y) *
                               (packed_record_scratch[p13] - mean2_y))
                        nearest_dist_last.value = FUN_0044c058(st0)
                    take_work = nearest_dist_min.value < nearest_dist_last.value
                    if take_work:
                        iVar11 = slot_count.hi
                        if iVar10 <= slot_count.hi:
                            iVar11 = run_cursor
                        splice_w_panel[p22] = splice_row_work[iVar11]
                        splice_w_panel[p22 + 400] = splice_row_work[100 + iVar11]
                        dVar2 = splice_row_work[200 + iVar11]
                    else:
                        splice_w_panel[p22] = packed_record_scratch[p13]
                        splice_w_panel[p22 + 400] = packed_record_scratch[p13 + 1200]
                        dVar2 = packed_record_scratch[p13 + 2400]
                    splice_w_panel[p22 + 800] = dVar2
                    at_inner_end = iVar10 == x_half
                    if at_inner_end:
                        if take_work:
                            e = (slot_aux.hi - 0x6521b8) // 8
                            splice_w_panel[p22 + 1] = splice_row_work[e - 1]
                            splice_w_panel[p22 + 0x191] = splice_row_work[e + 99]
                            dVar2 = splice_row_work[e + 199]
                        else:
                            splice_w_panel[p22 + 1] = packed_record_scratch[p13 - 1200]
                            splice_w_panel[p22 + 0x191] = packed_record_scratch[p13 + 1200]
                            dVar2 = packed_record_scratch[p13 + 3600]
                        splice_w_panel[p22 + 0x321] = dVar2
                    if last_run:
                        if first_col:
                            st0 = ((splice_row_work[pf0 + 100] - mean2_z) *
                                   (splice_row_work[pf0 + 100] - mean2_z) +
                                   (splice_row_work[pf0] - mean2_x) *
                                   (splice_row_work[pf0] - mean2_x) +
                                   (splice_row_work[pf0 - 100] - mean2_y) *
                                   (splice_row_work[pf0 - 100] - mean2_y))
                            nearest_dist_alt_a.value = FUN_0044c058(st0)
                            st0 = ((packed_record_scratch[p13 + 3000] - mean2_z) *
                                   (packed_record_scratch[p13 + 3000] - mean2_z) +
                                   (packed_record_scratch[p13 - 1800] - mean2_x) *
                                   (packed_record_scratch[p13 - 1800] - mean2_x) +
                                   (packed_record_scratch[p13 + 600] - mean2_y) *
                                   (packed_record_scratch[p13 + 600] - mean2_y))
                            nearest_dist_alt_b.value = FUN_0044c058(st0)
                        if nearest_dist_alt_a.value < nearest_dist_alt_b.value:
                            iVar11 = slot_count.hi
                            if iVar10 <= slot_count.hi:
                                iVar11 = run_cursor
                            splice_w_panel[p28] = splice_row_work[iVar11]
                            splice_w_panel[p28 + 400] = splice_row_work[100 + iVar11]
                            splice_w_panel[p28 + 800] = splice_row_work[200 + iVar11]
                            if at_inner_end:
                                e = (slot_aux.hi - 0x6521b8) // 8
                                splice_w_panel[p28 + 1] = splice_row_work[e - 1]
                                splice_w_panel[p28 + 0x191] = splice_row_work[e + 99]
                                dVar2 = splice_row_work[e + 199]
                                splice_w_panel[p28 + 0x321] = dVar2
                        else:
                            splice_w_panel[p28] = packed_record_scratch[p13 - 1800]
                            splice_w_panel[p28 + 400] = packed_record_scratch[p13 + 600]
                            splice_w_panel[p28 + 800] = packed_record_scratch[p13 + 3000]
                            if at_inner_end:
                                splice_w_panel[p28 + 1] = packed_record_scratch[p13 - 600]
                                splice_w_panel[p28 + 0x191] = packed_record_scratch[p13 + 1800]
                                dVar2 = packed_record_scratch[p13 + 4200]
                                splice_w_panel[p28 + 0x321] = dVar2
                    col_ec = _i32(col_ec + 1)
                    p22 += 1
                    pf0 += 1
                    p13 += 1
                    p28 += 1
                    first_iter = _i32(first_iter + -1)
                    iVar10 = next_f4
                    if not (0 < first_iter):
                        break
            slot_acc1.hi = _i32(slot_acc1.hi + 1)
            slot_acc1.lo = _i32(group_size_x + slot_acc1.lo)
            slot_acc2.hi = _i32(slot_acc2.hi + 0x140)
            slot_count.lo = _i32(slot_count.lo + -1)
            if not (0 < slot_count.lo):
                break

    # ========== chord_table_interpolate_3d double loop (pseudo lines 1216-1451)
    outer_total = x_runs + 1
    group_size_x = slot_scan.lo                 # (undefined8 *)slot_scan
    slot_count.concat44(slot_count.hi, outer_total)  # slot_count.lo = outer_total
    slot_aux.concat14(1 if outer_total < 1 else 0, slot_aux.lo)
    slot_scan.lo = outer_total
    if 1 <= outer_total:
        slot_acc1.hi = 0x140
        inner_left = slot_count.hi
        while True:  # outer: slot_scan.lo iterations
            o = slot_acc1.hi // 8               # 40*outer
            if 0 < group_size_x:
                for r in range(group_size_x):
                    chord_work_area[160 + r] = splice_w_panel[o + r]
                    chord_work_area[r] = splice_w_panel[o + r + 400]
                    chord_work_area[80 + r] = splice_w_panel[o + r + 800]
                    chord_work_area[161 + r] = splice_w_panel[o + r + 1]
                    chord_work_area[r + 1] = splice_w_panel[o + r + 401]
                    chord_work_area[81 + r] = splice_w_panel[o + r + 801]
            # LAB_004382bd: copy the -40 block to 0x601e18 ([560])
            if 0 < inner_left:
                for r in range(inner_left):
                    chord_work_area[560 + r] = splice_w_panel[-40 + o + r]
                    chord_work_area[561 + r] = splice_w_panel[-40 + o + r + 1]
                    chord_work_area[562 + r] = splice_w_panel[-40 + o + r + 2]
                    chord_work_area[563 + r] = splice_w_panel[-40 + o + r + 3]
            # LAB_0043830d: first chord_table_interpolate_3d call
            FUN_00435034(_View(chord_work_area, 160), _View(chord_work_area, 0),
                         _View(chord_work_area, 80), _View(chord_work_area, 560),
                         _View(chord_work_area, 400), _View(chord_work_area, 240),
                         _View(chord_work_area, 320), [group_size_x], [slot_aux.lo])
            # copy back into splice_w_panel (pseudo lines 1297-1334)
            if 0 < slot_aux.lo:
                for r in range(slot_aux.lo):
                    splice_w_panel[o + r] = chord_work_area[400 + r]
                    splice_w_panel[o + r + 400] = chord_work_area[240 + r]
                    splice_w_panel[o + r + 800] = chord_work_area[320 + r]
                    splice_w_panel[o + r + 1] = chord_work_area[401 + r]
                    splice_w_panel[o + r + 401] = chord_work_area[241 + r]
                    splice_w_panel[o + r + 801] = chord_work_area[321 + r]
            # LAB_0043843b: copy chord_work_area into the 0x655960 block
            if 0 < group_size_x:
                for r in range(group_size_x):
                    splice_w_panel[1200 + o + r] = chord_work_area[160 + r]
                    splice_w_panel[1200 + o + r + 400] = chord_work_area[r]
                    splice_w_panel[1200 + o + r + 800] = chord_work_area[80 + r]
                    splice_w_panel[1200 + o + r + 1] = chord_work_area[161 + r]
                    splice_w_panel[1200 + o + r + 401] = chord_work_area[r + 1]
                    splice_w_panel[1200 + o + r + 801] = chord_work_area[81 + r]
            # LAB_00438514: copy the 40-block to 0x601e18 ([560])
            if 0 < slot_aux.lo:
                for r in range(slot_aux.lo):
                    chord_work_area[560 + r] = splice_w_panel[o + r]
                    chord_work_area[561 + r] = splice_w_panel[o + r + 1]
                    chord_work_area[562 + r] = splice_w_panel[o + r + 2]
                    chord_work_area[563 + r] = splice_w_panel[o + r + 3]
            # second chord_table_interpolate_3d call (pseudo lines 1402-1407)
            FUN_00435034(_View(chord_work_area, 160), _View(chord_work_area, 0),
                         _View(chord_work_area, 80), _View(chord_work_area, 560),
                         _View(chord_work_area, 400), _View(chord_work_area, 240),
                         _View(chord_work_area, 320), [group_size_x], [slot_aux.lo])
            # copy back into the 0x655960 block (pseudo lines 1408-1445)
            if 0 < slot_aux.lo:
                for r in range(slot_aux.lo):
                    splice_w_panel[1200 + o + r] = chord_work_area[400 + r]
                    splice_w_panel[1200 + o + r + 400] = chord_work_area[240 + r]
                    splice_w_panel[1200 + o + r + 800] = chord_work_area[320 + r]
                    splice_w_panel[1200 + o + r + 1] = chord_work_area[401 + r]
                    splice_w_panel[1200 + o + r + 401] = chord_work_area[241 + r]
                    splice_w_panel[1200 + o + r + 801] = chord_work_area[321 + r]
            slot_acc1.hi = _i32(slot_acc1.hi + 0x140)
            slot_scan.lo = _i32(slot_scan.lo + -1)
            inner_left = slot_aux.lo
            if not (0 < slot_scan.lo):
                break

    # ========== emit pack into running_element_index (pseudo lines 1452-1626)
    group_size_x = _i32(slot_aux.lo + -1)
    local_10 = 0
    if y_none == 0:
        y_none = 0x140
        empty_pack = group_size_x < 1
        slot_count.concat14(1 if empty_pack else 0, slot_count.lo)
        slot_scan.lo = 1 if group_size_x < 4 else 0
        iVar9 = x_runs
        OFFS = [1, 601, 1201, 1801, 2401, 3601, 3001, 4201, 4801, 6011,
                5401, 6601]
        SRCS = [0, 1, 40, 41, 400, 401, 440, 441, 800, 801, 840, 841]
        while True:  # outer: x_runs iterations
            if not empty_pack:
                b = y_none // 8                # splice_w_panel base (40*outer)
                for s in range(group_size_x):
                    for j in range(12):
                        running_element_index[local_10 + s + OFFS[j]] = \
                            splice_w_panel[b + s + SRCS[j]]
                    local_10 += 1
            # LAB_004389e8: same from the 0x655960 block ([1200+b])
            if not empty_pack:
                b = 1200 + y_none // 8
                for s in range(group_size_x):
                    for j in range(12):
                        running_element_index[local_10 + s + OFFS[j]] = \
                            splice_w_panel[b + s + SRCS[j]]
                    local_10 += 1
            y_none = _i32(y_none + 0x140)
            iVar9 = _i32(iVar9 + -1)
            if not (0 < iVar9):
                break

    # ========== row_summary_rows copy + FUN_00440def (pseudo lines 1627-1664)
    iVar9 = slot_count.lo
    if slot_aux.hi == 0:
        for r in range(slot_count.lo):
            chord_work_area[640 + r] = row_summary_rows[row_x_index * 60 + r]
    pack_param_n.value = slot_count.lo
    pack_param_m.value = slot_count.lo
    pack_param_k.value = slot_aux.lo * 2 + -1
    c10 = _Cell32(local_10)
    FUN_00440def(c10, pack_param_k, pack_param_m, pack_param_n,
                 _View(chord_work_area, 640))
    local_10 = c10.value

    # ========== write-backs to row_summary_group_a (pseudo lines 1665-1673)
    row_summary_group_a[row_x_index] = splice_w_panel[40]
    row_summary_group_a[row_x_index + 38] = splice_w_panel[440]
    iVar14 = iVar9 * 0x140
    row_summary_group_a[row_x_index + 76] = splice_w_panel[840]
    row_summary_group_a[row_x_index + 114] = splice_w_panel[400 + 40 * iVar9]
    row_summary_group_a[row_x_index + 190] = splice_w_panel[800 + 40 * iVar9]
    iVar14 = segment_total_count.value
    row_summary_group_a[row_x_index + 152] = splice_w_panel[40 * iVar9]
    run_len = _i32(run_len - local_10)

    # ========== shift trailing rows down (pseudo lines 1674-1698)
    if iVar14 != row_x_index:
        next_row_base.value = row_first_index_table_p1[row_x_index]
        iVar9 = (panel_count.value - next_row_base.value) + 1
        if 0 < iVar9:
            for r in range(iVar9):
                for j in range(12):
                    geometry_plane_00[next_row_base.value - run_len + r +
                                      _F12_SRC[j]] = \
                        geometry_plane_00[next_row_base.value + r + _F12_SRC[j]]

    # ========== write x rows back into geometry_plane_00 (pseudo lines 1699-1720)
    if 0 < local_10:
        for r in range(local_10):
            for j in range(12):
                geometry_plane_00[row_first_x.value - 1 + r + 1 + 1999 * j] = \
                    running_element_index[1 + r + 600 * j]
    iVar9 = segment_total_count.value
    panel_count.value = _i32(panel_count.value - run_len)
    row_total_points_table[row_x_index] = \
        _i32(local_10 + first_table_view[-1] + -1)

    # ========== adjust trailing first/last row tables (pseudo 1721-1750)
    if row_x_index < iVar9:
        iVar9 = _i32(iVar9 - (row_x_index + 1)) + 1
        if 0 < iVar9:
            for r in range(iVar9):
                row_first_index_table[row_x_index + 1 + r] = \
                    _i32(row_first_index_table[row_x_index + 1 + r] - run_len)
                row_total_points_table[row_x_index + 1 + r] = \
                    _i32(row_total_points_table[row_x_index + 1 + r] - run_len)

    # ========== y-side strip refill (pseudo lines 1751-1774)
    run_len = 0
    if y_empty == 0:
        for r in range(y_row_count):
            run_len += 1
            for j in range(12):
                emit_region[1 + r + 600 * j] = \
                    geometry_plane_00[row_first_y.value + r + _F12_SRC[j]]

    # ========== minimum search over y columns (pseudo lines 1775-1806)
    # VERIFIED DIVERGENCE 1 (see header): native errors iff dist <
    # nearest_dist_min... -- error iff fVar38 > nearest_dist_min (ordered);
    # loop exits when y_runs == 1.
    nearest_dist_min.value = C_47AC38.value
    iVar9 = 1
    if scan_active:
        for c in range(y_runs):
            k = 3601 + c * group_size_y
            st0 = ((emit_region[k] - xv) * (emit_region[k] - xv) +
                   (emit_region[k + 1200] - yv) * (emit_region[k + 1200] - yv) +
                   (emit_region[k + 2400] - zv) * (emit_region[k + 2400] - zv))
            fVar38 = FUN_0044c058(st0)
            nearest_dist_last.value = fVar38
            if nearest_dist_min.value < fVar38:  # JZ(error) iff fVar38 > min
                FUN_00444f80([0], 0x42, 0x784ff00, FMT_47AB60, 0,
                             FMT_48322C, 0)
                return
            nearest_dist_min.value = nearest_dist_last.value
            nearest_min_index.value = iVar9
            if y_runs == 1:
                break
            iVar9 += 1

    # ========== 0x65c390 block fill (pseudo lines 1807-1821)
    y_row_count = (nearest_min_index.value - 1) * group_size_y
    y_empty = y_row_count + 1
    iVar9 = nearest_min_index.value * group_size_y
    corner1_block[0].value = emit_region[600 + y_empty]
    corner1_block[1].value = emit_region[y_empty]
    corner1_block[2].value = emit_region[1800 + iVar9]
    corner1_block[3].value = emit_region[1200 + iVar9]
    corner1_block[4].value = emit_region[3000 + y_empty]
    corner1_block[5].value = emit_region[2400 + y_empty]
    corner1_block[6].value = emit_region[4200 + iVar9]
    corner1_block[7].value = emit_region[3600 + iVar9]
    corner1_block[8].value = emit_region[5400 + y_empty]
    corner1_block[9].value = emit_region[4800 + y_empty]
    corner1_block[10].value = emit_region[6600 + iVar9]
    corner1_block[11].value = emit_region[6000 + iVar9]

    # ========== 0x4364c4: quad_panel_normal_engine (pseudo lines 1822-1826)
    FUN_004338c5()

    # ========== E loads from the found triple (pseudo lines 1827-1848)
    emit_count = 1
    running_element_index[1] = xv - C_47AC48.value
    running_element_index[601] = xv - C_47AC48.value
    running_element_index[1201] = xv
    running_element_index[1801] = xv
    slot_count.set_double(panel_normal_y.value * C_47AC48.value)
    running_element_index[2401] = yv - slot_count.as_double()
    running_element_index[3001] = yv + slot_count.as_double()
    dVar2 = panel_normal_z.value * C_47AC48.value
    fVar37 = zv - dVar2
    running_element_index[4801] = fVar37
    fVar38 = zv + dVar2
    running_element_index[5401] = fVar38
    running_element_index[6001] = fVar37
    running_element_index[6601] = fVar38
    running_element_index[3601] = running_element_index[2401]
    running_element_index[4201] = running_element_index[3001]
    FUN_00443caf(_Cell32(emit_count), shared_state_block)

    # ========== loop E (pseudo lines 1849-1918)
    puVar20 = group_size_y
    local_4c = 0
    local_5c = 1
    slot_scan.lo = y_half
    if slot_scan.hi != 0:
        local_5c = y_half + 1
        slot_scan.lo = group_size_y
    scan_steps = _i32(slot_scan.lo + (1 - local_5c))
    slot_aux.hi = scan_steps
    if 0 < scan_steps:
        slot_acc2.lo = 0x6583d8        # &DAT_006583d8 (byte ptr)
        slot_acc2.hi = local_5c
        goto_3961a = False
        while True:  # scan_steps iterations
            iVar9 = 1
            found_39552 = False
            if scan_active:
                k = slot_acc2.hi
                for c in range(y_runs):
                    _nearest_args_a(k, emit_region, _F12_DST)
                    FUN_0044400f(shared_state_block)
                    if nearest_query_found.value == 1:
                        # LAB_00439552
                        if xv < nearest_query_result[0]:
                            goto_3961a = True
                        else:
                            local_4c += 1
                            e = (slot_acc2.lo - 0x6583d8) // 8
                            splice_e_panel[e + 1] = nearest_query_result[0]
                            splice_e_panel[e + 41] = nearest_query_result[1]
                            splice_e_panel[e + 81] = nearest_query_result[2]
                            slot_acc2.lo = _i32(slot_acc2.lo + 8)
                        found_39552 = True
                        break                # goto LAB_004395fe
                    nearest_query_arg[0].value = nearest_query_arg[3].value
                    nearest_query_arg[1].value = nearest_query_arg[4].value
                    nearest_query_arg[2].value = nearest_query_arg[5].value
                    nearest_query_arg[3].value = emit_region[k + 601]
                    nearest_query_arg[4].value = emit_region[k + 3001]
                    nearest_query_arg[5].value = emit_region[k + 5401]
                    FUN_0044400f(shared_state_block)
                    if nearest_query_found.value != 0:
                        if xv < nearest_query_result[0]:
                            goto_3961a = True
                        else:
                            local_4c += 1
                            e = (slot_acc2.lo - 0x6583d8) // 8
                            splice_e_panel[e + 1] = nearest_query_result[0]
                            splice_e_panel[e + 41] = nearest_query_result[1]
                            splice_e_panel[e + 81] = nearest_query_result[2]
                            slot_acc2.lo = _i32(slot_acc2.lo + 8)
                        found_39552 = True
                        break                # goto LAB_004395fe
                    iVar9 += 1
                    k += puVar20
            if goto_3961a:
                break                        # goto LAB_0043961a
            if (not found_39552) and (iVar9 == y_runs) and \
                    (local_4c == 0) and (slot_acc2.hi == local_5c):
                FUN_00444f80([0], 0x42, 0x784ff00, FMT_47AB60, 0,
                             FMT_4831F0, 0)
                return
            # LAB_004395fe
            slot_acc2.hi = _i32(slot_acc2.hi + 1)
            slot_aux.hi = _i32(slot_aux.hi + -1)
            if not (0 < slot_aux.hi):
                break
    # LAB_0043961a
    if local_4c == 0:
        FUN_00444f80([0], 0x42, 0x784ff00, FMT_47AB60, 0, FMT_4831F0, 0)
        return

    # ========== E loads from the second triple (pseudo lines 1930-1949)
    running_element_index[1] = xd
    emit_count = 1
    running_element_index[601] = xd
    running_element_index[1201] = xd + C_47AC48.value
    running_element_index[1801] = xd + C_47AC48.value
    running_element_index[2401] = yd - slot_count.as_double()
    running_element_index[3001] = yd + slot_count.as_double()
    fVar37 = zd - dVar2
    running_element_index[4801] = fVar37
    fVar38 = zd + dVar2
    running_element_index[5401] = fVar38
    running_element_index[6001] = fVar37
    running_element_index[6601] = fVar38
    running_element_index[3601] = running_element_index[2401]
    running_element_index[4201] = running_element_index[3001]
    FUN_00443caf(_Cell32(emit_count), shared_state_block)

    # ========== second accumulation loop (pseudo lines 1950-2009)
    uStack_68 = 0
    local_6c = _i32(local_5c + local_4c + 1)
    local_5c = _i32(slot_scan.lo + (1 - local_6c))
    if 0 < local_5c:
        slot_aux.hi = group_size_y << 3
        slot_scan.lo = 0x658798          # &DAT_00658798 (byte ptr)
        while True:  # local_5c iterations
            puVar15 = slot_aux.hi
            if scan_active:
                k = local_6c
                for c in range(y_runs):
                    _nearest_args_a(k, emit_region, _F12_DST)
                    FUN_0044400f(shared_state_block)
                    goto_39845 = False
                    if nearest_query_found.value == 1:
                        goto_39845 = True
                    else:
                        nearest_query_arg[0].value = nearest_query_arg[3].value
                        nearest_query_arg[1].value = nearest_query_arg[4].value
                        nearest_query_arg[2].value = nearest_query_arg[5].value
                        nearest_query_arg[3].value = emit_region[k + 601]
                        nearest_query_arg[4].value = emit_region[k + 3001]
                        nearest_query_arg[5].value = emit_region[k + 5401]
                        FUN_0044400f(shared_state_block)
                        if nearest_query_found.value != 0:
                            goto_39845 = True
                        else:
                            k += puVar15 // 8
                            continue
                    if goto_39845:
                        # LAB_00439845 -- VERIFIED DIVERGENCE 2: found
                        # block iff nearest_query_result[0] < xd STRICTLY
                        # (ordered); otherwise the column scan continues.
                        if nearest_query_result[0] < xd:
                            uStack_68 = _i32(uStack_68 + 1)
                            e = (slot_scan.lo - 0x658798) // 8
                            splice_e_panel[e + 1] = nearest_query_result[0]
                            splice_e_panel[e + 41] = nearest_query_result[1]
                            splice_e_panel[e + 81] = nearest_query_result[2]
                            slot_scan.lo = _i32(slot_scan.lo + 8)
                            break
            local_6c = _i32(local_6c + 1)
            local_5c = _i32(local_5c + -1)
            if not (0 < local_5c):
                break

    # ========== E loads from splice_e_panel area (pseudo lines 2010-2029)
    running_element_index[1] = splice_e_panel[0]       # DAT_006583e0
    iVar9 = uStack_68 * 8
    local_5c = _i32(1 + uStack_68)   # &DAT_006521c0 + uStack_68 (elems)
    emit_count = 1
    running_element_index[601] = splice_e_panel[0]
    running_element_index[1201] = splice_e_panel[119 + uStack_68]
    running_element_index[1801] = splice_e_panel[119 + uStack_68]
    running_element_index[2401] = splice_e_panel[40] - slot_count.as_double()
    running_element_index[3001] = splice_e_panel[40] + slot_count.as_double()
    running_element_index[3601] = splice_e_panel[159 + uStack_68] - slot_count.as_double()
    running_element_index[4201] = splice_e_panel[159 + uStack_68] + slot_count.as_double()
    running_element_index[4801] = splice_e_panel[80]
    running_element_index[5401] = splice_e_panel[80]
    running_element_index[6001] = splice_e_panel[199 + uStack_68]
    running_element_index[6601] = splice_e_panel[199 + uStack_68]
    FUN_00443caf(_Cell32(emit_count), shared_state_block)

    # ========== loop F (pseudo lines 2030-2089)
    puVar15 = 2
    splice_n_panel[1] = splice_e_panel[0]            # DAT_00658b60 = DAT_006583e0
    local_6c = 1
    splice_n_panel[41] = splice_e_panel[40]          # DAT_00658ca0 = DAT_00658520
    splice_n_panel[81] = splice_e_panel[80]          # DAT_00658de0 = DAT_00658660
    puVar20 = y_half
    if selector_valid:
        puVar15 = y_half + 2
        puVar20 = group_size_y
    puVar26 = _i32(puVar20 + (1 - puVar15))
    slot_count.concat44(puVar26, puVar15)
    if 0 < puVar26:
        slot_aux.hi = group_size_y << 3
        slot_scan.lo = 0x658b60              # &DAT_00658b60 (byte ptr)
        while True:  # puVar26 iterations
            puVar15 = slot_aux.hi
            if scan_active:
                k = slot_count.lo
                for c in range(y_runs):
                    _nearest_args_a(k, emit_region, _F12_DST)
                    FUN_0044400f(shared_state_block)
                    if nearest_query_found.value == 1:
                        # LAB_00439ad7
                        local_6c = _i32(local_6c + 1)
                        e = (slot_scan.lo - 0x658b58) // 8
                        splice_n_panel[e + 1] = nearest_query_result[0]
                        splice_n_panel[e + 41] = nearest_query_result[1]
                        splice_n_panel[e + 81] = nearest_query_result[2]
                        slot_scan.lo = _i32(slot_scan.lo + 8)
                        break
                    nearest_query_arg[0].value = nearest_query_arg[3].value
                    nearest_query_arg[1].value = nearest_query_arg[4].value
                    nearest_query_arg[2].value = nearest_query_arg[5].value
                    nearest_query_arg[3].value = emit_region[k + 601]
                    nearest_query_arg[4].value = emit_region[k + 3001]
                    nearest_query_arg[5].value = emit_region[k + 5401]
                    FUN_0044400f(shared_state_block)
                    if nearest_query_found.value != 0:
                        local_6c = _i32(local_6c + 1)
                        e = (slot_scan.lo - 0x658b58) // 8
                        splice_n_panel[e + 1] = nearest_query_result[0]
                        splice_n_panel[e + 41] = nearest_query_result[1]
                        splice_n_panel[e + 81] = nearest_query_result[2]
                        slot_scan.lo = _i32(slot_scan.lo + 8)
                        break
                    k += puVar15 // 8
            steps_left = _i32(slot_count.hi + -1)
            slot_count.concat44(steps_left, _i32(slot_count.lo + 1))
            if not (0 < steps_left):
                break

    # ========== row splice stores (pseudo lines 2090-2122)
    splice_n_panel[1 + local_6c] = splice_row_work[local_5c + 0xcbb]
    splice_n_panel[41 + local_6c] = splice_row_work[local_5c + 0xce3]
    y_half_none = 1 if y_half < 1 else 0
    splice_n_panel[81 + local_6c] = splice_row_work[local_5c + 0xd0b]
    if y_half_none == 0:
        puVar15 = _i32(y_row_count + y_half)
        cur = 0                               # splice_n_panel cursor
        puVar20 = y_half
        while True:  # y_half iterations
            puVar15 = _i32(puVar15 + 1)
            puVar26 = y_empty
            if slot_scan.hi == 0:
                puVar26 = puVar15
            emit_region[puVar26] = splice_n_panel[cur]
            emit_region[1200 + puVar26] = splice_n_panel[cur + 1]
            emit_region[2400 + puVar26] = splice_n_panel[cur + 40]
            emit_region[3600 + puVar26] = splice_n_panel[cur + 41]
            emit_region[4800 + puVar26] = splice_n_panel[cur + 80]
            iVar9 = _i32(puVar26 - group_size_y)
            y_empty = _i32(y_empty + 1)
            emit_region[600 + iVar9] = splice_n_panel[cur]
            emit_region[1800 + iVar9] = splice_n_panel[cur + 1]
            emit_region[3000 + iVar9] = splice_n_panel[cur + 40]
            emit_region[4200 + iVar9] = splice_n_panel[cur + 41]
            emit_region[5400 + iVar9] = splice_n_panel[cur + 80]
            cur += 1
            puVar20 = _i32(puVar20 + -1)
            emit_region[6600 + iVar9] = splice_n_panel[cur + 80]
            if not (0 < puVar20):
                break

    # ========== splice_n_panel fill from splice_e_panel / splice_row_work
    # (pseudo lines 2123-2195)
    y_empty = 0
    if 0 < y_none:
        for r in range(y_none):
            splice_n_panel[1 + r] = splice_e_panel[r]
            y_empty = _i32(y_empty + 1)
            splice_n_panel[41 + r] = splice_e_panel[40 + r]
            splice_n_panel[81 + r] = splice_e_panel[80 + r]
    # LAB_00439d0a
    y_none = 1 if slot_aux.lo < 1 else 0
    iVar9 = y_empty
    if y_none == 0:
        for r in range(slot_aux.lo):
            iVar9 = _i32(iVar9 + 1)
            splice_n_panel[1 + y_empty + r] = splice_row_work[1 + r]
            splice_n_panel[41 + y_empty + r] = splice_row_work[101 + r]
            splice_n_panel[81 + y_empty + r] = splice_row_work[201 + r]

    # ========== descending splice (pseudo lines 2196-2235)
    splice_row_count.value = y_half + 1
    local_5c = _i32(uStack_68 + 1)
    desc_count = -(iVar9 - splice_row_count.value)
    if 0 < desc_count:
        for r in range(desc_count):
            splice_n_panel[splice_row_count.value - r] = \
                splice_e_panel[119 + local_5c - r]
            splice_n_panel[splice_row_count.value - r + 40] = \
                splice_e_panel[119 + local_5c - r + 39]
            splice_n_panel[splice_row_count.value - r + 80] = \
                splice_e_panel[119 + local_5c - r + 79]

    # ========== second strip store loop (pseudo lines 2236-2259)
    if y_half_none == 0:
        puVar15 = _i32(y_row_count + y_half)
        cur = 1                               # &DAT_00658b60 cursor
        puVar26 = _i32(puVar15 - y_half)
        puVar20 = y_half
        while True:  # y_half iterations
            puVar15 = _i32(puVar15 + 1)
            puVar26 = _i32(puVar26 + 1)
            puVar18 = puVar15
            if slot_scan.hi == 0:
                puVar18 = puVar26
            emit_region[puVar18] = splice_n_panel[cur]
            emit_region[1200 + puVar18] = splice_n_panel[cur + 1]
            emit_region[2400 + puVar18] = splice_n_panel[cur + 40]
            emit_region[3600 + puVar18] = splice_n_panel[cur + 41]
            emit_region[4800 + puVar18] = splice_n_panel[cur + 80]
            puVar16 = cur + 81
            cur += 1
            puVar20 = _i32(puVar20 + -1)
            emit_region[6000 + puVar18] = splice_n_panel[puVar16]
            if not (0 < puVar20):
                break

    # ========== splice_row_work block into splice_n_panel (pseudo lines 2260-2297)
    if y_none == 0:
        iVar9 = slot_aux.lo
        b = 1 + x_half                        # &DAT_006521c8 + x_half
        for r in range(slot_aux.lo):
            splice_n_panel[1 + y_empty + r] = splice_row_work[b + r]
            splice_n_panel[41 + y_empty + r] = splice_row_work[b + 100 + r]
            splice_n_panel[81 + y_empty + r] = splice_row_work[b + 200 + r]

    # ========== third strip store loop (pseudo lines 2298-2320)
    if y_half_none == 0:
        cur = 1                               # &DAT_00658b60 cursor
        puVar20 = (nearest_min_index.value - 2) * group_size_y
        puVar16 = _i32(puVar20 + y_half)
        puVar27 = y_half
        while True:  # y_half iterations
            puVar20 = _i32(puVar20 + 1)
            puVar16 = _i32(puVar16 + 1)
            puVar24 = puVar20
            if not selector_valid:
                puVar24 = puVar16
            emit_region[600 + puVar24] = splice_n_panel[cur]
            emit_region[1800 + puVar24] = splice_n_panel[cur + 1]
            emit_region[3000 + puVar24] = splice_n_panel[cur + 40]
            emit_region[4200 + puVar24] = splice_n_panel[cur + 41]
            emit_region[5400 + puVar24] = splice_n_panel[cur + 80]
            puVar1 = cur + 81
            cur += 1
            puVar27 = _i32(puVar27 + -1)
            emit_region[6600 + puVar24] = splice_n_panel[puVar1]
            if not (0 < puVar27):
                break

    # ========== write y rows back into geometry_plane_00 (pseudo lines 2321-2342)
    if 0 < run_len:
        for r in range(run_len):
            for j in range(12):
                geometry_plane_00[row_first_index_table[row_y_index] - 1 + r +
                                  1 + 1999 * j] = \
                    emit_region[1 + r + 600 * j]

    # ========== row-count tables (pseudo lines 2343-2371)
    current_row_last.value = \
        _i32(current_group_index.value + x_runs + -1)
    group_size_current.value = row_group_size_table[current_group_index.value]
    iVar9 = _i32(current_row_last.value - current_group_index.value) + 1
    fill_empty = 1 if iVar9 < 1 else 0
    if fill_empty == 0:
        for r in range(iVar9):
            row_fill_table[current_group_index.value + r] = local_5c
            row_group_size_table[current_group_index.value + r] = local_5c

    # ========== final distance + kind selector (pseudo lines 2372-2407)
    current_row_first.value = first_table_view[-1]
    fVar39 = geometry_plane_00[15992 + current_row_first.value]  # dead dz read
    in_ST2 = splice_row_work[201]
    in_ST3 = in_ST2 - fVar39                     # dead
    st0 = ((splice_row_work[1] - geometry_plane_00[current_row_first.value]) *
           (splice_row_work[1] - geometry_plane_00[current_row_first.value]) +
           (splice_row_work[101] - geometry_plane_00[7996 + current_row_first.value]) *
           (splice_row_work[101] - geometry_plane_00[7996 + current_row_first.value]))
    fVar38 = FUN_0044c058(st0)
    dVar2 = splice_e_panel[120]
    fVar37 = C_47AC20.value
    selected_row_index.value = current_group_index.value
    # 0x43a2b0-0x43a2ca: AND AH,0x41; JNP keep -- VERIFIED MATCH
    # (body iff fVar38 > 0x47ac20 ordered, or unordered)
    if fVar38 != fVar38 or fVar37 != fVar37 or \
            (fVar38 < fVar37) == (fVar38 == fVar37):
        selected_row_index.value = current_row_last.value
    uVar29 = -1
    if selected_row_index.value != current_row_last.value:
        uVar29 = 1
    uVar12 = 1
    if selected_row_index.value != current_group_index.value:
        uVar12 = uVar29
    iVar14 = slot_aux.lo * 8
    row_type_table[selected_row_index.value] = uVar12
    second_difference_scratch[29] = dVar2 - splice_row_work[iVar14 // 8]
    second_difference_scratch[0] = splice_e_panel[160] - splice_row_work[101 + slot_aux.lo]
    second_difference_scratch[14] = splice_e_panel[200] - splice_row_work[201 + slot_aux.lo]
    second_difference_scratch[28] = C_ZERO
    second_difference_scratch[0] = C_ZERO
    second_difference_scratch[14] = C_ZERO

    # ========== second-difference loop (pseudo lines 2408-2452)
    if 1 < uStack_68:
        iVar14 = _i32(uStack_68 + -1)
        if 0 < iVar14:
            for r in range(iVar14):
                fVar37 = (second_difference_scratch[29 + r] +
                          splice_e_panel[121 + r]) - splice_e_panel[120 + r]
                second_difference_scratch[30 + r] = fVar37
                fVar38 = (second_difference_scratch[r - 1] +
                          splice_e_panel[161 + r]) - splice_e_panel[160 + r]
                second_difference_scratch[r] = fVar38
                fVar39 = (second_difference_scratch[14 + r] +
                          splice_e_panel[161 + r]) - splice_e_panel[160 + r]
                second_difference_scratch[15 + r] = fVar39

    # ========== per-row fill of record_source_rows (pseudo lines 2453-2483)
    _ensure_record_source_rows()
    row = current_group_index.value
    if fill_empty == 0:
        row_bytes = current_group_index.value << 3
        while True:  # iVar9 (= x_runs) iterations
            if 0 < local_5c:
                row_selected = selected_row_index.value == row
                for r in range(local_5c):
                    d = row_bytes // 8 + 0xb4 * r
                    record_source_rows[d] = second_difference_scratch[28 + r]
                    record_source_rows[d + 0xa8c] = C_ZERO
                    record_source_rows[d + 0x1518] = C_ZERO
                    if row_selected:
                        record_source_rows[d + 0xa8c] = second_difference_scratch[r - 2]
                        record_source_rows[d + 0x1518] = second_difference_scratch[13 + r]
            row = _i32(row + 1)
            group_size_table[row - 1] = slot_aux.lo * 2 - 2
            row_bytes = _i32(row_bytes + 8)
            iVar9 = _i32(iVar9 + -1)
            if not (0 < iVar9):
                break

    # ========== global counter updates (pseudo lines 2484-2500)
    iVar9 = 1
    rows_removed_run.value = \
        _i32((local_5c - group_size_current.value) * x_runs)
    panel_build_enable.value = \
        _i32(rows_removed_run.value + panel_build_enable.value)
    if 0 < segment_total_count.value:
        for r in range(segment_total_count.value):
            if row_x_index < iVar9:
                iVar10 = _i32(rows_removed_run.value +
                              running_count_table[38 + r])
                running_count_table[r] = \
                    _i32(rows_removed_run.value + running_count_table[r])
                running_count_table[38 + r] = iVar10
            iVar9 = _i32(iVar9 + 1)

    # ========== completion messages (pseudo lines 2501-2511)
    run_len = row_x_index
    row_point_end_table[row_x_index] = \
        _i32(row_point_end_table[row_x_index] + rows_removed_run.value)
    FUN_00444f80([0], 0x42, 0x784ff00, FMT_47AB20, [run_len], FMT_483184, 0)
    run_len = row_y_index
    FUN_004455e0([0], FMT_47AB18, [run_len])
    # LAB_0043a66d
    return


FUN_00435e68 = row_splice_kind2  # legacy alias
