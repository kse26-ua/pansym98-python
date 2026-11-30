"""cards (input_card_dispatch_driver, FUN_00427070) — readable translation of
Pansym98.exe code at 0x427070.

Native address range: 0x427070 .. 0x427bc1 (exclusive end), 2897 addresses,
117 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00427070()  [cdecl]
Callers:           0x4018c8.
Callees:           read_list_item (0x449050, forrtl READ entry, pending —
                   this stream idx 125); read_list_value (0x4495b0,
                   pending — this stream idx 126); formatted_write
                   (0x444f80, pending export); write_record_value
                   (0x4455e0, pending export); FUN_0044a705 (0x44a705,
                   pending — other stream); FUN_0043fd18, FUN_00432360,
                   FUN_0042b357, FUN_0042f99e, FUN_0042e065, FUN_0043f58f,
                   FUN_0043a7d9, FUN_00433ad2, FUN_004352b7, FUN_0043a960,
                   FUN_00441cfc, FUN_0043a67e, FUN_0043aa85, FUN_0043a8c4,
                   FUN_0043eea6, FUN_00441498 (all pending — other streams
                   or later in this slice); panel_segment_merge_build
                   (0x427bc1, polished in this batch).
Semantics:         input-card dispatch driver: loops reading the 5-dword
                   input card block (dispatch selector dispatch_kind 0..4
                   chooses the pass routine; negative selector ends the
                   loop), copies the card to input_card_copy and the
                   dispatch tables, zeroes the row-flag array and the
                   three big zero-fill tables, guards the dyn_pressure_cell
                   replacement (== 0.0 or NaN -> 1.0), runs the geometry
                   pass routines and the conditional aux passes, halves
                   state_scale_divisor when mirror_pass_selector_a > 0,
                   saves the flow reference lengths, optionally runs
                   panel_segment_merge_build, then the three
                   iteration_complete_flag-gated debug reports (row
                   counts; the 12-field network_geometry window; the
                   windowed panel_normal_row_b row with its squared
                   length) and the trailing summary.
Constants:         double@0x47ab50 = 0.0, double@0x47ab38 = 0.5,
                   double@0x47ab40 = 1.0, token (0x50, 0x603f5c)
                   (Ghidra: 7.230376416757432e-307).
Globals (native address in comments; registry names reused):
  int32 cells:
    zeroing_count @ 0x26c58e0          driver-start reset (registry)
    panel_build_enable @ 0x26c58e4     !=0 runs panel_segment_merge_build
    segment_total_count @ 0x26c58e8    = abs(dispatch_selector) (registry)
    aux_counter_be4 @ 0x26c5be4        driver-start reset
    aux_counter_c80 @ 0x26c5c80        driver-start reset
    segment_counter_1e05b00 @ 0x1e05b00  driver-start reset
    group_size_table @ 0x24e2e00       driver-start reset (registry)
    aux_counter_dcc @ 0x26c5dcc        gates the FUN_0043f58f extra pass
    mirror_pass_selector_a @ 0x26c5dc0 >0 halves state_scale_divisor
                                       (registry)
    iteration_complete_flag @ 0x26c5dc8  debug-report level gate (0/1/2;
                                       registry)
    aux_counter_df0 @ 0x26c5df0        gates the FUN_0043aa85 aux passes
    carry_copy_row_count @ 0x26c5da0   gate for the FUN_0043a8c4 /
                                       FUN_0043eea6 passes
    dispatch_selector @ 0x6754c0       card selector / loop flag
    dispatch_kind @ 0x6754c4           dispatch kind 0..4
    card_field_a @ 0x603f54            card helper-read cell
    card_field_b @ 0x603f58            card helper-read cell
  double cells:
    state_scale_divisor @ 0x26c5d40    halved on the mirror-pass gate
                                       (registry)
    dyn_pressure_cell @ 0x26c5d50      replaced with 1.0 when 0.0/NaN
                                       (registry)
    flow_ref_length_a @ 0x26c5d70      saved to flow_ref_store_a
    flow_ref_length_b @ 0x26c5d78      saved to flow_ref_store_b
    flow_ref_store_a @ 0x255fce0       := flow_ref_length_a
    flow_ref_store_b @ 0x255fce8       := flow_ref_length_b
  int32 arrays:
    iteration_continue_flag @ 0x26080c0   [selector] := card_field_b
    dispatch_flag_table @ 0x26c5c80    [selector] := card_field_a
    input_card_block @ 0x603f5c        5-dword source block
    input_card_copy @ 0x26738e4        5-dword copy target
    segment_enable_flags @ 0x1e05b04   zeroed per row (registry)
    row_point_counts @ 0x24e2e04       row records (registry)
    row_flag_table @ 0x66d220          zeroed, 180 dwords
  double arrays:
    zero_fill_rows_a @ 0x66c140        zeroed rows
    zero_fill_records @ 0x65c418       15-field fill, stride 1 from
                                       element local_2c
    network_geometry @ 0x2673900       12-field debug window (registry)
    panel_normal_row_b @ 0x26b2080     windowed debug row (registry:
                                       panel_normal_row family @0x26b2078)
Translation notes (preserved verbatim from the raw translation):
- FUN_0044a705's three native arguments (0x42619c-0x4261b0): ESI = ptr
  0x26738e4, EDI = 0x26735ec + |dispatch_selector| * 20 (SHL 4 + SHL 2 +
  LEA), ECX = 20.  Ghidra's pseudo drops the arguments; they are passed
  here as raw integer addresses (the callee is a pending export; address
  literals keep maximal fidelity).
- The three zero-fill tables (0x2729b-0x273ce): Ghidra's typed element
  offsets for the 15-field inner block are shifted relative to the native
  byte offsets (a re-basing artifact also seen in FUN_0042558c); translated
  per the listing: base element = local_2c (BYTE offset local_2c*8 into
  the array at 0x65c418), 15 fields at byte offsets {0, 0x3840, 0x8ca0,
  -0x1680, 0x3de0, 0x9240, -0x10e0, 0x4380, 0x97e0, -0xb40, 0x4920, 0x9d80,
  -0x5a0, 0x4ec0, 0xa320}, stepping +0x1c20 bytes (900 elements) 3 times.
- Second debug report (iteration_complete_flag > 1): the native field
  order of the 12-element window at 0x2673900 is {0, 0x1f3c, 0x3e78,
  1999, 0x270b, 0x4647, 0xf9e, 0x2eda, 0x55e5, 0x176d, 0x36a9, 0x4e16}
  (0x2772a-0x27885); Ghidra's pseudo swaps the 9th/12th entries
  (0x4e16/0x55e5) — translated per the listing.
- `(0 < iteration_complete_flag)` gating uses JLE/JL on the signed dword;
  the three report blocks and the final summary follow the pseudo
  structure exactly.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_00427070.py`` to
``pansym/input/cards.py`` (deep-refactor step 19,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00427070.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct
from pansym import trace as _trace

try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050  # native 0x449050 (pending, idx 125)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00449050(*args):
        raise NotImplementedError("FUN_00449050 (0x449050) is a pending export")
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0  # native 0x4495b0 (pending, idx 126)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004495b0(*args):
        raise NotImplementedError("FUN_004495b0 (0x4495b0) is a pending export")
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
    from pansym.native.memmove_single_count import FUN_0044a705  # native 0x44a705 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0044a705(*args):
        raise NotImplementedError("FUN_0044a705 (0x44a705) is a pending export")
try:
    from pansym.geometry.sections import FUN_0043fd18  # native 0x43fd18 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043fd18(*args):
        raise NotImplementedError("FUN_0043fd18 (0x43fd18) is a pending export")
try:
    from pansym.geometry.assembly import FUN_00432360  # native 0x432360 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00432360(*args):
        raise NotImplementedError("FUN_00432360 (0x432360) is a pending export")
try:
    from pansym.geometry.panel_record_build_driver import FUN_0042b357  # native 0x42b357 (pending, slice)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042b357(*args):
        raise NotImplementedError("FUN_0042b357 (0x42b357) is a pending export")
try:
    from pansym.geometry.point_row_interpolation_driver import FUN_0042f99e  # native 0x42f99e (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042f99e(*args):
        raise NotImplementedError("FUN_0042f99e (0x42f99e) is a pending export")
try:
    from pansym.geometry.geometry_record_writer import FUN_0042e065  # native 0x42e065 (pending, slice)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0042e065(*args):
        raise NotImplementedError("FUN_0042e065 (0x42e065) is a pending export")
try:
    from pansym.geometry.strip_interpolation_finalize import FUN_0043f58f  # native 0x43f58f (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043f58f(*args):
        raise NotImplementedError("FUN_0043f58f (0x43f58f) is a pending export")
try:
    from pansym.geometry.panel_normal_dispatch_scan import FUN_0043a7d9  # native 0x43a7d9 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043a7d9(*args):
        raise NotImplementedError("FUN_0043a7d9 (0x43a7d9) is a pending export")
try:
    from pansym.geometry.panel_normal_fill_pass import FUN_00433ad2  # native 0x433ad2 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00433ad2(*args):
        raise NotImplementedError("FUN_00433ad2 (0x433ad2) is a pending export")
try:
    from pansym.geometry.smooth_row_records import FUN_004352b7  # native 0x4352b7 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004352b7(*args):
        raise NotImplementedError("FUN_004352b7 (0x4352b7) is a pending export")
try:
    from pansym.geometry.swap_column_plane_pairs import FUN_0043a960  # native 0x43a960 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043a960(*args):
        raise NotImplementedError("FUN_0043a960 (0x43a960) is a pending export")
try:
    from pansym.geometry.connectivity_table_repack import FUN_00441cfc  # native 0x441cfc (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00441cfc(*args):
        raise NotImplementedError("FUN_00441cfc (0x441cfc) is a pending export")
try:
    from pansym.geometry.fill_zeroing_rows_a import FUN_0043a67e  # native 0x43a67e (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043a67e(*args):
        raise NotImplementedError("FUN_0043a67e (0x43a67e) is a pending export")
try:
    from pansym.geometry.rotate_geometry_and_deltas import FUN_0043aa85  # native 0x43aa85 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043aa85(*args):
        raise NotImplementedError("FUN_0043aa85 (0x43aa85) is a pending export")
try:
    from pansym.geometry.scan_aux_flag_rows import FUN_0043a8c4  # native 0x43a8c4 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043a8c4(*args):
        raise NotImplementedError("FUN_0043a8c4 (0x43a8c4) is a pending export")
try:
    from pansym.geometry.panel_normal_recompute_loop import FUN_0043eea6  # native 0x43eea6 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0043eea6(*args):
        raise NotImplementedError("FUN_0043eea6 (0x43eea6) is a pending export")
try:
    from pansym.geometry.panel_column_extremes_scan import FUN_00441498  # native 0x441498 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00441498(*args):
        raise NotImplementedError("FUN_00441498 (0x441498) is a pending export")

from pansym.geometry.segments import panel_segment_merge_build  # native 0x427bc1 (this
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store
                                                    # batch)


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F64:
    """One float64 slot; models a double global or stack cell.  When
    `addr` is given the slot is arena-backed: reads/writes go through
    the image arena at that native address (multi-module aliasing
    convention, cf. FUN_0042b357._F64)."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: float = 0.0, addr: int = None):
        self._v = float(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def _read(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        off = self._addr & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return struct.unpack("<d", b)[0]

    def _write(self, v):
        self._v = float(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            for k, bb in enumerate(struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb

    value = property(_read, _write)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32:
    """One signed 32-bit slot; models an int32 cell.  When `addr` is given
    the slot is arena-backed: reads/writes go through the image arena at
    that native address (the cell aliases memory the I/O dispatch writes,
    e.g. dispatch_selector @ 0x6754c0 is card int[1])."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: int = 0, addr: int = None):
        self._v = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def _read(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        v = 0
        for k in range(4):
            v |= (a.get((self._addr + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
        return _i32(v)

    def _write(self, v):
        self._v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(self._addr + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF

    value = property(_read, _write)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _Pair8:
    """One 8-byte cell viewed as two dwords (lo, hi)."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)


class _F64Arr:
    """Sparse float64 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    """Sparse int32 array; index 0 is the named native base address.  When
    `base` is given the array is arena-backed: element i lives at
    base + i*4 in the image arena, so I/O dispatch / memmove writes into
    those addresses are visible here."""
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


C_ZERO = 0.0      # double at 0x47ab50
C_HALF = 0.5      # double at 0x47ab38
C_ONE = 1.0       # double at 0x47ab40

# ------------------------------------------------------------- int32 globals
zeroing_count = _I32(addr=0x26C58E0)  # @ 0x26c58e0 (arena-backed: shared with
#                                    the card processors, e.g. FUN_0042b357)
panel_build_enable = _I32(addr=0x26C58E4)  # @ 0x26c58e4 (arena-backed)
segment_total_count = _I32(addr=0x26C58E8)  # @ 0x26c58e8 (arena-backed)
aux_counter_be4 = _I32(addr=0x26C5BE4)           # @ 0x26c5be4 (arena-backed: shared native cell)
aux_counter_c80 = _I32(addr=0x26C5C80)           # @ 0x26c5c80 (arena-backed: shared native cell)
segment_counter_1e05b00 = _I32(addr=0x1E05B00)   # @ 0x1e05b00 (arena-backed: shared native cell)
group_size_table = _I32(addr=0x24E2E00)  # @ 0x24e2e00 (arena-backed: shared
#                                    with the card processors)
aux_counter_dcc = _I32(addr=0x26C5DCC)           # @ 0x26c5dcc (arena-backed: aliases FUN_004018c8 param_card_present)
mirror_pass_selector_a = _I32(addr=0x26C5DC0)    # @ 0x26c5dc0 (arena-backed: card int read target)
iteration_complete_flag = _I32(addr=0x26C5DC8)  # @ 0x26c5dc8 (arena-backed:
#                                    read by FUN_0042b357 / FUN_0042f99e)
aux_counter_df0 = _I32(addr=0x26C5DF0)           # @ 0x26c5df0 (arena-backed: card int read target)
carry_copy_row_count = _I32(addr=0x26C5DA0)      # @ 0x26c5da0 (arena-backed: card int read target)
dispatch_selector = _I32(addr=0x6754C0)  # @ 0x6754c0 (dispatch selector /
                                   # loop flag; arena-backed: card int[1])
dispatch_kind = _I32(addr=0x6754C4)    # @ 0x6754c4 (dispatch kind 0..4;
                                   # arena-backed: card int[2])
card_field_a = _I32(addr=0x603F54)     # @ 0x603f54 (arena-backed: helper
                                   # read target)
card_field_b = _I32(addr=0x603F58)     # @ 0x603f58 (arena-backed: helper
                                   # read target)

# ------------------------------------------------------------- f64 globals
state_scale_divisor = _F64(addr=0x26C5D40)       # @ 0x26c5d40 (arena-backed: aliases FUN_004018c8 DAT_026c5d40 parameter)
dyn_pressure_cell = _F64(addr=0x26C5D50)  # @ 0x26c5d50 (arena-backed: shared with FUN_004223f8)
flow_ref_length_a = _F64(addr=0x26C5D70)         # @ 0x26c5d70 (arena-backed: parameter read target)
flow_ref_length_b = _F64(addr=0x26C5D78)         # @ 0x26c5d78 (arena-backed: parameter read target)
flow_ref_store_a = _F64(addr=0x255FCE0)          # @ 0x255fce0 (arena-backed: shared native cell)
flow_ref_store_b = _F64(addr=0x255FCE8)          # @ 0x255fce8 (arena-backed: shared native cell)

# ------------------------------------------------------------- i32 arrays
iteration_continue_flag = _I32Arr("iteration_continue_flag", base=0x26080C0)  # @ 0x26080c0 (arena-backed: read by FUN_0042b357)
dispatch_flag_table = _I32Arr("dispatch_flag_table", base=0x26C5C80)    # @ 0x26c5c80 (arena-backed: shared native array)
input_card_block = _I32Arr("input_card_block", base=0x603F5C)  # @ 0x603f5c
input_card_copy = _I32Arr("input_card_copy", base=0x26738E4)   # @ 0x26738e4
segment_enable_flags = _I32Arr("segment_enable_flags", base=0x1E05B04)  # @ 0x1e05b04 (arena-backed: shared native array)
row_point_counts = _I32Arr("row_point_counts", base=0x24E2E04)          # @ 0x24e2e04 (row (arena-backed: shared native array)
                                    # records: [k], [k+0xb4], [k+0x168],
                                    # [k+0x21c])
row_flag_table = _I32Arr("row_flag_table", base=0x66D220)              # @ 0x66d220 (zeroed, (arena-backed: shared native array)
                                    # 180 dwords)

# ------------------------------------------------------------- f64 arrays
zero_fill_rows_a = _SF64Arr(0x66C140)   # @ 0x66c140 (zeroed rows) (arena-backed: shared native array)
zero_fill_records = _SF64Arr(0x65C418)  # @ 0x65c418 (15-field (arena-backed: shared native array)
                                    # fill, stride 1 from element local_2c)
network_geometry = _SF64Arr(0x2673900)   # @ 0x2673900 (12-field (arena-backed: shared native array)
                                    # debug window)
panel_normal_row_b = _SF64Arr(0x26B2080)  # @ 0x26b2080 (windowed (arena-backed: shared native array)
                                    # debug row, [-1999..1999])

# Format-descriptor / string globals: address-only opaque cells.
class _Ref:
    """Opaque native address marker (format descriptor, label, string).

    Mirrors the FUN_004018c8 convention: consumers either read `.addr`
    (cursor materialisation) or forward the cell to the I/O runtime.
    """
    __slots__ = ("addr", "note")

    def __init__(self, addr, note=""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return "_Ref(0x%08x)" % self.addr


DAT_0047ab80 = _Ref(0x0047ab80)   # @ 0x47ab80
DAT_00482ae8 = _Ref(0x00482ae8)   # @ 0x482ae8
DAT_0047acd8 = _Ref(0x0047acd8)   # @ 0x47acd8
DAT_0047acd0 = _Ref(0x0047acd0)   # @ 0x47acd0
DAT_0047acc8 = _Ref(0x0047acc8)   # @ 0x47acc8
DAT_00482824 = _Ref(0x00482824)   # @ 0x482824
DAT_0047ab60 = _Ref(0x0047ab60)   # @ 0x47ab60
DAT_00482af4 = _Ref(0x00482af4)   # @ 0x482af4
DAT_0047abf8 = _Ref(0x0047abf8)   # @ 0x47abf8
DAT_00482810 = _Ref(0x00482810)   # @ 0x482810
DAT_0047abf0 = _Ref(0x0047abf0)   # @ 0x47abf0
DAT_0047ab20 = _Ref(0x0047ab20)   # @ 0x47ab20
DAT_0047ab18 = _Ref(0x0047ab18)   # @ 0x47ab18
DAT_00482a8c = _Ref(0x00482a8c)   # @ 0x482a8c
DAT_00482aac = _Ref(0x00482aac)   # @ 0x482aac
DAT_00482a60 = _Ref(0x00482a60)   # @ 0x482a60
DAT_0047abb8 = _Ref(0x0047abb8)   # @ 0x47abb8
DAT_0047abd0 = _Ref(0x0047abd0)   # @ 0x47abd0
DAT_0048299c = _Ref(0x0048299c)   # @ 0x48299c
DAT_004829d0 = _Ref(0x004829d0)   # @ 0x4829d0
DAT_00482940 = _Ref(0x00482940)   # @ 0x482940
DAT_004828bc = _Ref(0x004828bc)   # @ 0x4828bc
DAT_00482880 = _Ref(0x00482880)   # @ 0x482880
DAT_0047a90c = _Ref(0x0047a90c)   # @ 0x47a90c
DAT_0047a8f0 = _Ref(0x0047a8f0)   # @ 0x47a8f0
DAT_0047a8e8 = _Ref(0x0047a8e8)   # @ 0x47a8e8
DAT_0047a8e0 = _Ref(0x0047a8e0)   # @ 0x47a8e0
DAT_0047a8d8 = _Ref(0x0047a8d8)   # @ 0x47a8d8
DAT_0048277c = _Ref(0x0048277c)   # @ 0x48277c
DAT_00482794 = _Ref(0x00482794)   # @ 0x482794
DAT_004827b0 = _Ref(0x004827b0)   # @ 0x4827b0
DAT_004827cc = _Ref(0x004827cc)   # @ 0x4827cc
DAT_004827e4 = _Ref(0x004827e4)   # @ 0x4827e4

# 15 zero-fill field offsets in ELEMENTS (byte offsets / 8, per the
# native LEA/FSTP scales at 0x272e6-0x273c6).
_ZERO_FIELDS = (0, 1800, 4500, -720, 1980, 4680, -540, 2160, 4860, -360,
                2340, 5040, -180, 2520, 5220)


def input_card_dispatch_driver() -> None:
    """Mirror of 0x427070..0x427bba."""
    # 0x427083-0x42708e: global resets.
    zeroing_count.value = 0
    panel_build_enable.value = 0
    aux_counter_be4.value = 0
    aux_counter_c80.value = 0
    segment_counter_1e05b00.value = 0
    group_size_table.value = 0
    # ---- 0x4270a7: the main READ/dispatch do-while --------------------
    # Native shares one stack cell across all reads in this driver:
    # +0 = unit number slot, +4 = cb pointer (filled by the acquire
    # inside FUN_00449050, read back by the STM in FUN_004495b0).
    _unit_link = [0, None]
    while True:
        local_34 = _Pair8(0x50, 0x603F5C)      # (80, &0x603f5c) token
        local_28_0 = 0
        FUN_00449050(_unit_link, 0x21, 0x784FF00, DAT_0047ab80,
                     local_34, DAT_00482ae8)
        # 0x4270f7: 5-dword copy 0x603f5c -> 0x26738e4 (MOVSD.REP).
        for j in range(5):
            input_card_copy[j] = input_card_block[j]
        # 0x427108-0x427131: card read (record {1, 1, 0x11}).
        local_28_0 = 0
        local_44 = [1, 0x6754C0, 1, 0x11, 4]   # 20-byte dope vector
        # (native stack slot {ndim=1, ptr=0x6754c0, lo=1, hi=0x11, stride=4})
        FUN_00449050(_unit_link, 0x21, 0x784FF00, DAT_0047acd8,
                     local_44, DAT_00482824)
        # 0x427137-0x427163: two helper reads of card_field_b / card_field_a.
        local_34 = _Pair8(0x603F58, local_34.hi)
        FUN_004495b0(_unit_link, DAT_0047acd0, local_34)
        local_34 = _Pair8(0x603F54, local_34.hi)
        in_ST0 = FUN_004495b0(_unit_link, DAT_0047acc8, local_34)
        iVar3 = dispatch_selector.value
        if dispatch_selector.value != 0:
            # 0x427192-0x4271b0: FUN_0044a705(0x26738e4,
            #    0x26735ec + |iVar3| * 20, 20).
            FUN_0044a705(20, 0x26735EC + abs(iVar3) * 20, 0x26738E4)
        uVar1 = card_field_a.value
        iVar3 = dispatch_selector.value
        if iVar3 < 0:
            iVar3 = -iVar3
        segment_total_count.value = iVar3
        if iVar3 != 0:
            iteration_continue_flag[iVar3] = card_field_b.value
            dispatch_flag_table[iVar3] = uVar1
        iVar5 = dispatch_kind.value
        iVar3 = dispatch_selector.value
        if iVar5 == 0:
            in_ST0 = FUN_0043fd18()
        if iVar5 == 1:
            in_ST0 = FUN_00432360()
        if iVar5 == 2:
            in_ST0 = FUN_0042b357()
        if iVar5 == 3:
            in_ST0 = FUN_0042f99e()
        if iVar5 == 4:
            in_ST0 = FUN_0042e065()
        if not (-1 < iVar3):
            break
    # ---- 0x42720f-0x427295: zero the row-flag array --------------------
    if 0 < group_size_table.value:
        n = group_size_table.value
        k = 0
        while 3 < n:
            segment_enable_flags[k] = 0
            segment_enable_flags[k + 1] = 0
            segment_enable_flags[k + 2] = 0
            segment_enable_flags[k + 3] = 0
            k += 4
            n -= 4
        while 0 < n:
            segment_enable_flags[k] = 0
            k += 1
            n -= 1
    # ---- 0x2729b-0x273ce: zero the three big tables --------------------
    local_2c = 1
    for _outer in range(0xB4):            # 180 outer iterations
        row_flag_table[_outer] = 0
        zero_fill_rows_a[_outer] = C_ZERO
        zero_fill_rows_a[_outer + 0xB4] = C_ZERO
        zero_fill_rows_a[_outer + 0x168] = C_ZERO
        base = local_2c                    # element index (BYTE off / 8)
        for _step in range(3):             # iVar5 = 0xf step -5
            for f in _ZERO_FIELDS:
                zero_fill_records[base + f] = C_ZERO
            base += 900                    # pdVar6 += 900 elements
        local_2c += 1
    # ---- 0x273d1-0x273f5: optional extra pass --------------------------
    if 0 < aux_counter_dcc.value:
        in_ST0 = FUN_0043f58f()
    # TEST AH,0x44; JP skips on greater-or-unordered: replace iff
    # equal or unordered (Ghidra renders the equality).
    if dyn_pressure_cell.value == C_ZERO \
            or dyn_pressure_cell.value != dyn_pressure_cell.value:
        dyn_pressure_cell.value = C_ONE        # 0x47ab40
    # ---- 0x273f5-0x274f9: geometry passes + reads ----------------------
    FUN_0043a7d9(0x603F50)
    FUN_00433ad2()
    FUN_004352b7()
    FUN_0043a960()
    FUN_00433ad2()
    FUN_00441cfc()
    FUN_00433ad2()
    FUN_0043a67e()
    local_28_0 = 0
    FUN_00449050(_unit_link, 0x21, 0x784FF00, DAT_0047ab60, 0, DAT_00482af4)
    local_28_0 = 0
    local_34 = _Pair8(0x255FCF0, 0)
    FUN_00449050(_unit_link, 0x21, 0x784FF00, DAT_0047abf8,
                 local_34, DAT_00482810)
    local_34 = _Pair8(0x676800, 0)
    FUN_004495b0(_unit_link, DAT_0047abf8, local_34)
    local_34 = _Pair8(0x676808, 0)
    FUN_004495b0(_unit_link, DAT_0047abf8, local_34)
    local_34 = _Pair8(0x676810, local_34.hi)
    FUN_004495b0(_unit_link, DAT_0047abf0, local_34)
    # 0x27507-0x27533: conditional aux passes (short-circuit &&).
    if aux_counter_df0.value != 0:
        FUN_0043aa85()
        if aux_counter_df0.value != 0:
            FUN_00433ad2()
    if carry_copy_row_count.value != 0:
        FUN_0043a8c4()
    if carry_copy_row_count.value != 0:
        FUN_0043eea6()
    if 0 < mirror_pass_selector_a.value:
        state_scale_divisor.value = state_scale_divisor.value * C_HALF
    Var8 = FUN_00441498(0x603F48, 0x603F40)
    flow_ref_store_b.value = flow_ref_length_b.value
    flow_ref_store_a.value = flow_ref_length_a.value
    if panel_build_enable.value != 0:
        Var8 = panel_segment_merge_build()
    # ---- 0x27581-0x2769c: debug report 1 (row counts) ------------------
    # one shared &local_28_0 link cell for the whole reports region: the
    # first formatted_write's acquire writes the cb at +4 (native
    # *(param_1 + 4)) and the direct write_record_value calls reuse it.
    report_link = [0]
    local_34_hi = local_34.hi   # debug-report token hi dword: invariant
                                # stack-slot residue across the report loops
    if 0 < iteration_complete_flag.value:
        local_28_0 = 0
        iVar3 = 1
        Var8 = FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab60,
                            0, DAT_00482aac)
        if 0 < group_size_table.value:
            k = 0
            iVar5 = group_size_table.value
            while 0 < iVar5:
                local_28_0 = 0
                local_34 = _Pair8(iVar3, local_34.hi)
                FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab20,
                             local_34, DAT_00482a8c)
                local_34 = _Pair8(row_point_counts[k], local_34.hi)
                FUN_004455e0(report_link, DAT_0047ab20, local_34)
                local_34 = _Pair8(row_point_counts[k + 0xB4], local_34.hi)
                FUN_004455e0(report_link, DAT_0047ab20, local_34)
                local_34 = _Pair8(row_point_counts[k + 0x168], local_34.hi)
                FUN_004455e0(report_link, DAT_0047ab20, local_34)
                local_34 = _Pair8(row_point_counts[k + 0x21C], local_34.hi)
                Var8 = FUN_004455e0(report_link, DAT_0047ab18, local_34)
                iVar3 += 1
                k += 1
                iVar5 -= 1
    # ---- 0x2769c-0x27901: debug report 2 (12-field window) ------------
    if _trace.enabled("PANSYM_TRACE_TBL"):
        import json as _json, struct as _struct
        from pansym.native.arena import image_arena as _ia
        _ar = _ia()
        def _rd(va):
            return _struct.unpack("<d", bytes(
                _ar.get((va + k) & 0xFFFFFFFF, 0) for k in range(8)))[0]
        _dump = {}
        for _base, _name in ((0x2673900, "ng"), (0x26382A0, "fa"),
                             (0xD739B8, "pw"), (0x2643E18, "pl")):
            _dump[_name] = [[_rd(_base + (k * 1999 + r) * 8)
                             for r in range(120)] for k in range(12)]
        with open(_trace.path("PANSYM_TRACE_TBL"), "a") as _tf:
            _tf.write(_json.dumps(_dump) + "\n")
    if 1 < iteration_complete_flag.value:
        local_28_0 = 0
        FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab60,
                     0, DAT_0048299c)
        local_28_0 = 0
        iVar3 = 1
        Var8 = FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab60,
                            0, DAT_004829d0)
        if 0 < zeroing_count.value:
            k = 0
            iVar5 = zeroing_count.value
            while 0 < iVar5:
                local_34 = _Pair8(iVar3, local_34_hi)
                local_28_0 = 0
                FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab20,
                             local_34, DAT_00482a60)
                # native field order 0x27724-0x278f1, verified against the
                # listing: 0, 0x1F3C, 0x3E78, 1999, 0x270B, 0x4647, 0xF9E,
                # 0x2EDA, 0x4E16, 0x176D, 0x36A9 via DAT_0047abb8, then
                # 0x55E5 via DAT_0047abd0 (iolist terminator descriptor:
                # {0x30,1,1} vs {0x30,1,2} — its parse classifies code 1
                # -> final-record flush -> unit release).
                for f in (0, 0x1F3C, 0x3E78, 1999, 0x270B, 0x4647, 0xF9E,
                          0x2EDA, 0x4E16, 0x176D, 0x36A9):
                    local_34 = network_geometry[k + f]
                    FUN_004455e0(report_link, DAT_0047abb8, local_34)
                local_34 = network_geometry[k + 0x55E5]
                Var8 = FUN_004455e0(report_link, DAT_0047abd0, local_34)
                iVar3 += 1
                k += 1
                iVar5 -= 1
    # ---- 0x27901-0x27b40: debug report 3 (windowed row) ----------------
    if 2 < iteration_complete_flag.value:
        local_28_0 = 0
        FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab60,
                     0, DAT_00482940)
        local_28_0 = 0
        iVar3 = 1
        Var8 = FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab60,
                            0, DAT_004828bc)
        if 0 < zeroing_count.value:
            k = 0
            iVar5 = zeroing_count.value
            local_3c = _Pair8(1, 0x11)         # stale {1, 0x11} cell
            local_3c_hi = local_3c.hi   # token hi dword: invariant stack-
                                        # slot residue across the loop (the
                                        # in-loop _F64 rebinds drop .hi)
            while 0 < iVar5:
                local_28_0 = 0
                # 0x2798f-0x279bb: len^2 = sq(-1999) + sq(0) + sq(1999).
                fVar10 = panel_normal_row_b[k - 1999] \
                    * panel_normal_row_b[k - 1999] \
                    + panel_normal_row_b[k] * panel_normal_row_b[k]
                fVar9 = panel_normal_row_b[k + 1999]
                local_34 = _F64(fVar9 * fVar9 + fVar10)
                local_3c = _Pair8(iVar3, local_3c_hi)
                FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab20,
                             local_3c, DAT_00482a60)
                for f in (-0x1F3C, -0x176D, -0xF9E, -1999, 0, 1999):
                    local_3c = _F64(panel_normal_row_b[k + f])
                    FUN_004455e0(report_link, DAT_0047abb8, local_3c)
                local_3c = _F64(local_34.value)
                FUN_004455e0(report_link, DAT_0047abb8, local_3c)
                for f in (0xF9E, 0x1F3C):
                    local_34 = _F64(panel_normal_row_b[k + f])
                    FUN_004455e0(report_link, DAT_0047abb8, local_34)
                # 10th/last field (0x176D) via DAT_0047abd0: iolist
                # terminator descriptor -> final-record flush/release.
                # native [EBP-0x30] (local_34), like the two fields above.
                local_34 = _F64(panel_normal_row_b[k + 0x176D])
                Var8 = FUN_004455e0(report_link, DAT_0047abd0, local_34)
                iVar3 += 1
                k += 1
                iVar5 -= 1
    # ---- 0x27b40: trailing summary ------------------------------------
    local_34 = _Pair8(zeroing_count.value, local_34_hi)
    local_28_0 = 0
    FUN_00444f80(report_link, 0x42, 0x784FF00, DAT_0047ab18,
                 local_34, DAT_00482880)
    return


FUN_00427070 = input_card_dispatch_driver  # legacy alias for callers
