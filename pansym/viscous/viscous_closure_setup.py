"""viscous_closure_setup (FUN_0041aede) — readable translation of Pansym98.exe
code at 0x41aede.

Native address range: 0x41aede .. 0x41bab2 (exclusive end), 3028 addresses,
127 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0041aede(void)   [cdecl, plain RET]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x2c; PUSH EBX/ESI/EDI
                   locals: local_2c @ EBP-0x28 (one dword value holder),
                   local_24[8] @ EBP-0x20 (trace buffer; only [0] used, =0)
Globals touched (native address in comment; float32 cells are modelled as
int32 bit containers — see translation notes):
  int32 scalars:
    entry_zero_a @ 0x67ae00        zeroed at entry
    negated_mode_flag @ 0x67ae04   = -(mode_select_cell == 1)
    entry_zero_b @ 0x67ae08        zeroed at entry
    viscous_path_flag @ 0xd88ec0   sort/run flag chain (set by the scan and
                                   the final range checks; bit 0 gates the
                                   rest of the closure chain)
    sort_chain_carry @ 0xd88ec8    zeroed at entry (chain workspace)
    bank_b_fill_value @ 0xd8cb8c   raw dword fill value for bank B
    bank_b_mode_copy @ 0xd8cb60    = fill_mode_source (0x1dc3954)
    bank_b_header_copy @ 0xd8cb80  = closure_step_source (0x1dc3abc)
    bank_b_const_bits_0 @ 0xd8cb84 / _1 @ 0xd8cb88 / _2 @ 0xd8cb8c(raw dword)
                                   bank B constant cells (trace + fill)
    bank_b_const_bits_3 @ 0xd8cb90 .. _8 @ 0xd8cba4, tail @ 0xd8cbdc
                                   bank B constant cells (trace blocks)
    header_mirror @ 0xd88efc       = source_value (0xd88ea0)
    source_value @ 0xd88ea0        read at entry
    mode_select_cell @ 0xd88ea4    == 1 test -> negated_mode_flag
    trace_region_gate @ 0xd88ea8   != 0 gates the whole trace region
    element_work_count @ 0xd88ee0  element count (main loop + row scan)
    range_check_gate @ 0xd88ee8    != 0 gates check 3
    scan_cell_0..10 @ 0xd88ee4..    per-group scan cells (0xd88ee4/ee8/
                                   eec..0xd88f18; range_check_gate and
                                   trace_detail_level named above)
    trace_detail_level @ 0xd88f14  trace level (CMP 2; > 1 = verbose)
    group_count_a @ 0x68ca84       bank A entry count
    group_count_b @ 0x68ca88       bank B entry count
    group_flag_a @ 0x68ca80
    closure_step_source @ 0x1dc3abc  read at entry
    bank_a_fill_value @ 0x1dc3950    raw dword fill value for bank A
    fill_mode_source @ 0x1dc3954     read at entry
    trace_write_flag @ 0x26c5d80     == 1 gates each trace sub-block
  .data float constants (raw dword sources; native bits UNRESOLVED, 0.0
  assumed — zero-halves pattern per FUN_004152ea.py convention):
    float_const_a @ 0x47a674   float_const_b @ 0x47a530
  int32 arrays (bit containers; native float* accesses are raw dword moves):
    bank_a_fill @ 0xd89d30     filled [0..group_count_a) with
                               bank_a_fill_value (raw dwords)
    bank_a_constants @ 0xd89ba0  [0]/[1] = raw dwords of the two float
                               constants; +0x3a4 second bank (walked by the
                               per-element worker)
    bank_b_constants @ 0xd8a050  [0]/[1] = raw dwords of the two float
                               constants; +0x3a54 second bank
    bank_b_fill @ 0xd8a1e0     filled [0..group_count_b) with
                               bank_b_fill_value
  float-viewed array (FCOMP sites in the sort scan):
    element_value_row @ 0xd88f20  f32 row written by FUN_00421876 per
                               element, then scanned for monotonic runs and
                               range-checked (elem -1 = 0xd88f1c)
  Address-only constants (format-string pointers; contents not exported):
    DAT_0047a568/0x47a560/0x47a5b0/0x47a580/0x47a698/0x47a720 and the
    0x47f1xx..0x47f8xx message-text pointers (raw DAT_ names kept).
Calls:
  FUN_00444f80 (0x444f80, trace open; pending export),
  FUN_004455e0 (0x4455e0, trace write; pending export),
  FUN_00421876 (0x421876, per-element worker over bank_b_constants /
               bank_b_fill / group_count_b, writing element_value_row[k]
               (UNRESOLVED calling convention: last two native args are raw
               float* into element_value_row at elements k and k+700;
               modelled as (array, element_index)); pending export)
Caller:            FUN_00419cb9 (0x419cb9, viscous_closure_chain)
Ownership note:    this module defines local copies; same-address cells also
                   exist in FUN_00419a85.py / FUN_0040be11.py — the
                   completion audit reconciles shared ownership.

Translation notes (preserved verbatim from the raw translation):
- Native stores/loads of float32 globals are mostly RAW DWORD moves in this
  function (e.g. the array fills and local_2c loads); the cells are
  therefore modelled as int32 bit containers and converted with
  _f32_of_bits only at FLD/FCOMP float-compare sites (bank_b_const_bits
  0xd8cb64/6c/68, the element_value_row array).
- The pseudo's `1.4013e-45` literals are float renderings of the int bit
  pattern 1: negated_mode_flag tests `mode_select_cell == 1` (CMP dword,0x1;
  SETZ; NEG), and the fVar1/EDI loop counter is a plain int starting at 1
  stored raw into local_2c. Modelled as ints.
- NaN semantics of the FCOMP/FNSTSW idiom (AND AH,0x5): an UNORDERED
  compare enters the "chain kept" branch in the sort scan and the
  "0xffffffff" branch in the final range checks. Modelled with explicit
  math.isnan clauses; noted inline.
- The sort-scan threading (uVar4/uVar7) is Ghidra's rendering of the 4x
  unrolled dword chain in the listing; translated 1:1.
- The final FUN_00444f80(0x47f138) message is emitted when
  (viscous_path_flag & 1) != 0 with NO trace_write_flag guard (per listing).
- Callee imports: FUN_00444f80 / FUN_004455e0 keep the raw module-level
  import shape used by the already-polished closure-chain modules, but
  wrapped in a try/except ImportError fallback to a raising stub so this
  module (and its importer FUN_00419cb9) imports before those pending
  exports land; FUN_00421876 likewise (no polished precedent existed).


Moved from the flat ``port_sync/FUN_0041aede.py`` to
``pansym/viscous/viscous_closure_setup.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0041aede.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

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
    from pansym.viscous.sorted_table_lookup_interpolate import FUN_00421876  # native 0x421876 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00421876(*args):
        raise NotImplementedError("FUN_00421876 (0x421876) is a pending export")


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32_of_bits(bits):
    """Reinterpret an int32 bit pattern as float32 (FLD/FCOMP float ptr)."""
    return struct.unpack("<f", struct.pack("<I", _i32(bits) & 0xFFFFFFFF))[0]


class _I32:
    """One int32 slot (dword); also serves as a float32 bit container."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    """Sparse int32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F32Arr:
    """Sparse float32 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        import struct as _s
        self.cells[_i32(idx)] = _s.unpack("<f", _s.pack("<f", v))[0]


# Globals at their native addresses (local copies; see ownership note).
entry_zero_a = _SI32(0x67AE00)            # @ 0x67ae00 (raw DAT_0067ae00) (arena-backed: shared native cell)
negated_mode_flag = _SI32(0x67AE04)       # @ 0x67ae04 = -(mode_select_cell == 1) (arena-backed: shared native cell)
entry_zero_b = _SI32(0x67AE08)            # @ 0x67ae08 (raw DAT_0067ae08) (arena-backed: shared native cell)
viscous_path_flag = _SI32(0xD88EC0)       # @ 0xd88ec0  sort/run flag chain (arena-backed: shared native cell)
sort_chain_carry = _SI32(0xD88EC8)        # @ 0xd88ec8  (raw DAT_00d88ec8) (arena-backed: shared native cell)
header_mirror = _SI32(0xD88EFC)           # @ 0xd88efc = source_value (arena-backed: shared native cell)
bank_b_header_copy = _SI32(0xD8CB80)      # @ 0xd8cb80 = closure_step_source (arena-backed: shared native cell)
bank_b_mode_copy = _SI32(0xD8CB60)        # @ 0xd8cb60 = fill_mode_source (arena-backed: shared native cell)
range_bits_a = _SI32(0xD8CB64)            # @ 0xd8cb64  float bits (FCOMP sites) (arena-backed: shared native cell)
range_bits_b = _SI32(0xD8CB68)            # @ 0xd8cb68  float bits (FCOMP sites) (arena-backed: shared native cell)
range_bits_c = _SI32(0xD8CB6C)            # @ 0xd8cb6c  float bits (FCOMP sites) (arena-backed: shared native cell)
bank_b_const_bits_0 = _SI32(0xD8CB84)     # @ 0xd8cb84 (raw DAT_00d8cb84) (arena-backed: shared native cell)
bank_b_const_bits_1 = _SI32(0xD8CB88)     # @ 0xd8cb88 (raw DAT_00d8cb88) (arena-backed: shared native cell)
bank_b_fill_value = _SI32(0xD8CB8C)       # @ 0xd8cb8c  fill value (raw dword) (arena-backed: shared native cell)
bank_b_const_bits_3 = _SI32(0xD8CB90)     # @ 0xd8cb90 (raw DAT_00d8cb90) (arena-backed: shared native cell)
bank_b_const_bits_4 = _SI32(0xD8CB94)     # @ 0xd8cb94 (raw DAT_00d8cb94) (arena-backed: shared native cell)
bank_b_const_bits_5 = _SI32(0xD8CB98)     # @ 0xd8cb98 (raw DAT_00d8cb98) (arena-backed: shared native cell)
bank_b_const_bits_6 = _SI32(0xD8CB9C)     # @ 0xd8cb9c (raw DAT_00d8cb9c) (arena-backed: shared native cell)
bank_b_const_bits_7 = _SI32(0xD8CBA0)     # @ 0xd8cba0 (raw DAT_00d8cba0) (arena-backed: shared native cell)
bank_b_const_bits_8 = _SI32(0xD8CBA4)     # @ 0xd8cba4 (raw DAT_00d8cba4) (arena-backed: shared native cell)
bank_b_const_tail = _SI32(0xD8CBDC)       # @ 0xd8cbdc (raw DAT_00d8cbdc) (arena-backed: shared native cell)
source_value = _SI32(0xD88EA0)            # @ 0xd88ea0 (raw DAT_00d88ea0) (arena-backed: shared native cell)
mode_select_cell = _SI32(0xD88EA4)        # @ 0xd88ea4 (arena-backed: shared native cell)
trace_region_gate = _SI32(0xD88EA8)       # @ 0xd88ea8  trace-enable gate (!= 0) (arena-backed: shared native cell)
element_work_count = _SI32(0xD88EE0)      # @ 0xd88ee0  element count (arena-backed: shared native cell)
range_check_gate = _SI32(0xD88EE8)        # @ 0xd88ee8  gate (!= 0) (arena-backed: shared native cell)
scan_cell_0 = _SI32(0xD88EE4)             # @ 0xd88ee4 (raw DAT_00d88ee4) (arena-backed: shared native cell)
scan_cell_1 = _SI32(0xD88EEC)             # @ 0xd88eec (raw DAT_00d88eec) (arena-backed: shared native cell)
scan_cell_2 = _SI32(0xD88EF0)             # @ 0xd88ef0 (raw DAT_00d88ef0) (arena-backed: shared native cell)
scan_cell_3 = _SI32(0xD88EF4)             # @ 0xd88ef4 (raw DAT_00d88ef4) (arena-backed: shared native cell)
scan_cell_4 = _SI32(0xD88EF8)             # @ 0xd88ef8 (raw DAT_00d88ef8) (arena-backed: shared native cell)
scan_cell_5 = _SI32(0xD88F00)             # @ 0xd88f00 (raw DAT_00d88f00) (arena-backed: shared native cell)
scan_cell_6 = _SI32(0xD88F18)             # @ 0xd88f18 (raw DAT_00d88f18) (arena-backed: shared native cell)
scan_cell_7 = _SI32(0xD88F04)             # @ 0xd88f04 (raw DAT_00d88f04) (arena-backed: shared native cell)
scan_cell_8 = _SI32(0xD88F08)             # @ 0xd88f08 (raw DAT_00d88f08) (arena-backed: shared native cell)
scan_cell_9 = _SI32(0xD88F0C)             # @ 0xd88f0c (raw DAT_00d88f0c) (arena-backed: shared native cell)
scan_cell_10 = _SI32(0xD88F10)            # @ 0xd88f10 (raw DAT_00d88f10) (arena-backed: shared native cell)
group_flag_a = _SI32(0x68CA80)            # @ 0x68ca80 (raw DAT_0068ca80) (arena-backed: shared native cell)
group_count_a = _SI32(0x68CA84)           # @ 0x68ca84  count A (arena-backed: shared native cell)
group_count_b = _SI32(0x68CA88)           # @ 0x68ca88  count B (arena-backed: shared native cell)
closure_step_source = _SI32(0x1DC3ABC)     # @ 0x1dc3abc (raw DAT_01dc3abc) (arena-backed: shared native cell)
bank_a_fill_value = _SI32(0x1DC3950)       # @ 0x1dc3950  fill value A (arena-backed: shared native cell)
fill_mode_source = _SI32(0x1DC3954)        # @ 0x1dc3954 (raw DAT_01dc3954) (arena-backed: shared native cell)
trace_write_flag = _SI32(0x26C5D80)        # @ 0x26c5d80  trace flag (arena-backed: shared 0x26c5d block)
# UNRESOLVED: native .data bits of the two float constants (0.0 assumed;
# zero halves verified pattern FUN_004152ea.py for similar constants).
float_const_a = _I32()           # @ 0x47a674  float constant (raw dword source)
float_const_b = _I32()           # @ 0x47a530  float constant (raw dword source)
# Arrays (bit containers; native float* accesses are raw dword moves here).
bank_a_fill = _SI32Arr(0xD89D30)              # @ 0xd89d30 (raw DAT_00d89d30) (arena-backed: shared native array)
bank_a_constants = _SI32Arr(0xD89BA0)    # @ 0xd89ba0 (+0x3a4 second bank) (arena-backed: shared native array)
bank_b_constants = _SI32Arr(0xD8A050)    # @ 0xd8a050 (+0x3a54 second bank) (arena-backed: shared native array)
bank_b_fill = _SI32Arr(0xD8A1E0)              # @ 0xd8a1e0 (raw DAT_00d8a1e0) (arena-backed: shared native array)
# Float-viewed array (FCOMP sites in the sort scan).
element_value_row = _SF32Arr(0xD88F20)  # @ 0xd88f20 (raw DAT_00d88f20) (arena-backed: shared native array)
# Address-only constants (format-string pointers; contents not exported).
DAT_0047a568 = object()    # @ 0x47a568
DAT_0047a560 = object()    # @ 0x47a560
DAT_0047a5b0 = object()    # @ 0x47a5b0
DAT_0047a580 = object()    # @ 0x47a580
DAT_0047a698 = object()    # @ 0x47a698
DAT_0047a720 = object()    # @ 0x47a720
DAT_0047f8c4 = object()    # @ 0x47f8c4
DAT_0047f6ec = object()    # @ 0x47f6ec
DAT_0047f628 = object()    # @ 0x47f628
DAT_0047f508 = object()    # @ 0x47f508
DAT_0047f3d4 = object()    # @ 0x47f3d4
DAT_0047f22c = object()    # @ 0x47f22c
DAT_0047f18c = object()    # @ 0x47f18c
DAT_0047f334 = object()    # @ 0x47f334
DAT_0047f278 = object()    # @ 0x47f278
DAT_0047f2e8 = object()    # @ 0x47f2e8
DAT_0047f138 = object()    # @ 0x47f138


def viscous_closure_setup() -> None:
    """Mirror of 0x41aede..0x41bab1. No arguments, returns None."""
    # ---- 0x41aef1-0x41aefd: header stores ----
    entry_zero_a.value = 0
    entry_zero_b.value = 0
    viscous_path_flag.value = 0
    sort_chain_carry.value = 0
    bank_b_header_copy.value = closure_step_source.value
    header_mirror.value = source_value.value
    bank_b_mode_copy.value = fill_mode_source.value
    # local_24: native int[8] at EBP-0x20 (trace buffer; only [0] used).
    local_24 = [0]
    # ---- 0x41affc-0x41b079: fill bank_a_fill[0..group_count_a) with
    #      bank_a_fill_value (raw dwords; 4x unrolled + tail) ----
    n = group_count_a.value
    if 0 < n:
        k = 0
        while 3 < n:
            bank_a_fill.set(k, bank_a_fill_value.value)
            bank_a_fill.set(k + 1, bank_a_fill_value.value)
            bank_a_fill.set(k + 2, bank_a_fill_value.value)
            bank_a_fill.set(k + 3, bank_a_fill_value.value)
            k = k + 4
            n = n + -4
        while 0 < n:
            bank_a_fill.set(k, bank_a_fill_value.value)
            k = k + 1
            n = n + -1
    # 0x41b07e-0x41b086: bank_a_constants[0/1] = raw dwords of the two
    # float constants
    bank_a_constants.set(0, float_const_a.value)
    bank_a_constants.set(1, float_const_b.value)
    # 0x41b08b-0x41b0f7: fill bank_b_fill[0..group_count_b) =
    # bank_b_fill_value
    n = group_count_b.value
    if 0 < n:
        k = 0
        while 3 < n:
            bank_b_fill.set(k, bank_b_fill_value.value)
            bank_b_fill.set(k + 1, bank_b_fill_value.value)
            bank_b_fill.set(k + 2, bank_b_fill_value.value)
            bank_b_fill.set(k + 3, bank_b_fill_value.value)
            k = k + 4
            n = n + -4
        while 0 < n:
            bank_b_fill.set(k, bank_b_fill_value.value)
            k = k + 1
            n = n + -1
    # 0x41b0fc-0x41b104: bank_b_constants[0/1] = raw dwords of constants
    bank_b_constants.set(0, float_const_a.value)
    bank_b_constants.set(1, float_const_b.value)
    # 0x41b0fe-0x41b10a: negated_mode_flag = -(mode_select_cell == 1)
    negated_mode_flag.value = -1 if mode_select_cell.value == 1 else 0
    # ================= trace region (gated on trace_region_gate != 0) ======
    if trace_region_gate.value != 0:
        # --- block 1 (0x41b104-0x41b282) ---
        if trace_write_flag.value == 1:
            local_24 = [0]                # EBP-0x20 buffer
            local_2c = [bank_b_header_copy.value]   # EBP-0x28 value holder
            FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a568,
                         local_2c, DAT_0047f8c4)
            local_2c = [bank_b_const_bits_0.value]
            FUN_004455e0(local_24, DAT_0047a568, local_2c)
            local_2c = [bank_b_const_bits_1.value]
            FUN_004455e0(local_24, DAT_0047a568, local_2c)
            local_2c = [bank_b_fill_value.value]
            FUN_004455e0(local_24, DAT_0047a568, local_2c)
            local_2c = [bank_b_const_bits_3.value]
            FUN_004455e0(local_24, DAT_0047a560, local_2c)
        # --- block 2 (0x41b282-0x41b32e) ---
        if trace_write_flag.value == 1:
            local_2c = [element_work_count.value]
            local_24[0] = 0
            FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a5b0,
                         local_2c, DAT_0047f6ec)
            for _cell in (scan_cell_0, range_check_gate, scan_cell_1,
                          scan_cell_2, scan_cell_3, scan_cell_4,
                          header_mirror, scan_cell_5):
                # raw order: 0xd88ee4/ee8/eec/ef0/ef4/ef8/fc/f00
                local_2c = [_cell.value]
                FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
            local_2c = [bank_b_const_bits_4.value]
            FUN_004455e0(local_24, DAT_0047a560, local_2c)
        # --- block 3 (0x41b32e-0x41b420) ---
        if trace_write_flag.value == 1:
            local_2c = [bank_b_const_bits_5.value]
            local_24[0] = 0
            FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a568,
                         local_2c, DAT_0047f628)
            local_2c = [bank_b_const_bits_6.value]
            FUN_004455e0(local_24, DAT_0047a568, local_2c)
            local_2c = [bank_b_const_bits_7.value]
            FUN_004455e0(local_24, DAT_0047a568, local_2c)
            local_2c = [bank_b_const_bits_8.value]
            FUN_004455e0(local_24, DAT_0047a560, local_2c)
        # --- block 4 (0x41b420-0x41b535) ---
        if trace_write_flag.value == 1:
            local_2c = [scan_cell_7.value]   # raw DAT_00d88f04 cell
            local_24[0] = 0
            FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a5b0,
                         local_2c, DAT_0047f508)
            local_2c = [scan_cell_8.value]   # raw DAT_00d88f08 cell
            FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
            local_2c = [scan_cell_9.value]   # raw DAT_00d88f0c cell
            FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
            local_2c = [scan_cell_10.value]  # raw DAT_00d88f10 cell
            FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
            local_2c = [trace_detail_level.value]
            FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
            local_2c = [scan_cell_6.value]   # raw DAT_00d88f18 cell
            FUN_004455e0(local_24, DAT_0047a720, local_2c)
        # --- block 5 (0x41b535-0x41b597) ---
        if trace_write_flag.value == 1:
            local_2c = [group_flag_a.value]
            local_24[0] = 0
            FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a5b0,
                         local_2c, DAT_0047f3d4)
            local_2c = [group_count_b.value]
            FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
            local_2c = [group_count_a.value]
            FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
            local_2c = [bank_b_mode_copy.value]
            FUN_004455e0(local_24, DAT_0047a568, local_2c)
            local_2c = [range_bits_a.value]
            FUN_004455e0(local_24, DAT_0047a568, local_2c)
            local_2c = [range_bits_b.value]
            FUN_004455e0(local_24, DAT_0047a568, local_2c)
            local_2c = [range_bits_c.value]
            FUN_004455e0(local_24, DAT_0047a560, local_2c)
        # --- block 6 (0x41b597-0x41b5c0) ---
        if trace_write_flag.value == 1:
            local_2c = [mode_select_cell.value]
            local_24[0] = 0
            FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a5b0,
                         local_2c, DAT_0047f22c)
            local_2c = [bank_b_const_tail.value]
            FUN_004455e0(local_24, DAT_0047a560, local_2c)
        # --- dump A (0x41b5c0-0x41b66a; NO trace_write_flag guard) ---
        if 1 < group_count_a.value:
            local_24[0] = 0
            FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a580,
                         0, DAT_0047f18c)
            if 0 < group_count_a.value:
                idx = 1               # ESI counter (raw int, stored to
                                      # local_2c as bits 1,2,3...)
                k = 0                 # element index into bank_a_constants
                remaining = group_count_a.value
                while True:
                    local_2c = [idx]
                    FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
                    local_2c = [bank_a_constants.get(k)]
                    FUN_004455e0(local_24, DAT_0047a568, local_2c)
                    local_2c = [bank_a_constants.get(k + 100)]
                    FUN_004455e0(local_24, DAT_0047a568, local_2c)
                    idx = idx + 1
                    k = k + 1
                    remaining = remaining + -1
                    if not (0 < remaining):
                        break
            FUN_004455e0(local_24, DAT_0047a698, 0)
        # --- dump B (0x41b66a-0x41b73f) ---
        if trace_write_flag.value == 1:
            local_24[0] = 0
            FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a580,
                         0, DAT_0047f334)
            if 0 < group_count_b.value:
                idx = 1
                k = 0                 # element index into bank_b_constants
                remaining = group_count_b.value
                while True:
                    local_2c = [idx]
                    FUN_004455e0(local_24, DAT_0047a5b0, local_2c)
                    local_2c = [bank_b_constants.get(k)]
                    FUN_004455e0(local_24, DAT_0047a568, local_2c)
                    local_2c = [bank_b_constants.get(k + 100)]
                    FUN_004455e0(local_24, DAT_0047a568, local_2c)
                    idx = idx + 1
                    k = k + 1
                    remaining = remaining + -1
                    if not (0 < remaining):
                        break
            FUN_004455e0(local_24, DAT_0047a698, 0)
    # ================= main element loop (0x41b73f-0x41b896) ===============
    idx = 1                   # EDI counter (raw int bits 1,2,3...)
    remaining = element_work_count.value
    if 0 < remaining:
        row_k = 0             # element index into element_value_row
        while True:
            # 0x41b758-0x41b77a: FUN_00421876(&bank_b_constants,
            #   &bank_b_fill, &group_count_b, pfVar2, pfVar2+700)
            FUN_00421876(bank_b_constants, bank_b_fill, group_count_b,
                         element_value_row, row_k)
            # 0x41b77d-0x41b889: trace sub-block (level > 1)
            if 1 < trace_detail_level.value:
                if trace_write_flag.value == 1:
                    local_24[0] = 0
                    FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_0047f278)
                if trace_write_flag.value == 1:
                    local_24[0] = 0
                    local_2c = [idx]
                    FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a5b0,
                                 local_2c, DAT_0047f2e8)
                    local_2c = [element_value_row.get(row_k)]
                    FUN_004455e0(local_24, DAT_0047a568, local_2c)
                    local_2c = [element_value_row.get(row_k + 100)]
                    FUN_004455e0(local_24, DAT_0047a568, local_2c)
                    local_2c = [element_value_row.get(row_k + 200)]
                    FUN_004455e0(local_24, DAT_0047a568, local_2c)
                    local_2c = [element_value_row.get(row_k + 700)]
                    FUN_004455e0(local_24, DAT_0047a560, local_2c)
            idx = idx + 1
            row_k = row_k + 1
            remaining = remaining + -1
            if not (0 < remaining):
                break
    # ================= sort-flag scan (0x41b896-0x41b961) ==================
    remaining = _i32(element_work_count.value + -1)
    if 0 < remaining:
        row_k = 1             # walker = 0xd88f24 = element 1
        while 3 < remaining:
            # 4x unrolled ascending-run chain (AND AH,0x5 idiom; NaN keeps
            # the chain, i.e. enters the "if" branch).
            uVar4 = -1        # 0xffffffff
            a = element_value_row.get(row_k - 1)
            b = element_value_row.get(row_k)
            if a < b or math.isnan(a) or math.isnan(b):
                uVar4 = viscous_path_flag.value
            uVar7 = -1
            a = element_value_row.get(row_k)
            b = element_value_row.get(row_k + 1)
            if a < b or math.isnan(a) or math.isnan(b):
                uVar7 = uVar4
            uVar4 = -1
            a = element_value_row.get(row_k + 1)
            b = element_value_row.get(row_k + 2)
            if a < b or math.isnan(a) or math.isnan(b):
                uVar4 = uVar7
            viscous_path_flag.value = -1
            a = element_value_row.get(row_k + 2)
            b = element_value_row.get(row_k + 3)
            if a < b or math.isnan(a) or math.isnan(b):
                viscous_path_flag.value = uVar4
            remaining = remaining + -4
            row_k = row_k + 4
        while 0 < remaining:
            uVar4 = -1
            a = element_value_row.get(row_k - 1)
            b = element_value_row.get(row_k)
            if a < b or math.isnan(a) or math.isnan(b):
                uVar4 = viscous_path_flag.value
            remaining = remaining + -1
            row_k = row_k + 1
            viscous_path_flag.value = uVar4
    # ================= final range checks (0x41b961-0x41ba72) ==============
    # idiom: FLD x; FCOMP first; AND 0x5; JNP -> x < first or NaN gives
    # -1; else chain: keep old flag iff x <= last (AND 0x41; C0|C3).
    _first = element_value_row.get(0)                       # FCOMP [0xd88f20]
    _last = element_value_row.get(
        _i32(element_work_count.value - 1))                 # 0xd88f1c+ee0*4
    # -- check 1: range_bits_a (0xd8cb64) --
    x = _f32_of_bits(range_bits_a.value)
    if x < _first or math.isnan(x) or math.isnan(_first):
        viscous_path_flag.value = -1
    else:
        uVar4 = -1
        if x <= _last or math.isnan(x) or math.isnan(_last):
            uVar4 = viscous_path_flag.value
        viscous_path_flag.value = uVar4
    # -- check 2: range_bits_c (0xd8cb6c) --
    x = _f32_of_bits(range_bits_c.value)
    if x < _first or math.isnan(x) or math.isnan(_first):
        viscous_path_flag.value = -1
    else:
        uVar4 = -1
        if x <= _last or math.isnan(x) or math.isnan(_last):
            uVar4 = viscous_path_flag.value
        viscous_path_flag.value = uVar4
    # -- check 3: range_bits_b (0xd8cb68), gated on range_check_gate != 0 --
    if range_check_gate.value != 0:
        x = _f32_of_bits(range_bits_b.value)
        if x < _first or math.isnan(x) or math.isnan(_first):
            viscous_path_flag.value = -1
        else:
            uVar4 = -1
            if x <= _last or math.isnan(x) or math.isnan(_last):
                uVar4 = viscous_path_flag.value
            viscous_path_flag.value = uVar4
    # ================= closing message (0x41ba72-0x41baab) =================
    if (viscous_path_flag.value & 1) != 0:
        local_24[0] = 0
        FUN_00444f80(local_24, 0x12, 0x784ff00, DAT_0047a698,
                     0, DAT_0047f138)
    return


# Back-compat aliases: polished callers import the legacy FUN_ name
# (FUN_00419cb9.py does `from FUN_0041aede import FUN_0041aede`).
FUN_0041aede = viscous_closure_setup
