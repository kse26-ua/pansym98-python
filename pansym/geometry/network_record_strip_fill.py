"""network_record_strip_fill (FUN_0043e5b2) — readable translation of
Pansym98.exe code at 0x43e5b2.

Native address range: 0x43e5b2 .. 0x43eea6 (exclusive end), 2292 addresses,
53 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0043e5b2(int *param_1, int *param_2)
                   [cdecl]
Callers:           0x43a8c4.
Callees:           FUN_00444f80 (0x444f80, forrtl WRITE entry, pending);
                   FUN_004455e0 (0x4455e0, pending).

Semantics:
  Per-network record-driven strip assembly.  param_1[0] = network index,
  param_2[0] = the record index singled out for extraction.
    1. Copies `record_count` dword lengths from 0x26c5b4c to the span work
       table 0x24e4754 and appends total_record_count+1.
    2. Gap-collapse pass: replaces each nonzero span by
       (next - current); zero spans swallow the following spans (dword-pair
       walker) so empty records contract out.
    3. Walks the collapsed spans; whenever the running record index equals
       param_2[0] the record is a "hit": the hit index is
       floor(f32(length) * f32(C_47AC30)) (FILD/FMUL f32/FNSTCW 0xC00
       round-toward-minus-infinity/FISTP — native semantics is floor), and
       twelve geometry fields of geometry_plane_00 (stride 1999) are copied
       into the per-network field planes 0x26537a8/0x2654d08 (base + 114*k)
       plus the strip-column tables 0x25d45xx/0x25d70xx.
    4. Summary stores (hit count / offset), then the strip-fill pass over
       strip_output (0x2658e60) and, when the network is active, a
       3-column linear-ramp accumulation into ramp_output (0x25d4508).
    5. Debug forrtl writes of the network index / target record / strip
       point count / active flag.

Constants:         _DAT_0047ac30 = float UNRESOLVED (ROUND multiplier).
Translation notes (preserved verbatim from the raw translation):
- Lines 63-85 (raw): dword copy 0x26c5b4c -> 0x24e4754 (local_c dwords),
  unrolled x4 + scalar tail; then (&DAT_024e4754)[local_c] = DAT_024e2e00+1.
- Lines 92-108 (raw): gap-collapse pass; the comma expression
  `(*piVar15 = piVar15[1] - *piVar15, piVar15[1] == 0)` is translated as
  an explicit write-then-test.  piVar5 walks dword pairs (+= 2).
- ROUND idiom verified: FILD iVar11; FMUL FLOAT [0x47ac30]; FNSTCW/OR
  0xC00/FLDCW (RC toward -inf); FISTP — modelled as floor of the float32
  product (integer operands make floor == round-half-away for positives;
  native semantics is round-toward-minus-infinity).
- All `&BASE + k*8` byte forms are element k of the table at BASE; the
  0x130/8 = 0x26 elements per 0x130-unit; 0xab0/8 = 0x156; 0x2d20/8 =
  0x5a4; 0x48/8 = 9.
- 0x24e4480 cursors are dword cells: local_48[-0x59f] and local_48[1]=1.
- ffree(...) tail is dead x87 bookkeeping; float10 modelled as binary64.
- UNRESOLVED: value of the ROUND multiplier float @ 0x47ac30.


Moved from the flat ``port_sync/FUN_0043e5b2.py`` to
``pansym/geometry/network_record_strip_fill.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043e5b2.py``
is now a module-alias transition shim resolving to this
module object."""

import math
import struct
from typing import Dict, List
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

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


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x: float) -> float:
    return struct.unpack("<f", struct.pack("<f", float(x)))[0]


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells: Dict[int, float] = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float):
        self.cells[_i32(idx)] = float(v)


class _I32Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells: Dict[int, int] = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int):
        self.cells[_i32(idx)] = _i32(v)


C_47AC30 = 1.0               # float @ 0x47ac30 (UNRESOLVED runtime value;
                             # ROUND multiplier)

# ---------------------------------------------------------- int table globals
record_count_table = _SI32Arr(0x26C58E8)     # @ 0x26c58e8 (arena-backed: shared native array)
total_record_count = _SI32Arr(0x24E2E00)     # @ 0x24e2e00 (element (arena-backed: shared native array)
                                        # 0 is the scalar count; records at [k])
record_length_source = _SI32Arr(0x26C5B4C)  # @ 0x26c5b4c (arena-backed: shared native array)
record_span_work = _SI32Arr(0x24E4754)         # @ 0x24e4754 (arena-backed: shared native array)
hit_flag_table = _SI32Arr(0x24E4480)             # @ 0x24e4480 (arena-backed: shared native array)
hit_index_cell = _SI32Arr(0x600370)             # @ 0x600370 (scalar [0]) (arena-backed: shared native array)
network_active_table = _SI32Arr(0x265381C)  # @ 0x265381c (arena-backed: shared native array)
network_hit_count_out = _SI32Arr(0x2653828)  # @ 0x2653828 (arena-backed: shared native array)
network_strip_span = _SI32Arr(0x2653834)     # @ 0x2653834 (arena-backed: shared native array)
network_block_offset = _SI32Arr(0x2653840)  # @ 0x2653840 (arena-backed: shared native array)
network_hit_offset_out = _SI32Arr(0x2653858)  # @ 0x2653858 (arena-backed: shared native array)
network_base_index = _I32Arr("network_base_index")     # @ 0x2653864
group_total_cell = _SI32Arr(0x26C5DA4)         # @ 0x26c5da4 (scalar [0]) (arena-backed: shared native array)

# ------------------------------------------------------- double table globals
network_total_length = _SF64Arr(0x2608028)  # @ 0x2608028 (arena-backed: shared native array)
strip_origin_table = _SF64Arr(0x2658280)     # @ 0x2658280 (arena-backed: shared native array)
strip_source_record = _SF64Arr(0x26577D0)   # @ 0x26577d0 (arena-backed: shared native array)
strip_output = _SF64Arr(0x2658E60)                 # @ 0x2658e60 (arena-backed: shared native array)
strip_col_a = _SF64Arr(0x25D4500)                   # @ 0x25d4500 (arena-backed: shared native array)
strip_col_b = _SF64Arr(0x25D4548)                   # @ 0x25d4548 (arena-backed: shared native array)
strip_col_c = _SF64Arr(0x25D8568)                   # @ 0x25d8568 (arena-backed: shared native array)
strip_col_d = _SF64Arr(0x25D8520)                   # @ 0x25d8520 (arena-backed: shared native array)
strip_col_e = _SF64Arr(0x25D7010)                   # @ 0x25d7010 (arena-backed: shared native array)
ramp_scratch = _SF64Arr(0x25D81E0)                 # @ 0x25d81e0 (arena-backed: shared native array)
ramp_output = _SF64Arr(0x25D4508)                   # @ 0x25d4508 (arena-backed: shared native array)
ramp_start = _SF64Arr(0x25D4550)                     # @ 0x25d4550 (arena-backed: shared native array)

# geometry source panel (12 fields, stride 1999 elements; same physical
# table as geometry_plane_00 in FUN_00435e68/FUN_0042f99e).
geometry_plane_00 = _SF64Arr(0x26738F8)       # @ 0x26738f8 (arena-backed: shared native array)
geometry_field_01 = _SF64Arr(0x2677770)       # @ 0x2677770 (arena-backed: shared native array)
geometry_field_02 = _SF64Arr(0x267B5E8)       # @ 0x267b5e8 (arena-backed: shared native array)
geometry_field_03 = _SF64Arr(0x267F460)       # @ 0x267f460 (arena-backed: shared native array)
geometry_field_04 = _SF64Arr(0x2832D8)       # @ 0x2832d8 (arena-backed: shared native array)
geometry_field_05 = _SF64Arr(0x287150)       # @ 0x287150 (arena-backed: shared native array)
geometry_field_06 = _SF64Arr(0x28AFC8)       # @ 0x28afc8 (arena-backed: shared native array)
geometry_field_07 = _SF64Arr(0x28EE40)       # @ 0x28ee40 (arena-backed: shared native array)
geometry_field_08 = _SF64Arr(0x292CB8)       # @ 0x292cb8 (arena-backed: shared native array)
geometry_field_09 = _SF64Arr(0x296B30)       # @ 0x296b30 (arena-backed: shared native array)
geometry_field_10 = _SF64Arr(0x29A9A8)       # @ 0x29a9a8 (arena-backed: shared native array)
geometry_field_11 = _SF64Arr(0x29E820)       # @ 0x29e820 (arena-backed: shared native array)

# per-network assembled field planes (bases 0x26537a8 + 0x72*k and
# 0x2654d08 + 0x72*k families; indexed by hit_count + 0x26*net).
net_field_00 = _SF64Arr(0x26537A8)                 # @ 0x26537a8 (arena-backed: shared native array)
net_field_01 = _SF64Arr(0x2653B38)                 # @ 0x2653b38 (arena-backed: shared native array)
net_field_02 = _SF64Arr(0x2653EC8)                 # @ 0x2653ec8 (arena-backed: shared native array)
net_field_03 = _SF64Arr(0x2654258)                 # @ 0x2654258 (arena-backed: shared native array)
net_field_04 = _SF64Arr(0x26545E8)                 # @ 0x26545e8 (arena-backed: shared native array)
net_field_05 = _SF64Arr(0x2654978)                 # @ 0x2654978 (arena-backed: shared native array)
net_field_06 = _SF64Arr(0x2654D08)                 # @ 0x2654d08 (arena-backed: shared native array)
net_field_07 = _SF64Arr(0x2655098)                 # @ 0x2655098 (arena-backed: shared native array)
net_field_08 = _SF64Arr(0x2655428)                 # @ 0x2655428 (arena-backed: shared native array)
net_field_09 = _SF64Arr(0x26557B8)                 # @ 0x26557b8 (arena-backed: shared native array)
net_field_10 = _SF64Arr(0x2655B48)                 # @ 0x2655b48 (arena-backed: shared native array)
net_field_11 = _SF64Arr(0x2655ED8)                 # @ 0x2655ed8 (arena-backed: shared native array)
net_field_12 = _SF64Arr(0x2656268)                 # @ 0x2656268 (arena-backed: shared native array)
net_field_13 = _SF64Arr(0x26565F8)                 # @ 0x26565f8 (arena-backed: shared native array)
net_field_14 = _SF64Arr(0x2656988)                 # @ 0x2656988 (arena-backed: shared native array)
net_field_15 = _SF64Arr(0x2656D18)                 # @ 0x2656d18 (arena-backed: shared native array)
net_field_16 = _SF64Arr(0x26570A8)                 # @ 0x26570a8 (arena-backed: shared native array)
net_field_17 = _SF64Arr(0x2657438)                 # @ 0x2657438 (arena-backed: shared native array)
net_field_18 = _SF64Arr(0x26577C8)                 # @ 0x26577c8 (arena-backed: shared native array)
net_field_19 = _SF64Arr(0x2657B58)                 # @ 0x2657b58 (arena-backed: shared native array)
net_field_20 = _SF64Arr(0x2657EE8)                 # @ 0x2657ee8 (arena-backed: shared native array)
net_field_21 = _SF64Arr(0x2658278)                 # @ 0x2658278 (arena-backed: shared native array)
net_field_22 = _SF64Arr(0x2658608)                 # @ 0x2658608 (arena-backed: shared native array)
net_field_23 = _SF64Arr(0x2658998)                 # @ 0x2658998 (arena-backed: shared native array)

FMT_0047AB20 = object()   # @ 0x47ab20 (format descriptor)
FMT_0047AB18 = object()   # @ 0x47ab18 (format descriptor)
FMT_00483468 = object()   # @ 0x483468
FMT_00483410 = object()   # @ 0x483410


def network_record_strip_fill(param_1: List[int], param_2: List[int]) -> None:
    """Native 0x43e5b2..0x43eea5.  See module docstring for semantics."""
    rec_count = record_count_table[0]
    any_records = 0 < rec_count
    if any_records:
        src_i = 0                    # record_length_source cursor
        dst_i = 0                    # record_span_work cursor
        remaining = rec_count
        if 3 < rec_count:
            while True:              # unrolled x4 dword copy
                remaining = remaining - 4
                record_span_work[dst_i] = record_length_source[src_i]
                record_span_work[dst_i + 1] = record_length_source[src_i + 1]
                record_span_work[dst_i + 2] = record_length_source[src_i + 2]
                record_span_work[dst_i + 3] = record_length_source[src_i + 3]
                src_i = src_i + 4
                dst_i = dst_i + 4
                if not (3 < remaining):
                    break
            if remaining >= 1:
                while True:          # scalar tail
                    remaining = remaining - 1
                    record_span_work[dst_i] = record_length_source[src_i]
                    src_i = src_i + 1
                    dst_i = dst_i + 1
                    if not (0 < remaining):
                        break
        else:
            while True:              # scalar tail only
                remaining = remaining - 1
                record_span_work[dst_i] = record_length_source[src_i]
                src_i = src_i + 1
                dst_i = dst_i + 1
                if not (0 < remaining):
                    break
    # ---- LAB_0043e61a ----
    record_span_work[rec_count] = total_record_count[0] + 1
    if any_records:
        span_i = 0                   # record_span_work cursor
        pair_count = 2
        remaining = rec_count
        while True:                  # do-while (0 < remaining)
            if record_span_work[span_i] != 0:
                record_span_work[span_i] = (record_span_work[span_i + 1]
                                            - record_span_work[span_i])
                if record_span_work[span_i + 1] == 0:
                    # &0x24e4750 + pair_count*4 = dword element 1+pair_count
                    gap_i = _i32(1 + pair_count)
                    while True:      # do-while (*gap == 0)
                        nxt = record_span_work[gap_i + 1]
                        cur = record_span_work[span_i]
                        record_span_work[span_i] = nxt - cur
                        if record_span_work[gap_i + 1] != 0:
                            break
                        gap_i2 = gap_i + 2
                        gap_i = gap_i + 2
                        record_span_work[span_i] = \
                            record_span_work[gap_i2] - (nxt - cur)
                        if not (record_span_work[gap_i] == 0):
                            break
            pair_count = pair_count + 1
            remaining = remaining - 1
            span_i = span_i + 1
            if not (0 < remaining):
                break
    target_record = param_2[0]       # local_18
    net = param_1[0]                 # local_28
    base_accum = record_count_table[target_record]   # local_1c
    base_index = network_base_index[net]             # local_30
    has_data = 1 if network_active_table[net] != 0 else 0   # local_2c
    byte_off_0x130 = net * 0x130     # native byte offset; element unit is
                                     # byte_off_0x130 >> 3 (= 0x26*net)
    hit_cursor = 0                   # dword cursor count (0x24e4480)
    hit_count = 0                    # hit-panel count
    record_index = 1                 # record index
    if any_records:
        off_0x156 = net * 0x156      # element mirror of net*0xab0
        span_cursor = 0              # record_span_work cursor
        off_0x5a4 = net * 0x5a4      # element mirror of net*0x2d20
        while True:                  # do-while (0 < rec_count)
            if record_span_work[span_cursor] != 0:
                sub_count = record_span_work[span_cursor]
                sub_index = 1
                if 0 < sub_count:
                    flag_cursor = hit_cursor   # hit_flag_table dword cursor
                    while True:      # do-while (0 < sub_count)
                        hit_cursor = hit_cursor + 1
                        if record_index == target_record:
                            rec_len = hit_flag_table[_i32(flag_cursor - 0x59f)]
                            hit_count = hit_count + 1
                            hit_flag_table[flag_cursor + 1] = 1
                            # ROUND: FILD; FMUL f32 [0x47ac30]; OR 0xC00
                            # control word (floor); FISTP.
                            hit_index_cell[0] = _i32(math.floor(
                                _f32(rec_len) * _f32(C_47AC30)))
                            if has_data != 0:
                                src_i = (base_accum + hit_index_cell[0]
                                         + base_index - 1)           # iVar18
                                col_i = off_0x156 + hit_count * 9     # iVar12
                                blk = network_block_offset[net]       # iVar6
                                strip_col_a[blk + col_i] = \
                                    geometry_plane_00[src_i]
                                strip_col_e[hit_count * 9 + off_0x156 + blk
                                            - 0x160] = \
                                    geometry_field_07[src_i]
                                span_val = record_span_work[span_cursor]
                                strip_col_d[blk + col_i] = \
                                    geometry_field_11[src_i]
                                if sub_index == span_val:
                                    strip_col_b[blk + col_i] = \
                                        geometry_field_02[src_i]
                                    strip_col_e[hit_count * 9 + off_0x156
                                                + blk - 0x157] = \
                                        geometry_field_06[src_i]
                                    strip_col_c[blk + col_i] = \
                                        geometry_field_10[src_i]
                                run_len = (hit_index_cell[0] - base_index) + 1
                                if 0 < run_len:
                                    src_elem = src_i     # geometry_plane_00 cur
                                    dst_elem = (hit_count * 0x26 + off_0x5a4)
                                    while True:  # do-while (0 < run_len)
                                        ramp_scratch[dst_elem] = \
                                            geometry_plane_00[src_elem]
                                        ramp_scratch[dst_elem + 0x10ec] = \
                                            geometry_plane_00[src_elem + 0x1f3c]
                                        ramp_scratch[dst_elem + 0x21d8] = \
                                            geometry_plane_00[src_elem + 0x3e78]
                                        if sub_index == span_val:
                                            ramp_scratch[dst_elem + 0x26] = \
                                                geometry_plane_00[src_elem
                                                                  - 1999]
                                            ramp_scratch[dst_elem + 0x1112] = \
                                                geometry_plane_00[src_elem
                                                                  + 0x176d]
                                            ramp_scratch[dst_elem + 0x21fe] = \
                                                geometry_plane_00[src_elem
                                                                  + 0x36a9]
                                        run_len = run_len - 1
                                        src_elem = src_elem + 1
                                        dst_elem = dst_elem + 1
                                        if not (0 < run_len):
                                            break
                                i6 = base_accum + hit_index_cell[0] - 1
                                i12 = hit_index_cell[0] + i6
                                i17 = hit_count + (byte_off_0x130 >> 3)  # elem
                                base_accum = base_accum + rec_len
                                net_field_00[i17] = geometry_plane_00[i6]
                                net_field_03[i17] = geometry_field_01[i6]
                                net_field_06[i17] = geometry_field_02[i6]
                                net_field_09[i17] = geometry_field_03[i6]
                                net_field_01[i17] = geometry_field_04[i6]
                                net_field_04[i17] = geometry_field_05[i6]
                                net_field_07[i17] = geometry_field_06[i6]
                                net_field_10[i17] = geometry_field_07[i6]
                                net_field_02[i17] = geometry_field_08[i6]
                                net_field_05[i17] = geometry_field_09[i6]
                                net_field_08[i17] = geometry_field_10[i6]
                                net_field_11[i17] = geometry_field_11[i6]
                                net_field_12[i17] = geometry_plane_00[i12]
                                net_field_15[i17] = geometry_field_01[i12]
                                net_field_18[i17] = geometry_field_02[i12]
                                net_field_21[i17] = geometry_field_03[i12]
                                net_field_13[i17] = geometry_field_04[i12]
                                net_field_16[i17] = geometry_field_05[i12]
                                net_field_19[i17] = geometry_field_06[i12]
                                net_field_22[i17] = geometry_field_07[i12]
                                net_field_14[i17] = geometry_field_08[i12]
                                net_field_17[i17] = geometry_field_09[i12]
                                net_field_20[i17] = geometry_field_10[i12]
                                net_field_23[i17] = geometry_field_11[i12]
                                local_8 = byte_off_0x130
                        sub_index = sub_index + 1
                        sub_count = sub_count - 1
                        flag_cursor = flag_cursor + 1
                        if not (0 < sub_count):
                            break
            record_index = record_index + 1
            span_cursor = span_cursor + 1
            rec_count = rec_count - 1
            if not (0 < rec_count):
                break
    # ---- summary + strip fill ------------------------------------------
    last_hit_index = hit_index_cell[0]
    strip_span = network_strip_span[net]
    network_hit_count_out[net] = hit_count   # *(uint*)(0x2653828+net*4)
    network_hit_offset_out[net] = last_hit_index - base_index
    delta_len = network_total_length[net] / strip_span      # fVar20
    strip_point_count = 0                    # local_10 (also strip counter)
    strip_base = strip_origin_table[byte_off_0x130]         # fVar21
    if 0 < hit_count:
        src_cursor = byte_off_0x130          # strip_source_record cursor
        dst_base = net * 300                 # strip_output cursor (elements)
        hits_left = hit_count
        while True:                          # do-while (0 < hits_left)
            first_pass = 1                   # iVar17
            if 0 < strip_span:
                out_prev = _i32(dst_base + strip_point_count - 0x12d)  # pdVar7
                span_left = strip_span       # iVar6
                while True:              # do-while (0 < span_left)
                    strip_point_count = strip_point_count + 1
                    out_cur = _i32(out_prev + 1)                       # pdVar10
                    if first_pass == 1:
                        strip_output[out_cur] = strip_source_record[src_cursor]
                        strip_output[out_prev + 0xa8d] = \
                            strip_source_record[src_cursor + 0x156]
                        strip_output[out_prev + 0x1519] = strip_base + delta_len
                        strip_output[out_prev + 0x1fa5] = strip_base + delta_len
                        fld_0x72 = strip_source_record[src_cursor + 0x72]
                        strip_output[out_prev + 0x385] = fld_0x72   # dVar2
                        fld_0x1c8 = strip_source_record[src_cursor + 0x1c8]
                        strip_output[out_prev + 0xe11] = fld_0x1c8  # dVar3
                        strip_output[out_prev + 0x189d] = fld_0x72
                        strip_output[out_prev + 0x2329] = fld_0x1c8
                        fld_0xe4 = strip_source_record[src_cursor + 0xe4]
                        in_ST2 = fld_0xe4
                        strip_output[out_prev + 0x709] = fld_0xe4
                        carry = strip_source_record[src_cursor + 0x23a]  # fVar22
                        strip_output[out_prev + 0x1195] = \
                            strip_source_record[src_cursor + 0x23a]
                        strip_output[out_prev + 0x1c21] = fld_0xe4
                        in_ST3 = carry
                    else:
                        strip_output[out_cur] = delta_len + strip_output[out_prev]
                        strip_output[out_prev + 0xa8d] = (
                            delta_len + strip_output[out_prev + 0xa8c])
                        strip_output[out_prev + 0x1519] = (
                            delta_len + strip_output[out_prev + 0x1518])
                        strip_output[out_prev + 0x1fa5] = (
                            delta_len + strip_output[out_prev + 0x1fa4])
                        strip_output[out_prev + 0x385] = \
                            strip_output[out_prev + 900]
                        strip_output[out_prev + 0xe11] = \
                            strip_output[out_prev + 0xe10]
                        strip_output[out_prev + 0x189d] = \
                            strip_output[out_prev + 0x189c]
                        strip_output[out_prev + 0x2329] = \
                            strip_output[out_prev + 9000]
                        strip_output[out_prev + 0x709] = \
                            strip_output[out_prev + 0x708]
                        strip_output[out_prev + 0x1195] = \
                            strip_output[out_prev + 0x1194]
                        strip_output[out_prev + 0x1c21] = \
                            strip_output[out_prev + 0x1c20]
                        carry = strip_output[out_prev + 0x26ac]
                    first_pass = first_pass + 1
                    span_left = span_left - 1
                    strip_output[out_prev + 0x26ad] = carry
                    out_prev = out_cur
                    if not (0 < span_left):
                        break
            hits_left = hits_left - 1
            src_cursor = src_cursor + 1
            if not (0 < hits_left):
                break
    group_total_cell[0] = strip_point_count + group_total_cell[0]
    if has_data != 0:
        ramp_rows = hit_count + 1              # iVar17
        ramp_i = 1                             # iVar11
        if 0 < ramp_rows:
            off156 = net * 0x156               # iVar12
            blk = network_block_offset[net]    # iVar6
            dst_cursor = _i32(blk + off156)    # ramp_output cursor (local_14)
            span_minus_2 = blk - 2             # local_1c
            span_minus_1_f = float(blk - 1)    # fVar20
            src_cursor = off156                # ramp_start cursor (pdVar8)
            ramp_unroll_short = 1 if span_minus_2 < 4 else 0    # local_20
            while True:                  # do-while (0 < ramp_rows)
                step_a = ((strip_col_b[dst_cursor]
                           - ramp_start[src_cursor]) / span_minus_1_f)  # fVar21
                in_ST2 = ((strip_col_b[dst_cursor + 0x402]
                           - ramp_start[src_cursor + 0x402]) / span_minus_1_f)
                in_ST3 = ((strip_col_b[dst_cursor + 0x804]
                           - ramp_start[src_cursor + 0x804]) / span_minus_1_f)
                if 0 < span_minus_2:
                    steps_left = span_minus_2  # iVar6
                    out_prev = _i32(ramp_i * 9 + off156)   # ramp_output cur
                    out_cur = _i32(ramp_i * 9 + off156)
                    if ramp_unroll_short == 0:
                        while True:          # unrolled x4
                            steps_left = steps_left - 4
                            out_prev = _i32(out_cur + 4)
                            ramp_output[out_cur + 1] = \
                                step_a + ramp_output[out_cur]
                            ramp_output[out_cur + 0x403] = (
                                in_ST2 + ramp_output[out_cur + 0x402])
                            ramp_output[out_cur + 0x805] = (
                                in_ST3 + ramp_output[out_cur + 0x804])
                            acc_a = step_a + step_a + ramp_output[out_cur]
                            ramp_output[out_cur + 2] = acc_a               # fVar22
                            acc_b = in_ST2 + in_ST2 + ramp_output[out_cur + 0x402]
                            ramp_output[out_cur + 0x404] = acc_b           # fVar23
                            acc_c = in_ST3 + in_ST3 + ramp_output[out_cur + 0x804]
                            ramp_output[out_cur + 0x806] = acc_c           # fVar24
                            in_ST4 = step_a + acc_a
                            ramp_output[out_cur + 3] = in_ST4
                            in_ST5 = in_ST2 + acc_b
                            ramp_output[out_cur + 0x405] = in_ST5
                            in_ST6 = in_ST3 + acc_c
                            ramp_output[out_cur + 0x807] = in_ST6
                            ramp_output[out_prev] = step_a + in_ST4
                            ramp_output[out_cur + 0x406] = in_ST2 + in_ST5
                            ramp_output[out_cur + 0x808] = in_ST3 + in_ST6
                            out_cur = out_prev
                            if not (3 < steps_left):
                                break
                        if steps_left >= 1:
                            while True:      # scalar tail
                                steps_left = steps_left - 1
                                ramp_output[out_prev + 1] = (
                                    step_a + ramp_output[out_prev])
                                ramp_output[out_prev + 0x403] = (
                                    in_ST2 + ramp_output[out_prev + 0x402])
                                ramp_output[out_prev + 0x805] = (
                                    in_ST3 + ramp_output[out_prev + 0x804])
                                out_prev = out_prev + 1
                                if not (0 < steps_left):
                                    break
                    else:
                        while True:          # scalar tail only
                            steps_left = steps_left - 1
                            ramp_output[out_prev + 1] = (
                                step_a + ramp_output[out_prev])
                            ramp_output[out_prev + 0x403] = (
                                in_ST2 + ramp_output[out_prev + 0x402])
                            ramp_output[out_prev + 0x805] = (
                                in_ST3 + ramp_output[out_prev + 0x804])
                            out_prev = out_prev + 1
                            if not (0 < steps_left):
                                break
                # ---- LAB_0043edcc ----
                ramp_i = ramp_i + 1
                dst_cursor = dst_cursor + 9
                src_cursor = src_cursor + 9
                ramp_rows = ramp_rows - 1
                if not (0 < ramp_rows):
                    break
    # ffree(in_ST6..in_ST2); ffree(fVar21); ffree(fVar20) — dead.
    # ---- debug writes ---------------------------------------------------
    io_unit = [0]
    io_val = net
    FUN_00444f80(io_unit, 0x42, 0x784FF00, FMT_0047AB20, io_val,
                 FMT_00483468)
    io_val = target_record
    FUN_004455e0(io_unit, FMT_0047AB18, io_val)
    io_val = strip_point_count
    io_unit = [0]
    FUN_00444f80(io_unit, 0x42, 0x784FF00, FMT_0047AB20, io_val,
                 FMT_00483410)
    io_val = network_active_table[net]
    FUN_004455e0(io_unit, FMT_0047AB18, io_val)
    return


FUN_0043e5b2 = network_record_strip_fill  # legacy alias
