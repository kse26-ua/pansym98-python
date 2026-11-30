"""spanwise_mirror_split (FUN_0041a821) — readable translation of Pansym98.exe code at 0x41a821.

Native address range: 0x41a821 .. 0x41aede (exclusive end), 1725 addresses,
68 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0041a821(int *param_1, float *param_2,
                   int param_3, int param_4, float *param_5, int *param_6,
                   int *param_7, float *param_8, int *param_9, int *param_10,
                   int *param_11, int *param_12, float *param_13)
                   [cdecl, RET 0x34 — callee cleans 13 stack args]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x3c; PUSH EBX/ESI/EDI
                   locals: local_3c[4] @ EBP-0x38, local_2c @ EBP-0x28,
                   local_28 @ EBP-0x24, local_24 @ EBP-0x20, local_20 @
                   EBP-0x1c, local_1c @ EBP-0x18, local_18 @ EBP-0x14,
                   local_14 @ EBP-0x10, local_10 @ EBP-0xc, local_c @
                   EBP-0x8, local_8 @ EBP-0x4
Globals touched:   trace_level @ 0x1dc39c4 (int32, CMP 0x2 @ 0x41ab4c),
                   trace_write_flag @ 0x26c5d80 (int32, re-read per trace block),
                   DAT_0048d83c/DAT_0048d838/DAT_0048d834/DAT_0048d830 —
                   imported from FUN_00420ab5 (it owns the out-cells);
                   DAT_0047a698, DAT_0047a580, DAT_0047a5b0, DAT_0047a568,
                   DAT_0047f0d0, DAT_0047f0a8, DAT_0047f03c, DAT_0047efe0,
                   DAT_0047f014 — address-only constants (format strings)
Calls:             FUN_00420ab5 (0x420ab5) — min/max scan (translated this
                   batch, owns the 0x48d83x cells); FUN_00444f80 (0x444f80),
                   FUN_004455e0 (0x4455e0) — trace sinks (pending export)
Caller:            FUN_0040be11 (0x40be11)

What it does (name rationale): takes a total count n_total, quarters it
(truncating), copies the trailing quarter of two int index arrays, runs a
min/max scan over the float values, uses FUN_00420ab5's max-index result to
pick a pivot, then rewrites the quarter-range records into TWO output
blocks: a reversed (descending) block (param_5/6/7) and a forward block
(param_8/9/10), flipping signs of the values around the extremum index.
This is the spanwise symmetry fold used by the viscous closure chain
(FUN_0041062a -> FUN_00419a85 -> FUN_0040b433 -> FUN_0040be11 -> this).

Translation notes:
- n_total/param_11/param_12 are single int32 out/in slots (_I32, `.value`);
  pivot_value is a single float32 slot (_F32); all other pointer params are
  sparse arrays with index 0 = native base address. span_ids_a/span_ids_b
  are native `int` bases (byte address + 4*i in the binary) — modelled as
  _I32Arr with ELEMENT index i (byte offset / 4).
- The min/max scan (0x41a8c6-0x41a92a) uses the Watcom FCOMP/FNSTSW idiom:
  min-update enters on C0|C2 (so NaN/unordered also updates the min);
  max-update enters on (C0 xor C3) i.e. new > current max or NaN. Modelled
  with explicit math.isnan clauses.
- The fVar9/fVar10 float10 values live in x87 registers ST1/ST2 across the
  scan; stores through pivot_value use FCHS (binary32 negate, modelled _f32).
- The trace block (0x41ab49 onwards) runs only when trace_level > 2; each
  sub-block re-reads trace_write_flag (the trace sink may change it). The
  `extraout_ST1*` pseudo variables are Ghidra x87-state artifacts; the
  ffree(Var11)/ffree(Var12) lines are FFREE stack-discard idioms — both
  noted, not modelled.
- FUN_004455e0(local_3c, fmt, &local_14): the third arg is a pointer to a
  local int that is pre-loaded with the value to print (e.g. the float32
  BIT PATTERN of a mirrored value — `local_14 = (int)*pfVar2`); modelled as
  a 1-element list holder so the sink can read/update it.


Moved from the flat ``port_sync/FUN_0041a821.py`` to
``pansym/influence/spanwise_mirror_split.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0041a821.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import math
import struct

from pansym.influence.minmax_index_scan import (  # native 0x420ab5 (polished this batch)
    FUN_00420ab5,
    DAT_0048d83c,
    DAT_0048d838,
    DAT_0048d834,
    DAT_0048d830,
)
from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending export)
from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending export)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32 (models FLD float / FSTP float)."""
    return struct.unpack('<f', struct.pack('<f', x))[0]


def _bits_of_f32(x):
    """Reinterpret a float32 value as int32 bit pattern."""
    return _i32(struct.unpack("<I", struct.pack("<f", x))[0])


class _I32:
    """One int32 slot (dword)."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F32:
    """One float32 slot."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = _f32(value)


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

    Stores round to binary32 (FSTP float). Unwritten cells read as 0.0.
    """
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _f32(v)


# Globals at their native addresses.
trace_level = _SI32(0x1DC39C4)    # @ 0x1dc39c4  trace level (CMP 0x2 @ 0x41ab4c) (arena-backed: shared native cell)
trace_write_flag = _SI32(0x26C5D80)     # @ 0x26c5d80  trace flag (re-read per block) (arena-backed: shared 0x26c5d block)
# Address-only constants (format-string pointers; contents not exported).
DAT_0047a698 = object()    # @ 0x47a698
DAT_0047a580 = object()    # @ 0x47a580
DAT_0047a5b0 = object()    # @ 0x47a5b0
DAT_0047a568 = object()    # @ 0x47a568
DAT_0047f0d0 = object()    # @ 0x47f0d0
DAT_0047f0a8 = object()    # @ 0x47f0a8
DAT_0047f03c = object()    # @ 0x47f03c
DAT_0047efe0 = object()    # @ 0x47efe0
DAT_0047f014 = object()    # @ 0x47f014


def spanwise_mirror_split(n_total, span_values, span_ids_a, span_ids_b,
                          mirrored_values, mirrored_ids_a, mirrored_ids_b,
                          forward_values, forward_ids_a, forward_ids_b,
                          pivot_index, forward_count, pivot_value) -> None:
    """Mirror of 0x41a821..0x41aedd.

    n_total:         _I32 — in slot, native `int *` (count, read).
    span_values:     _F32Arr — native `float *` (scanned for the extremum).
    span_ids_a/b:    _I32Arr — native `int` bases (element index = byte
                     offset / 4).
    mirrored_*:      outputs of the reversed (descending) block.
    forward_*:       outputs of the ascending block.
    pivot_index:     _I32 — out slot, native `int *`.
    forward_count:   _I32 — out slot, native `int *`.
    pivot_value:     _F32 — out slot, native `float *`.
    Returns: None (void).
    """
    # 0x41a828-0x41a836: local_c = *n_total; EDX = (local_c<0) + local_c;
    #                    SAR EDX,1   (first halving, truncating)
    local_c = n_total.value
    iVar5 = _i32(local_c + (1 if local_c < 0 else 0)) >> 1
    # 0x41a837-0x41a844: same idiom on EDX (second halving)
    iVar5 = _i32(iVar5 + (1 if iVar5 < 0 else 0)) >> 1
    # 0x41a845-0x41a851: local_10 = local_c - iVar5 - iVar5
    local_10 = _i32(local_c - iVar5 - iVar5)
    if 0 < local_10:
        # 0x41a85a-0x41a897: copy local_10 ints from span_ids_b[iVar5] to
        #                    mirrored_ids_b[0..]; 4x unrolled + tail
        src_k = iVar5              # element index into span_ids_b
        dst_k = 0                  # element index into mirrored_ids_b
        iVar1 = local_10
        while 3 < iVar1:
            mirrored_ids_b.set(dst_k, span_ids_b.get(src_k))
            mirrored_ids_b.set(dst_k + 1, span_ids_b.get(src_k + 1))
            mirrored_ids_b.set(dst_k + 2, span_ids_b.get(src_k + 2))
            mirrored_ids_b.set(dst_k + 3, span_ids_b.get(src_k + 3))
            src_k = src_k + 4
            dst_k = dst_k + 4
            iVar1 = iVar1 + -4
        while 0 < iVar1:
            mirrored_ids_b.set(dst_k, span_ids_b.get(src_k))
            src_k = src_k + 1
            dst_k = dst_k + 1
            iVar1 = iVar1 + -1
    # LAB_0041a8a6 — 0x41a8a6-0x41a8c4: FFREE ST0; ESI=1; PUSH 0x48d830,
    #   0x48d834, 0x48d838, 0x48d83c, &[EBP-0xc], [EBP+0x20];
    #   CALL 0x420ab5 (cdecl)
    piVar7 = 1
    local_10_ref = _I32(local_10)   # &[EBP-0xc] out-slot for FUN_00420ab5
    FUN_00420ab5(mirrored_ids_b, local_10_ref, DAT_0048d83c, DAT_0048d838,
                 DAT_0048d834, DAT_0048d830)
    local_10 = local_10_ref.value
    # 0x41a8c6-0x41a8f2: local_14 = 1 ([EBP-0x10]); fVar9 = fVar10 =
    #                   *span_values (FLD/FSTP-ST1/ST2 idiom); EDX = local_10
    local_14 = 1
    fVar9 = _f32(span_values.get(0))
    fVar10 = _f32(span_values.get(0))
    val_k = 0
    # 0x41a8f4-0x41a929: min/max scan over span_values[0..local_10)
    while 0 < local_10:
        # FLD [ECX]; FST ST3; FCOMP (vs fVar9 in ST1); AND AH,0x5
        in_ST2 = span_values.get(val_k)
        # NaN/unordered also enters the min branch (C2 test).
        if in_ST2 < fVar9 or math.isnan(in_ST2) or math.isnan(fVar9):
            fVar9 = in_ST2
            local_14 = piVar7
        # FLD ST2 (copy of new); FCOMP ST2-alias (vs fVar10); AND AH,0x41;
        # JNP — enters on NaN or new > fVar10.
        if (math.isnan(in_ST2) or math.isnan(fVar10)
                or in_ST2 > fVar10):
            fVar10 = in_ST2
        piVar7 = piVar7 + 1
        val_k = val_k + 1
        local_10 = local_10 + -1
    # 0x41a92a-0x41a94b: local_10 = iVar5 + DAT_0048d834 (max index from
    #                   FUN_00420ab5); *pivot_index = local_10; local_18 =
    #                   local_c + 1 - local_10; *forward_count = local_18;
    #                   iVar5 (ECX) = local_10 + 1
    local_10 = _i32(iVar5 + DAT_0048d834.value)
    pivot_index.value = local_10
    local_18 = _i32(local_c + (1 - local_10))
    iVar5 = _i32(local_10 + 1)
    forward_count.value = local_18
    # 0x41a94e-0x41a964: fVar9 = *pivot_value = span_values[local_10 - 1];
    #                   if (local_14 < local_10) *pivot_value = -fVar9
    fVar9 = span_values.get(local_10 - 1)
    pivot_value.value = fVar9
    if local_14 < local_10:
        pivot_value.value = _f32(-fVar9)
    # 0x41a964-0x41aa06: shift span_values/span_ids_a/span_ids_b right by
    #                    one over [iVar5, local_c)  (iVar1 = local_c - local_10)
    iVar1 = _i32(local_c + (1 - iVar5))
    if 0 < iVar1:
        val_k = local_10        # span_values walker (element local_10)
        ida_k = iVar5 - 1       # span_ids_a walker (element iVar5 - 1)
        idb_k = iVar5 - 1       # span_ids_b walker (element iVar5 - 1)
        while 3 < iVar1:
            # 4x unrolled: dst[-1] = src[0]; dst[0] = src[1]; ...
            span_values.set(val_k - 1, span_values.get(val_k))
            span_ids_a.set(ida_k - 1, span_ids_a.get(ida_k))
            span_ids_b.set(idb_k - 1, span_ids_b.get(idb_k))
            span_values.set(val_k, span_values.get(val_k + 1))
            span_ids_a.set(ida_k, span_ids_a.get(ida_k + 1))
            span_ids_b.set(idb_k, span_ids_b.get(idb_k + 1))
            span_values.set(val_k + 1, span_values.get(val_k + 2))
            span_ids_a.set(ida_k + 1, span_ids_a.get(ida_k + 2))
            span_ids_b.set(idb_k + 1, span_ids_b.get(idb_k + 2))
            span_values.set(val_k + 2, span_values.get(val_k + 3))
            span_ids_a.set(ida_k + 2, span_ids_a.get(ida_k + 3))
            span_ids_b.set(idb_k + 2, span_ids_b.get(idb_k + 3))
            val_k = val_k + 4
            ida_k = ida_k + 4
            idb_k = idb_k + 4
            iVar1 = iVar1 + -4
        while 0 < iVar1:
            span_values.set(val_k - 1, span_values.get(val_k))
            span_ids_a.set(ida_k - 1, span_ids_a.get(ida_k))
            span_ids_b.set(idb_k - 1, span_ids_b.get(idb_k))
            val_k = val_k + 1
            ida_k = ida_k + 1
            idb_k = idb_k + 1
            iVar1 = iVar1 + -1
    # LAB_0041aa06 — 0x41aa06-0x41aa2a: local_14 -= 1;
    #   local_1c = (uint)(local_10 < 1)  (SETLE after TEST EBX)
    local_14 = _i32(local_14 - 1)
    local_1c = 1 if local_10 < 1 else 0
    if local_1c == 0:
        # 0x41aa2c-0x41aab0: reverse-copy block. span_values/span_ids_a/
        # span_ids_b walkers descend from element local_10-1; the mirrored
        # output walkers ascend from 0.
        val_d = local_10 - 1     # into span_values (descending)
        ida_d = local_10 - 1     # into span_ids_a (descending)
        idb_d = local_10 - 1     # into span_ids_b (descending)
        ida_a = 0                # into mirrored_ids_a (ascending)
        idb_a = 0                # into mirrored_ids_b (ascending)
        val_a = 0                # into mirrored_values (ascending)
        iVar1 = local_10
        iVar5 = local_10
        while True:              # do-while (0 < iVar5)
            # 0x41aa54-0x41aa65: *val_a = *val_d;
            #   if (local_14 < iVar1) *val_a = -*val_d
            mirrored_values.set(val_a, span_values.get(val_d))
            if local_14 < iVar1:
                mirrored_values.set(val_a, _f32(-span_values.get(val_d)))
            iVar1 = iVar1 + -1
            val_d = val_d + -1
            val_a = val_a + 1
            # 0x41aa65-0x41aaad: *ida_a = *ida_d; *idb_a = *idb_d;
            #   pointer updates
            mirrored_ids_a.set(ida_a, span_ids_a.get(ida_d))
            mirrored_ids_b.set(idb_a, span_ids_b.get(idb_d))
            ida_d = ida_d + -1
            ida_a = ida_a + 1
            idb_d = idb_d + -1
            idb_a = idb_a + 1
            iVar5 = iVar5 + -1
            if not (0 < iVar5):
                break
    # 0x41aab0-0x41ab49: forward block. iVar5 = local_10 - 1;
    #   iVar1 = local_c - iVar5; walkers ascend from element local_10-2.
    iVar5 = _i32(local_10 - 1)
    iVar1 = _i32(local_c - iVar5)
    if 0 < iVar1:
        ida_k = iVar5 - 1        # into span_ids_a (ascending)
        val_k = _i32(local_10 - 2)  # into span_values (ascending)
        idb_k = iVar5 - 1        # into span_ids_b (ascending)
        f_ida_k = 0              # into forward_ids_a
        f_idb_k = 0              # into forward_ids_b
        f_val_k = 0              # into forward_values
        while True:              # do-while (0 < iVar1)
            # 0x41aaf0-0x41ab01: *f_val_k = *span_values;
            #   if (iVar5 <= local_14) *f_val_k = -*span_values
            forward_values.set(f_val_k, span_values.get(val_k))
            if iVar5 <= local_14:
                forward_values.set(f_val_k, _f32(-span_values.get(val_k)))
            iVar5 = iVar5 + 1
            val_k = val_k + 1
            f_val_k = f_val_k + 1
            # 0x41ab01-0x41ab49: *f_ida_k = *ida_k; *f_idb_k = *idb_k;
            #   pointer updates; DEC ESI; JG loop
            forward_ids_a.set(f_ida_k, span_ids_a.get(ida_k))
            forward_ids_b.set(f_idb_k, span_ids_b.get(idb_k))
            ida_k = ida_k + 1
            f_ida_k = f_ida_k + 1
            idb_k = idb_k + 1
            f_idb_k = f_idb_k + 1
            iVar1 = iVar1 + -1
            if not (0 < iVar1):
                break
    # local_3c: native int[4] at EBP-0x38 (stack slot; only [0] is ever
    # set — to 0 — before each trace sink call).
    local_3c = [0, 0, 0, 0]
    # 0x41ab49-0x41aecf: trace block (only when trace_level > 2)
    if 2 < trace_level.value:
        # --- block 1 (0x41ab56-0x41ab8f) ---
        if trace_write_flag.value == 1:
            local_3c[0] = 0
            fVar9 = FUN_00444f80(local_3c, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_0047f0d0)
            # fVar10 = extraout_ST1 (Ghidra x87 artifact; not modelled)
        # --- block 2 (0x41ab90-0x41abc9) ---
        if trace_write_flag.value == 1:
            local_3c[0] = 0
            fVar9 = FUN_00444f80(local_3c, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_0047f0a8)
            # fVar10 = extraout_ST1_00 (artifact)
        # --- block 3 (0x41abca-0x41ac03) ---
        if trace_write_flag.value == 1:
            local_3c[0] = 0
            fVar9 = FUN_00444f80(local_3c, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_0047f03c)
            # fVar10 = extraout_ST1_01 (artifact)
        # --- block 4 (0x41ac04-0x41ad2e): header + per-row dumps ---
        if trace_write_flag.value == 1:
            local_3c[0] = 0
            Var11 = FUN_00444f80(local_3c, 0x12, 0x784ff00, DAT_0047a580,
                                 0, DAT_0047efe0)
            row_no = 1
            # Var12 = extraout_ST1_02 (artifact)
            if local_1c == 0:
                idb_k = 0             # element index into mirrored_ids_b
                val_k = 0             # element index into mirrored_values
                ida_k = 0             # element index into mirrored_ids_a
                iVar5 = local_10
                while True:           # do-while (0 < iVar5)
                    # 0x41ac6e-0x41acfa: FUN_004455e0(local_3c, 0x47a5b0,
                    #   &local_14=row_no)
                    l14 = [row_no]
                    FUN_004455e0(local_3c, DAT_0047a5b0, l14)
                    local_14 = l14[0]
                    # local_14 = (int)*mirrored_values (float32 BIT PATTERN)
                    l14 = [_bits_of_f32(mirrored_values.get(val_k))]
                    FUN_004455e0(local_3c, DAT_0047a568, l14)
                    local_14 = l14[0]
                    # local_14 = (int)*mirrored_ids_a
                    l14 = [mirrored_ids_a.get(ida_k)]
                    FUN_004455e0(local_3c, DAT_0047a568, l14)
                    local_14 = l14[0]
                    # local_14 = (int)*mirrored_ids_b element
                    l14 = [mirrored_ids_b.get(idb_k)]
                    Var11 = FUN_004455e0(local_3c, DAT_0047a568, l14)
                    local_14 = l14[0]
                    row_no = row_no + 1
                    val_k = val_k + 1
                    ida_k = ida_k + 1
                    idb_k = idb_k + 1
                    iVar5 = iVar5 + -1
                    # Var12 = extraout_ST1_03 (artifact)
                    if not (0 < iVar5):
                        break
            # 0x41ad0d-0x41ad2e: FUN_004455e0(local_3c, 0x47a698, 0)
            fVar9 = FUN_004455e0(local_3c, DAT_0047a698, 0)
            # fVar10 = extraout_ST1_04 (artifact)
        # --- block 5 (0x41ad2e-0x41ad67) ---
        if trace_write_flag.value == 1:
            local_3c[0] = 0
            fVar9 = FUN_00444f80(local_3c, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_0047f014)
            # fVar10 = extraout_ST1_05 (artifact)
        # --- block 6 (0x41ad68-0x41ada1) ---
        if trace_write_flag.value == 1:
            local_3c[0] = 0
            fVar9 = FUN_00444f80(local_3c, 0x12, 0x784ff00, DAT_0047a698,
                                 0, DAT_0047f03c)
            # fVar10 = extraout_ST1_06 (artifact)
        # --- block 7 (0x41ada2-0x41aecf): header + per-row dumps ---
        if trace_write_flag.value == 1:
            local_3c[0] = 0
            Var11 = FUN_00444f80(local_3c, 0x12, 0x784ff00, DAT_0047a580,
                                 0, DAT_0047efe0)
            row_no = 1
            # Var12 = extraout_ST1_07 (artifact)
            if 0 < local_18:
                idb_k = 0             # element index into forward_ids_b
                val_k = 0             # element index into forward_values
                ida_k = 0             # element index into forward_ids_a
                iVar5 = local_18
                while True:           # do-while (0 < iVar5)
                    # ffree(in_ST2); ffree(Var12); ffree(Var11) — FFREE
                    # stack-discard idioms (not modelled)
                    l14 = [row_no]
                    FUN_004455e0(local_3c, DAT_0047a5b0, l14)
                    local_14 = l14[0]
                    l14 = [_bits_of_f32(forward_values.get(val_k))]
                    FUN_004455e0(local_3c, DAT_0047a568, l14)
                    local_14 = l14[0]
                    l14 = [forward_ids_a.get(ida_k)]
                    FUN_004455e0(local_3c, DAT_0047a568, l14)
                    local_14 = l14[0]
                    l14 = [forward_ids_b.get(idb_k)]
                    Var11 = FUN_004455e0(local_3c, DAT_0047a568, l14)
                    local_14 = l14[0]
                    row_no = row_no + 1
                    val_k = val_k + 1
                    ida_k = ida_k + 1
                    idb_k = idb_k + 1
                    iVar5 = iVar5 + -1
                    # Var12 = extraout_ST1_08 (artifact)
                    if not (0 < iVar5):
                        break
            # 0x41ae96-0x41aecf: FUN_004455e0(local_3c, 0x47a698, 0)
            fVar9 = FUN_004455e0(local_3c, DAT_0047a698, 0)
            # fVar10 = extraout_ST1_09 (artifact)
    # 0x41aecf-0x41aedd: FFREE ST2/ST1/ST0; POP EDI/ESI/EBX; leave; RET 0x34
    return


# Backward-compatible alias under the native export name (pre-polished
# callers import FUN_0041a821 from this module).
FUN_0041a821 = spanwise_mirror_split
