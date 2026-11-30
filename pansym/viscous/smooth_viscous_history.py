"""smooth_viscous_history (FUN_00419d24) — readable translation of Pansym98.exe code at 0x419d24.

Native address range: 0x419d24 .. 0x41a2c5 (exclusive end), 1441 addresses,
49 basic blocks (Ghidra 12.2, body range 0x419d24-0x41a2c5).
Native signature:  undefined FUN_00419d24(int *param_1, int *param_2,
                   undefined4 param_3, int param_4, int param_5, int param_6,
                   int param_7, int param_8, int param_9, int *param_10,
                   int *param_11)  [stdcall; see listing epilogue for the
                   stack cleanup]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x4c; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x2c
                  locals: int local_3c[3] @ EBP-0x3c, int local_30 @
                  EBP-0x30, undefined4 local_2c[3] @ EBP-0x2c (control block
                  for FUN_00444f80), float *local_20/1c/18/14 @ EBP-0x20..
                  EBP-0x14, int local_10 @ EBP-0x10, uint local_c @ EBP-0xc,
                  int local_8 @ EBP-0x8.
Caller:           FUN_0040be11 (0x40be11)
Callees:          FUN_00444f80 (0x444f80, trace open; pending export),
                   FUN_0044c007 (0x44c007, math_wait_stub_op15),
                   FUN_004455e0 (0x4455e0, trace write; pending export)

Globals touched (native address in comment; float32 unless noted):
  int32 scalars:
    closure_element_count @ 0x1dc3a08   first-loop fill count (read)
    ring_element_count @ 0x1dc3a30 second-loop count (read)
    phase_selector @ 0x1dc39cc  blend enable flag (read; == 0 copies raw)
    operation_counter @ 0xd71f40  per-block stride selector (read; scaled by
                                   0x194 and 0x144 BYTES below)
    trace_write_flag @ 0x26c5d80  trace enable flag (read; == 1 runs the
                                   FUN_00444f80/FUN_004455e0 trace block)
    trace_in_progress @ 0xd88eb0   trace-in-progress flag (written 1 then 0)
    param1_copy @ 0x67ae10         *param_1 copy (written)
  float32 scalars:
    fill_constant @ 0x47a530       fill constant (UNRESOLVED value; also the cap)
    prev_step_magnitude @ 0x1dc3988 previous-step magnitude (read)
    magnitude_scale @ 0x47a4b8     scale constant (UNRESOLVED)
    blend_rate_scale @ 0x47a738    scale constant (UNRESOLVED)
    blend_constant @ 0x47a73c      blend constant (UNRESOLVED); also loaded into
                                   blend_factor mid-function and restored from fVar4
    blend_factor @ 0x1dc390c       blend factor cell (rw)
    blend_state0_shadow @ 0x1dc3904 shadow of blend_state_a[0] (written in the
                                   *param_11 block)
  float32 arrays (index 0 = native base element; 4-byte elements):
    smoothing_ring @ 0x48d840      ring buffer (filled, then updated in place)
    smoothing_ring_bias @ 0x48d83c ring buffer bias -4 bytes (elements at +0,
                                   +4..; indexed by local_c / local_10)
    blend_state_a @ 0xd6a044       blend state ([0] and [0x51] per element;
                                   also read as DWORDS by the trace block -
                                   see blend_state_dwords below)
    blend_state_b @ 0x1dc35c8      blend state
    viscous_row_hi @ 0x682b1c      blend state (row base + operation_counter
                                   * 0x194 bytes = * 0x65 elements)
    viscous_row_lo @ 0x67acdc      blend state (row base + operation_counter
                                   * 0x144 bytes = * 0x51 elements)
  int32 arrays:
    param2_copy_a @ 0xd69f00       *param_2 copy (int32)
    param2_copy_b @ 0xd8a9f8       *param_2 copy (int32)
    blend_state_dwords @ 0xd6a044  DWORD view of the blend_state_a blend
                                   state (trace block reads *piVar11 as int32;
                                   aliasing with the float view NOT modelled -
                                   UNRESOLVED, debug path only)

Calls:
  math_wait_stub_op15() — no-arg float10 random source (CRT WAIT stub,
                   op-code 0x15); two successive values per ring element
                   (values used: first -> *pfVar8, second -> *pfVar5;
                   `in_ST0 = extraout_ST1` is a Ghidra x87 artifact consumed
                   only by ffree - modelled as a no-op). ST0 result modelled
                   as the call's return value per the stub convention.
  FUN_00444f80 / FUN_004455e0 — trace/IO helpers (pending export); native
                   address arguments are passed as raw ints per the
                   address-int convention (UNRESOLVED marshalling while the
                   callees are pending).

Translation notes:
- All integer arithmetic is signed 32-bit; _i32 wraps. The (float*)(int)
  casts on param_4..param_9 are modelled with a flat byte-addressed float32
  memory PF_MEM (idx = byte address / 4); the backing stores live in the
  callers (UNRESOLVED wiring, per-module convention).
- x87: float10 modelled as Python float (binary64); float32 stores round
  via _f32. ABS() in the pseudo is FABS.
- The 4x-unrolled fill/copy loops match their remainder loops per element
  (verified offsets); collapsed into single loops where noted inline.
- local_20 = (float *)*pfVar8 (pseudo 83) is a dead store (never read);
  kept verbatim with a comment.


Moved from the flat ``port_sync/FUN_00419d24.py`` to
``pansym/viscous/smooth_viscous_history.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00419d24.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending export)
from pansym.native.crtmath import math_wait_stub_op15 as x87_rand_op15  # native 0x44c007
from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending export)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32, modelling an x87 float32 cell."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


class _I32:
    """One int32 slot; models a dword global."""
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
    """One float32 cell; models a dword-wide float global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = _f32(value)

    def set(self, v):
        self.value = _f32(v)


class _I32Arr:
    """Sparse int32 array; index 0 is the native base (dword index)."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F32Arr:
    """Sparse float32 array; index 0 is the native base element."""

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _f32(v)


class _PF32:
    """Flat byte-addressed float32 memory for the (float*)(int) casts on
    param_4..param_9; index 0 = byte address 0."""

    __slots__ = ("cells",)

    def __init__(self):
        self.cells = {}

    def get(self, byteaddr):
        return self.cells.get(_i32(byteaddr // 4), 0.0)

    def set(self, byteaddr, v):
        self.cells[_i32(byteaddr // 4)] = _f32(v)


# --- int32 scalars ---------------------------------------------------------------
closure_element_count = _SI32(0x1DC3A08)      # @ 0x1dc3a08 (arena-backed: shared native cell)
ring_element_count = _SI32(0x1DC3A30)    # @ 0x1dc3a30 (arena-backed: shared native cell)
phase_selector = _SI32(0x1DC39CC)     # @ 0x1dc39cc (arena-backed: shared native cell)
operation_counter = _SI32(0xD71F40)    # @ 0xd71f40 (arena-backed: shared native cell)
trace_write_flag = _SI32(0x26C5D80)     # @ 0x26c5d80 (arena-backed: shared 0x26c5d block)
trace_in_progress = _SI32(0xD88EB0)     # @ 0xd88eb0 (arena-backed: shared native cell)
param1_copy = _SI32(0x67AE10)           # @ 0x67ae10 (arena-backed: shared native cell)

# --- float32 scalars -------------------------------------------------------------
fill_constant = _F32()         # @ 0x47a530  fill constant (UNRESOLVED)
prev_step_magnitude = _F32()   # @ 0x1dc3988
magnitude_scale = _F32()       # @ 0x47a4b8  (UNRESOLVED)
blend_rate_scale = _F32()      # @ 0x47a738  (UNRESOLVED)
blend_constant = _F32()        # @ 0x47a73c  (UNRESOLVED)
blend_factor = _F32()          # @ 0x1dc390c
blend_state0_shadow = _F32()   # @ 0x1dc3904

# --- float32 arrays --------------------------------------------------------------
smoothing_ring = _F32Arr("smoothing_ring")           # @ 0x48d840
smoothing_ring_bias = _F32Arr("smoothing_ring_bias") # @ 0x48d83c
blend_state_a = _SF32Arr(0xD6A044)             # @ 0xd6a044 (arena-backed: shared native array)
blend_state_b = _SF32Arr(0x1DC35C8)             # @ 0x1dc35c8 (arena-backed: shared native array)
viscous_row_hi = _SF32Arr(0x682B1C)           # @ 0x682b1c (arena-backed: shared native array)
viscous_row_lo = _SF32Arr(0x67ACDC)           # @ 0x67acdc (arena-backed: shared native array)

# --- int32 arrays ------------------------------------------------------------------
param2_copy_a = _SI32Arr(0xD69F00)             # @ 0xd69f00 (arena-backed: shared native array)
param2_copy_b = _SI32Arr(0xD8A9F8)             # @ 0xd8a9f8 (arena-backed: shared native array)
blend_state_dwords = _SI32Arr(0xD6A044)   # @ 0xd6a044 (dword view; trace block only) (arena-backed: shared native array)

# --- flat memory for param_4..param_9 pointees -------------------------------------
PF_MEM = _PF32()


def smooth_viscous_history(param_1, param_2, param_3, param_4, param_5,
                           param_6, param_7, param_8, param_9, param_10,
                           param_11) -> None:
    """Mirror of 0x419d24..0x41a2c3 (smoothing/blending of the viscous
    history state; ring buffer refresh + backward/forward blend passes).

    param_1/param_2: objects with an int ``.value`` (native ``int *``;
    param_2 is walked as an int32 array). param_3: raw int (unused).
    param_4..param_9: raw ints (native addresses; accessed through
    PF_MEM). param_10/param_11: objects with an int ``.value``.
    """
    # 0x419d3a-0x419d85: fill smoothing_ring[0 .. closure_element_count) with
    # fill_constant (4x unroll + remainder collapsed - identical per element).
    iVar9 = closure_element_count.value
    if 0 < closure_element_count.value:
        for k in range(closure_element_count.value):
            smoothing_ring.set(k, fill_constant.value)

    # LAB_00419d88: ring update over ring_element_count elements.
    local_c = _i32(ring_element_count.value + -6)
    local_10 = _i32(ring_element_count.value + 6)
    local_14 = 1                              # counter (pointer-typed in Ghidra)
    if 0 < ring_element_count.value:
        pfVar8 = 0                            # element index, walks +1
        pfVar5 = iVar9                        # element index, walks -1
        local_18 = _i32(1 - local_c)
        local_1c = _i32(local_10 - iVar9)
        n = ring_element_count.value
        while True:
            local_20 = smoothing_ring.get(pfVar8)  # dead store (never read)
            if local_c < local_14:
                smoothing_ring.set(
                    pfVar8,
                    _f32(float(local_18) * smoothing_ring_bias.get(local_c)))
                fVar14 = (float(local_1c) * smoothing_ring_bias.get(local_10))
            else:
                fVar14 = x87_rand_op15()
                smoothing_ring.set(pfVar8, _f32(abs(fVar14)))
                fVar14 = abs(x87_rand_op15())
                # in_ST0 = extraout_ST1 — UNRESOLVED x87 artifact (unused)
            local_14 = local_14 + 1
            smoothing_ring_bias.set(pfVar5, _f32(fVar14))  # *pfVar5 = fVar14 (0x419e3c)
            local_18 = local_18 + 1
            pfVar8 = pfVar8 + 1
            local_1c = local_1c + 1
            pfVar5 = pfVar5 + -1
            n = n + -1
            if not (0 < n):
                break

    # 0x419e4f-0x419e6d: blend factor from the previous step magnitude.
    fVar4 = blend_factor.value
    fVar14 = abs(prev_step_magnitude.value) * magnitude_scale.value
    if fill_constant.value < fVar14:
        fVar14 = fill_constant.value
    fVar15 = blend_factor.value
    iVar9 = param_10.value
    blend_factor.value = _f32(blend_constant.value)
    fVar14 = fVar14 * blend_rate_scale.value + blend_constant.value
    local_10 = iVar9
    if 0 < iVar9:
        # 0x419e96-0x419f71: backward pass over the param arrays (elements
        # iVar9-1 .. 0) blending into the state rows.
        row194 = operation_counter.value * 0x65    # 0x194 bytes = 0x65 elements
        row144 = operation_counter.value * 0x51    # 0x144 bytes = 0x51 elements
        i = iVar9 - 1
        while True:
            bVar13 = phase_selector.value == 0
            fVar1 = PF_MEM.get(param_6 + i * 4)
            blend_state_b.set(0 + (iVar9 - 1 - i), fVar1)   # pfVar12 walks +1
            fVar2 = PF_MEM.get(param_4 + i * 4)
            blend_state_a.set(0 + (iVar9 - 1 - i), fVar2)   # pfVar5 walks +1
            blend_state_a.set(0x51 + (iVar9 - 1 - i),
                              PF_MEM.get(param_8 + i * 4))
            if bVar13:
                viscous_row_lo.set(row144 + (iVar9 - 1 - i), fVar2)
                viscous_row_hi.set(row194 + (iVar9 - 1 - i), fVar1)
            j = iVar9 - 1 - i
            in_ST3 = ((fVar2 - viscous_row_lo.get(row144 + j)) * fVar14
                      + viscous_row_lo.get(row144 + j))
            local_10 = local_10 + -1
            viscous_row_lo.set(row144 + j, _f32(in_ST3))
            in_ST2 = ((fVar1 - viscous_row_hi.get(row194 + j)) * fVar14
                      + viscous_row_hi.get(row194 + j))
            viscous_row_hi.set(row194 + j, _f32(in_ST2))
            blend_state_a.set(j, _f32(in_ST3))
            blend_state_b.set(j, _f32(in_ST2))
            i = i + -1
            if not (0 < local_10):
                break
    if param_11.value != 0:
        local_10 = param_11.value + -1
        if 0 < local_10:
            # 0x419f98-0x41a082: forward pass over param arrays (elements
            # 1 .. *param_11-1).
            row194 = operation_counter.value * 0x65
            row144 = operation_counter.value * 0x51
            k = 1
            j0 = iVar9                          # state write base (+ iVar9)
            while True:
                bVar13 = phase_selector.value == 0
                fVar1 = PF_MEM.get(param_7 + k * 4)
                blend_state_b.set(j0 + (k - 1), fVar1)         # pfVar5
                fVar2 = PF_MEM.get(param_5 + k * 4)
                blend_state_a.set(iVar9 + (k - 1), fVar2)      # local_20
                blend_state_a.set(iVar9 + 0x51 + (k - 1),
                                  PF_MEM.get(param_9 + k * 4))  # local_20[0x51]
                if bVar13:
                    viscous_row_lo.set(row144 + iVar9 + (k - 1), fVar2)   # pfVar8
                    viscous_row_hi.set(row194 + iVar9 + (k - 1), fVar1)   # pfVar10
                in_ST2 = ((fVar2 - viscous_row_lo.get(row144 + iVar9 + (k - 1)))
                          * blend_constant.value
                          + viscous_row_lo.get(row144 + iVar9 + (k - 1)))
                viscous_row_lo.set(row144 + iVar9 + (k - 1), _f32(in_ST2))
                fVar14 = ((fVar1 - viscous_row_hi.get(row194 + iVar9 + (k - 1)))
                          * blend_constant.value
                          + viscous_row_hi.get(row194 + iVar9 + (k - 1)))
                viscous_row_hi.set(row194 + iVar9 + (k - 1), _f32(fVar14))
                blend_state_a.set(iVar9 + (k - 1), _f32(in_ST2))
                blend_state_b.set(j0 + (k - 1), _f32(fVar14))
                k = k + 1
                local_10 = local_10 + -1
                if not (0 < local_10):
                    break
        blend_state0_shadow.value = _f32(blend_state_a.get(0))
        blend_factor.value = _f32(fVar4)
    local_8 = param_1.value
    local_c = 1 if local_8 < 1 else 0
    trace_in_progress.value = 1
    if trace_write_flag.value == 1:
        # 0x41a0b5-0x41a139: trace block (FUN_00444f80/FUN_004455e0).
        local_2c = [0, 0, 0]                  # @ EBP-0x2c control block
        Var16 = FUN_00444f80(local_2c, 0x12, 0x784ff00, 0x47a580, 0,
                             0x47eef8)
        local_30 = 1
        Var17 = None                          # extraout_ST1_00 (artifact)
        if local_c == 0:
            pi11 = 0                          # dword index into blend_state_dwords
            p2 = 0                            # index into param_2 array
            iVar9 = local_8
            while True:
                local_3c = [0, 0, 0]
                local_3c[0] = local_30
                FUN_004455e0(local_2c, 0x47a5b0, local_3c)
                local_3c[0] = param_2[p2] if isinstance(param_2, list) else param_2.value
                FUN_004455e0(local_2c, 0x47a568, local_3c)
                local_3c[0] = blend_state_dwords.get(pi11)
                FUN_004455e0(local_2c, 0x47a568, local_3c)
                local_3c[0] = blend_state_dwords.get(pi11 + 0x51)
                Var16 = FUN_004455e0(local_2c, 0x47a568, local_3c)
                local_30 = local_30 + 1
                p2 = p2 + 1
                pi11 = pi11 + 1
                iVar9 = iVar9 + -1
                Var17 = None                  # extraout_ST1_01 (artifact)
                if not (0 < iVar9):
                    break
        Var16 = FUN_004455e0(local_2c, 0x47a698, 0)
        Var17 = None                          # extraout_ST1_02 (artifact)
    trace_in_progress.value = 0
    if local_c == 0:
        # 0x41a15f-0x41a1a1: *param_2 -> param2_copy_a (int32 copy, unroll
        # collapsed).
        for k in range(local_8):
            param2_copy_a.set(k, param_2[k] if isinstance(param_2, list)
                              else param_2.value)
    # LAB_0041a263:
    param1_copy.value = local_8
    if local_c == 0:
        # 0x41a276-0x41a2b2: *param_2 -> param2_copy_b (int32 copy, unroll
        # collapsed).
        for k in range(local_8):
            param2_copy_b.set(k, param_2[k] if isinstance(param_2, list)
                              else param_2.value)
    # LAB_0041a2b4: epilogue.
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_00419d24 = smooth_viscous_history  # legacy alias for raw importers
