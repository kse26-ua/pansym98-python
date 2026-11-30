"""float_array_work_transform (FUN_0040b8dd) — literal Python translation of Pansym98.exe code at 0x40b8dd.

Native address range: 0x40b8dd .. 0x40bb54 (exclusive end), 632 bytes,
12 basic blocks (Ghidra 12.2, body range 0x40b8dd-0x40bb54).
Native signature:  void FUN_0040b8dd(int *param_1, undefined8 *param_2,
                   undefined8 *param_3, double *param_4, undefined4 param_5,
                   undefined4 param_6, double *param_7, float *param_8)
                   [stdcall, RET 0x20: callee cleans 8 args / 32 bytes]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc; PUSH EBX/ESI/EDI —
                   locals at EBP-0x4 (count copy, later float spill) and EBP-0x8
                   (count copy; &local passed to FUN_0042aa02 and reloaded after
                   the call); EBP-0xc reserved but never addressed.
                   Epilogue: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x20.
Globals touched:   DAT_01dc32a0 (float array — read first half, written back
                   second half); DAT_024ea9e0 (double array — written first
                   half at flat indices 0, 0x960, 0x12c0, read back second
                   half; &base, &base+0x960 doubles (DAT_024ef4e0) and
                   &base+0x12c0 doubles (DAT_024f3fe0) passed to FUN_0042aa02);
                   _DAT_01dc3240 .. _DAT_01dc3280 (nine consecutive doubles at
                   8-byte stride, all written); DAT_0047a730 (double constant
                   0.0, read).
Calls:             FUN_0044c133 (0x44c133) — void(void); result taken from the
                   x87 stack (ST0). FUN_0042aa02 (0x42aa02) — receives
                   (&count_local, &DAT_024ea9e0, &DAT_024ef4e0, &DAT_024f3fe0);
                   may write back the count through the first pointer.
Caller:            none recorded in decompiled/index.json
                   (in_entry_call_graph: false).

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 modelling: float10 values are modelled as Python floats (binary64).
  Every FPU operation here is a plain load/convert/store (FLD + FSTP), so no
  80-bit intermediate rounding can occur; the only lossy step is
  double -> float32 store, modelled exactly with _f32(). FLD float loads are
  exact widenings to binary64 in both the hardware (f32 -> f80) and here.
- UNRESOLVED: the assembly (0x40b9d3-0x40b9db) computes a second difference
  (*param_6 - *param_3, both loaded with FLD/FSUB double ptr) and leaves it in
  ST0 at the CALL to FUN_0044c133, while the Ghidra pseudocode shows only
  *param_7 - *param_4 (immediately ffree'd) and no visible argument. The
  pseudocode and assembly disagree; per project rules the assembly is trusted
  and the second difference is computed below (it is dead after the call in
  this function either way — whether FUN_0044c133 consumes ST0 cannot be
  decided from this function alone).
- ffree / FSTP ST1 / FSTP ST2 / FLD ST1 sequences are translated as ordinary
  assignments with comments; where they have no observable effect they are
  noted as x87 register-stack bookkeeping.
- The two count copies [EBP-4] / [EBP-8] are named local_c / local_8 after the
  Ghidra pseudocode; the first-half loops count in a register copy (EAX),
  the zero test reads [EBP-4], the second half reloads [EBP-8] after the
  callee (Ghidra folds both into `local_c`).
- DAT_024ea9e0 and DAT_01dc32a0 are modelled as flat Python lists indexed in
  the native element units (double index 0x960 == byte offset 0x4b00,
  float index 0x65 == byte offset 0x194). UNRESOLVED: native extents unknown;
  sized generously here.
- param_8 (native float*) is modelled as a list plus an explicit integer
  offset (the native code advances the pointer).


Moved from the flat ``port_sync/FUN_0040b8dd.py`` to
``pansym/viscous/float_array_work_transform.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040b8dd.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.geometry.three_axis_point_rotation import FUN_0042aa02  # native 0x42aa02 (exported separately)
from pansym.native.crtmath import FUN_0044c133  # native 0x44c133 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32, modelling FSTP float ptr of a double."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


class _I32:
    """One signed 32-bit slot; models a dword-ptr global / caller int* storage."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One double slot; models an 8-byte global or caller double* storage."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# Globals at their native addresses.
# float array at 0x1dc32a0 (element i at native 0x1dc32a0 + 4*i).
closure_float_array = [0.0] * 0x4000   # @ 0x1dc32a0  (UNRESOLVED native extent)
# double array at 0x24ea9e0 (element i at native 0x24ea9e0 + 8*i); the regions
# at flat double-indices 0x960 (native 0x24ef4e0) and 0x12c0 (native
# 0x24f3fe0) are addressed through the same base pointer.
DAT_024ea9e0 = [0.0] * 0x4000   # @ 0x24ea9e0  (UNRESOLVED native extent)
DAT_0047a730 = 0.0              # @ 0x47a730   (double constant 0.0)

# Nine consecutive double globals (8-byte stride), all stored by this function.
_DAT_01dc3240 = _SF64(0x1DC3240)   # @ 0x1dc3240 (arena-backed: shared native cell)
_DAT_01dc3248 = _SF64(0x1DC3248)   # @ 0x1dc3248 (arena-backed: shared native cell)
_DAT_01dc3250 = _SF64(0x1DC3250)   # @ 0x1dc3250 (arena-backed: shared native cell)
_DAT_01dc3258 = _SF64(0x1DC3258)   # @ 0x1dc3258 (arena-backed: shared native cell)
_DAT_01dc3260 = _SF64(0x1DC3260)   # @ 0x1dc3260 (arena-backed: shared native cell)
_DAT_01dc3268 = _SF64(0x1DC3268)   # @ 0x1dc3268 (arena-backed: shared native cell)
_DAT_01dc3270 = _SF64(0x1DC3270)   # @ 0x1dc3270 (arena-backed: shared native cell)
_DAT_01dc3278 = _SF64(0x1DC3278)   # @ 0x1dc3278 (arena-backed: shared native cell)
_DAT_01dc3280 = _SF64(0x1DC3280)   # @ 0x1dc3280 (arena-backed: shared native cell)


def float_array_work_transform(param_1, param_2, param_3, param_4, param_5, param_6,
                 param_7, param_8) -> None:
    """Mirror of 0x40b8dd..0x40bb52.

    param_1: _I32 — native `int *param_1` (count source).
    param_2: _F64 — native `undefined8 *param_2` (asm: FLD double ptr).
    param_3: _F64 — native `undefined8 *param_3` (asm: FLD double ptr).
    param_4: _F64 — native `double *param_4`.
    param_5: unused by the native body (present in the stdcall frame only).
    param_6: _F64 — native `undefined4 param_6` per Ghidra, but the assembly
             loads it with FLD double ptr at 0x40b9d3.
    param_7: _F64 — native `double *param_7`.
    param_8: list of float32 — native `float *param_8` (indexed via p8 offset).
    """
    # 0x40b8e6-0x40b8f4: EAX = *param_1; [EBP-4] = EAX; [EBP-8] = EAX
    local_c = _i32(param_1.value)   # [EBP-4] copy
    local_8 = _i32(param_1.value)   # [EBP-8] copy

    # ---- first half: gather float arrays into the double work arrays ----
    # 0x40b8f7: TEST EAX,EAX; JLE 0x40b9c4
    if 0 < local_c:
        # 0x40b8ff-0x40b905: ESI = &closure_float_array; EDI = &DAT_024ea9e0
        iVar4 = local_c            # register copy of the count (EAX)
        pf6 = 0                    # ESI-chase float index (closure_float_array)
        pf5 = 0                    # ESI float index (closure_float_array)
        pd8 = 0                    # EDI-chase double index (DAT_024ea9e0)
        pd7 = 0                    # EDI double index (DAT_024ea9e0)
        p8 = 0                     # EDX offset into param_8
        skip_tail = False
        # 0x40b90b: CMP EAX,0x3; JLE 0x40b99d
        if 3 < local_c:
            # 0x40b916-0x40b993: unrolled-by-4 loop (do-while 3 < iVar4)
            while True:
                # 0x40b918: SUB EAX,0x4   (0x40b91d/0x40b927/0x40b936: pointer bumps)
                iVar4 = _i32(iVar4 - 4)
                pf6 = pf5 + 4
                # 0x40b916/0x40b920: FLD float [ESI]; FSTP double [EDI]
                DAT_024ea9e0[pd7] = float(closure_float_array[pf5])
                # 0x40b92a/0x40b930: FLD float [ESI+0x184] (float idx 0x65);
                #                    FSTP double [EDI+0x4b00] (double idx 0x960)
                DAT_024ea9e0[pd7 + 0x960] = float(closure_float_array[pf5 + 0x65])
                pd8 = pd7 + 4
                # 0x40b939/0x40b93c: FLD float [EDX-0x10]; FSTP double
                #                    [EDI+0x95e0] (double idx 0x12c0)
                DAT_024ea9e0[pd7 + 0x12c0] = float(param_8[p8])
                DAT_024ea9e0[pd7 + 1] = float(closure_float_array[pf5 + 1])
                DAT_024ea9e0[pd7 + 0x961] = float(closure_float_array[pf5 + 0x66])
                DAT_024ea9e0[pd7 + 0x12c1] = float(param_8[p8 + 1])
                DAT_024ea9e0[pd7 + 2] = float(closure_float_array[pf5 + 2])
                DAT_024ea9e0[pd7 + 0x962] = float(closure_float_array[pf5 + 0x67])
                DAT_024ea9e0[pd7 + 0x12c2] = float(param_8[p8 + 2])
                DAT_024ea9e0[pd7 + 3] = float(closure_float_array[pf5 + 3])
                DAT_024ea9e0[pd7 + 0x963] = float(closure_float_array[pf5 + 0x68])
                DAT_024ea9e0[pd7 + 0x12c3] = float(param_8[p8 + 3])
                p8 += 4
                pf5 = pf6
                pd7 = pd8
                # 0x40b993: JG 0x40b916
                if not (3 < iVar4):
                    break
            # 0x40b999-0x40b99b: TEST EAX,EAX; JLE 0x40b9c4
            if iVar4 < 1:
                skip_tail = True
        if not skip_tail:
            # 0x40b99d-0x40b9c2: scalar tail loop (do-while 0 < iVar4)
            while True:
                iVar4 = _i32(iVar4 - 1)
                DAT_024ea9e0[pd8] = float(closure_float_array[pf6])
                DAT_024ea9e0[pd8 + 0x960] = float(closure_float_array[pf6 + 0x65])
                DAT_024ea9e0[pd8 + 0x12c0] = float(param_8[p8])
                p8 += 1
                pf6 += 1
                pd8 += 1
                # 0x40b9c2: JG 0x40b99d
                if not (0 < iVar4):
                    break

    # ---- LAB_0040b9c4: x87 preamble and the nine global stores ----
    # 0x40b9c4/0x40b9cf/0x40b9d1: FLD double [param_7]; FSUB double [param_4];
    #                             FSTP ST2 (parked at ST2, never consumed)
    fVar9 = param_7.value - param_4.value   # dead: FFREE ST2 at 0x40b9db
    # UNRESOLVED: the next two instructions are missing from the Ghidra
    # pseudocode; per project rules the assembly is trusted.
    # 0x40b9d3/0x40b9d5/0x40b9d7: FLD double [param_6]; FSUB double [param_3];
    #                             FSTP ST1 (left in ST0 at the call below)
    diff_b = param_6.value - param_3.value  # noqa: F841 (x87 ST0 argument)
    # 0x40b9d9 FLD ST1 / 0x40b9db FFREE ST2: register-stack bookkeeping only
    # 0x40b9dd: CALL 0x44c133
    fVar10 = FUN_0044c133()   # result returned in ST0
    # 0x40b9e2: FSTP ST1 — register-stack bookkeeping only
    # 0x40b9ff (scheduled earlier)/0x40ba52: CMP [EBP-4],0x0; JZ 0x40bb48
    # 0x40b9e4-0x40ba4c: constant/param fills (FLD [0x47a730] == 0.0)
    _DAT_01dc3240.value = DAT_0047a730   # 0x40b9f0
    _DAT_01dc3248.value = DAT_0047a730   # 0x40ba03
    _DAT_01dc3250.value = DAT_0047a730   # 0x40ba0f
    _DAT_01dc3258.value = param_2.value  # 0x40ba15/0x40ba1a
    _DAT_01dc3260.value = param_3.value  # 0x40ba20/0x40ba22
    _DAT_01dc3268.value = param_4.value  # 0x40ba28/0x40ba2a
    # 0x40ba30-0x40ba34: FLD ST0; FCHS; FSTP [0x1dc3270]
    _DAT_01dc3270.value = -fVar10
    _DAT_01dc3278.value = DAT_0047a730   # 0x40ba3a/0x40ba40
    _DAT_01dc3280.value = DAT_0047a730   # 0x40ba46/0x40ba4c

    if local_c != 0:
        # 0x40ba58: FFREE ST0 — register-stack bookkeeping only
        # 0x40ba17/0x40ba6c-0x40ba70: PUSH &DAT_024f3fe0; PUSH &DAT_024ef4e0;
        #   PUSH &DAT_024ea9e0; PUSH EAX (== LEA EAX,[EBP-8]); CALL 0x42aa02
        # The callee receives the address of the [EBP-8] count local and may
        # store a new count through it (modeled with a _I32 box).
        local_box = _I32(local_8)
        FUN_0042aa02(local_box, DAT_024ea9e0,
                     DAT_024ea9e0,   # native &DAT_024ef4e0 == base + 0x960 doubles
                     DAT_024ea9e0)   # native &DAT_024f3fe0 == base + 0x12c0 doubles
        # 0x40ba75: MOV ESI, [EBP-8] — reload of the callee-updated count
        local_8 = _i32(local_box.value)

        # ---- second half: write the callee's doubles back to float array ----
        # 0x40ba78: TEST ESI,ESI; JLE 0x40bb48
        if 0 < local_8:
            # 0x40ba80/0x40ba86: EDI = &DAT_024ea9e0; EAX = &closure_float_array
            esi = local_8          # register copy of the count
            pf6 = 0                # EAX-chase float index (closure_float_array)
            pf5 = 0                # EAX float index (closure_float_array)
            pd8 = 0                # EDI-chase double index (DAT_024ea9e0)
            pd7 = 0                # EDI double index (DAT_024ea9e0)
            skip2 = False
            # 0x40ba8c: CMP ESI,0x3; JLE 0x40bb21
            if 3 < local_8:
                # 0x40ba95-0x40bb17: unrolled-by-4 loop (do-while 3 < esi)
                while True:
                    # 0x40ba97: SUB ESI,0x4 (0x40ba9a/0x40baae: pointer bumps)
                    esi = _i32(esi - 4)
                    pd8 = pd7 + 4
                    dVar2 = DAT_024ea9e0[pd7 + 0x960]
                    # 0x40ba95/0x40ba9d/0x40baac: double -> float32 round-trip
                    # via the [EBP-4] spill slot
                    closure_float_array[pf5] = _f32(DAT_024ea9e0[pd7])
                    pf6 = pf5 + 4
                    dVar3 = DAT_024ea9e0[pd7 + 1]
                    closure_float_array[pf5 + 0x65] = _f32(dVar2)
                    dVar2 = DAT_024ea9e0[pd7 + 0x961]
                    closure_float_array[pf5 + 1] = _f32(dVar3)
                    dVar3 = DAT_024ea9e0[pd7 + 2]
                    closure_float_array[pf5 + 0x66] = _f32(dVar2)
                    dVar2 = DAT_024ea9e0[pd7 + 0x962]
                    closure_float_array[pf5 + 2] = _f32(dVar3)
                    dVar3 = DAT_024ea9e0[pd7 + 3]
                    closure_float_array[pf5 + 0x67] = _f32(dVar2)
                    dVar2 = DAT_024ea9e0[pd7 + 0x963]
                    closure_float_array[pf5 + 3] = _f32(dVar3)
                    closure_float_array[pf5 + 0x68] = _f32(dVar2)
                    pf5 = pf6
                    pd7 = pd8
                    # 0x40bb17: JG 0x40ba95
                    if not (3 < esi):
                        break
                # 0x40bb1d-0x40bb1f: TEST ESI,ESI; JLE 0x40bb48
                if esi < 1:
                    skip2 = True
            if not skip2:
                # 0x40bb21-0x40bb46: scalar tail loop (do-while 0 < esi)
                while True:
                    esi = _i32(esi - 1)
                    dVar2 = DAT_024ea9e0[pd8 + 0x960]
                    closure_float_array[pf6] = _f32(DAT_024ea9e0[pd8])
                    closure_float_array[pf6 + 0x65] = _f32(dVar2)
                    pf6 += 1
                    pd8 += 1
                    # 0x40bb46: JG 0x40bb21
                    if not (0 < esi):
                        break

    # LAB_0040bb48: 0x40bb48 FFREE ST1 / 0x40bb4a FFREE ST0 — bookkeeping
    # 0x40bb4c-0x40bb52: POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x20
    return


# Native-name alias (registry keeps FUN_0040b8dd canonical for address lookups).
FUN_0040b8dd = float_array_work_transform
