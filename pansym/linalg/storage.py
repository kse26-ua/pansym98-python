"""storage (float_matrix_converter, FUN_0040bb55) — literal Python translation of Pansym98.exe code at 0x40bb55.

Native address range: 0x40bb55 .. 0x40be10 (exclusive end), 700 bytes,
35 basic blocks (Ghidra 12.2, body range 0x40bb55-0x40be10).
Native signature:  void FUN_0040bb55(int *param_1,int param_2,int *param_3,
                   int *param_4)   [stdcall, RET 0x10: callee cleans the
                   four 4-byte arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x44; PUSH EBX/ESI/EDI;
                   ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x10
Globals touched:   DAT_004b39b4 (float32 buffer @ 0x4b39b4 — 400-byte row
                   stride, written dword-wise and read as float32),
                   DAT_00d8cbfc (float32 source array @ 0xd8cbfc, case 3),
                   DAT_01cceffc (float32 source array @ 0x1cceffc, case 4),
                   DAT_024e47f0 (int32 element counter @ 0x24e47f0, case 3),
                   DAT_024e47f4 (int32 element counter @ 0x24e47f4, case 4),
                   DAT_004b3b44 / DAT_0047a844 (addresses only, passed in the
                   FUN_0044f4c0 argument block, never dereferenced here)
Calls:             FUN_0044f4c0 (0x44f4c0) — reached only on the default
                   path (*param_1 == 2 or not 3/4)
Caller:            none recorded in index.json (callers: [])

Translation notes:
- Dispatch (0x40bb5e-0x40bb7b): *param_1 == 3 -> case-3 fill; == 4 ->
  case-4 fill; == 2 or anything else -> default block (max(0) clamps and
  the FUN_0044f4c0 call). All three paths fall into the common float32 ->
  float64 copy tail at LAB_0040bd70.
- The fill loops copy dwords (bit patterns). Both source and destination
  are float32 arrays in the binary, so an element-wise float32 copy is
  bit-exact for all finite values and infinities; exotic NaN payloads
  could be quieted by the float32<->float64 Python round-trip
  (UNRESOLVED: only relevant if the binary ever copies NaN patterns here).
- The first source dword read is at source base + (counter + iVar7)*4 + 4,
  i.e. element index counter+iVar7+1: the load offsets start at +0x4
  (0x40bbdb/0x40bc07 and 0x40bc9b/0x40bcc9). Kept verbatim.
- x87 FLD float ptr / FSTP double ptr (0x40bdbb-0x40bdee): binary32 ->
  80-bit -> binary64 is lossless (every binary32 value is exactly
  representable in binary64), so Python float() of the stored float32
  value models the store exactly; no 80-bit rounding concern.
- Row strides: DAT_004b39b4 rows advance 400 bytes (100 float32);
  the double destination rows advance 800 bytes (100 float64) at
  param_2 + local_8 - 800.
- *param_3 (column count) is read once per phase into a local; the row
  count *param_4 is re-read at the start of the common tail (0x40bd76).


Moved from the flat ``port_sync/FUN_0040bb55.py`` to
``pansym/linalg/storage.py`` (deep-refactor step 26,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040bb55.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.runtime.forrtl.data_transfer_mode_entry import FUN_0044f4c0  # native 0x44f4c0 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32, modelling an x87 float32 cell."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


class _I32:
    """One int32 slot; models a dword global or stack local."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _Ptr32:
    """Pointer to one int32 slot; models the native `int *` arguments."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)


class _Ptr:
    """Pointer to a slot; models LEA of a global or stack local."""
    __slots__ = ("slot",)

    def __init__(self, slot):
        self.slot = slot


class _F32Arr:
    """Sparse float32 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(idx, 0.0)

    def set(self, idx, v):
        self.cells[idx] = _f32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the caller's param_2 base address.

    Destination of the common float32 -> float64 copy tail.
    """

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(idx, 0.0)

    def set(self, idx, v):
        self.cells[idx] = float(v)


# Globals at their native addresses.
singles_scratch = _SF32Arr(0x4B39B4)   # @ 0x4b39b4  float32 buffer (100/row) (arena-backed: shared native array)
DAT_00d8cbfc = _SF32Arr(0xD8CBFC)   # @ 0xd8cbfc  float32 source (case 3) (arena-backed: shared native array)
DAT_01cceffc = _SF32Arr(0x1CCEFFC)   # @ 0x1cceffc float32 source (case 4) (arena-backed: shared native array)
element_counter_3 = _SI32(0x24E47F0)                    # @ 0x24e47f0 element counter (case 3) (arena-backed: shared native cell)
element_counter_4 = _SI32(0x24E47F4)                    # @ 0x24e47f4 element counter (case 4) (arena-backed: shared native cell)
DAT_004b3b44 = 0x4B3B44                  # @ 0x4b3b44  data pointer (arg block; native &cell)
DAT_0047a844 = 0x47A844                  # @ 0x47a844  format-cursor cell address (arg block; native &cell)


def float_matrix_converter(param_1, param_2, param_3, param_4) -> None:
    """Mirror of 0x40bb55..0x40be0e.

    param_1: _Ptr32 — native `int *param_1` (operation selector: 2/3/4).
    param_2: _F64Arr — caller-owned double array; native `int param_2` is
             its base address (index 0 of the array).
    param_3: _Ptr32 — native `int *param_3` (column count).
    param_4: _Ptr32 — native `int *param_4` (row count).
    """
    # Interop: some callers pass arena-backed cells, bare ints (native
    # &stack-cell snapshots) or _Ptr-style LEA wrappers; normalise to
    # .value cells exactly like FUN_0040f36c's matrix_type_converter.
    def _as_cell(p):
        if hasattr(p, "value"):
            return p
        if isinstance(p, int):
            return _I32(p)
        slot = getattr(p, "slot", None)
        if hasattr(slot, "value"):
            return slot
        if isinstance(slot, int):
            from pansym.native.arena import image_arena
            a = image_arena()
            v = 0
            for k in range(4):
                v |= (a.get((slot + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _I32(v - 0x100000000 if v & 0x80000000 else v)
        return p

    param_1 = _as_cell(param_1)
    param_3 = _as_cell(param_3)
    param_4 = _as_cell(param_4)
    # env-gated iteration-26 call trace (inert without env)
    from pansym import trace as _trace
    _bb_log = _trace.path("PANSYM_TRACE_BB55")
    if _bb_log:
        _p2 = getattr(param_2, "_base", None)
        if _p2 is None:
            _p2 = getattr(param_2, "name", repr(param_2)[:40])
        with open(_bb_log, "a") as _bf:
            _bf.write("call sel=%r p2=%r cols=%r rows=%r c3=%r c4=%r\n" % (
                param_1.value, _p2, param_3.value, param_4.value,
                element_counter_3.value, element_counter_4.value))
    # 0x40bb5e-0x40bb7b: dispatch on *param_1 (EDX == 2 -> default;
    #                   == 3 -> 0x40bc3d; == 4 -> fallthrough case 4;
    #                   otherwise -> default)
    if param_1.value != 2:
        if param_1.value == 3:
            # ---- case 3: append rows from DAT_00d8cbfc (0x40bc3d+) ----
            # 0x40bc40/0x40bc45/0x40bc48/0x40bc4a: iVar7 = 0; iVar11 = *param_4
            iVar7 = 0
            iVar11 = param_4.value
            # 0x40bc4c-0x40bc4e: if (iVar11 <= 0) skip the row loop
            if 0 < iVar11:
                # 0x40bc56-0x40bc68: local_c = 400; iVar3 = *param_3;
                #                   flag = (iVar3 <= 3)
                iVar3 = param_3.value
                local_c = 400
                while True:  # row loop head at 0x40bc6b
                    # 0x40bc6b/0x40bc6e: iVar12 = iVar3; rowoff = local_c
                    iVar12 = iVar3
                    rowoff = local_c
                    # 0x40bc71-0x40bc73: if (iVar12 <= 0) next row
                    if 0 < iVar12:
                        # 0x40bc75-0x40bc93: src base element =
                        #   element_counter_3 + iVar7  (address 0xd8cbfc + 4*base)
                        src = _i32(element_counter_3.value + iVar7)
                        dst = _i32(rowoff // 4)   # element index into
                                                  # singles_scratch
                        # 0x40bc8f-0x40bc99: if (flag != 0) scalar loop only
                        if not (iVar3 <= 3):
                            # 0x40bc9b-0x40bcc3: unrolled 4-dword copy
                            while True:
                                # 0x40bc9b-0x40bcb7: four dword copies
                                # (source offsets +4,+8,+0xc,+0x10)
                                singles_scratch.set(dst, DAT_00d8cbfc.get(src + 1))
                                singles_scratch.set(dst + 1, DAT_00d8cbfc.get(src + 2))
                                singles_scratch.set(dst + 2, DAT_00d8cbfc.get(src + 3))
                                singles_scratch.set(dst + 3, DAT_00d8cbfc.get(src + 4))
                                # 0x40bc9e/0x40bcb2/0x40bcba/0x40bcbd:
                                iVar7 = _i32(iVar7 + 4)
                                src = _i32(src + 4)
                                dst = _i32(dst + 4)
                                iVar12 = _i32(iVar12 - 4)
                                # 0x40bcc0-0x40bcc3: loop while 3 < iVar12
                                if not (3 < iVar12):
                                    break
                            # 0x40bcc5-0x40bcc7: if (iVar12 <= 0) next row
                            if iVar12 <= 0:
                                pass  # fall to row end below
                            else:
                                # 0x40bcc9-0x40bcda: scalar remainder loop
                                while True:
                                    singles_scratch.set(dst, DAT_00d8cbfc.get(src + 1))
                                    iVar7 = _i32(iVar7 + 1)
                                    src = _i32(src + 1)
                                    dst = _i32(dst + 1)
                                    iVar12 = _i32(iVar12 - 1)
                                    if not (0 < iVar12):
                                        break
                        else:
                            # 0x40bcc9-0x40bcda: scalar loop (flag set)
                            while True:
                                singles_scratch.set(dst, DAT_00d8cbfc.get(src + 1))
                                iVar7 = _i32(iVar7 + 1)
                                src = _i32(src + 1)
                                dst = _i32(dst + 1)
                                iVar12 = _i32(iVar12 - 1)
                                if not (0 < iVar12):
                                    break
                    # LAB_0040bcdc (row end): 0x40bcdc-0x40bceb
                    local_c = _i32(local_c + 400)
                    iVar11 = _i32(iVar11 - 1)
                    if not (0 < iVar11):
                        break
            # 0x40bcf1-0x40bcf7: element_counter_3 += iVar7
            element_counter_3.value = _i32(iVar7 + element_counter_3.value)
            # 0x40bcfd: JMP 0x0040bd70 (common tail below)

        elif param_1.value == 4:
            # ---- case 4: append rows from DAT_01cceffc (0x40bb81+) ----
            # 0x40bb81-0x40bb83: iVar11 = *param_4; iVar7 = 0
            iVar11 = param_4.value
            iVar7 = 0
            # 0x40bb88-0x40bb8a: if (iVar11 <= 0) skip the row loop
            if 0 < iVar11:
                # 0x40bb90-0x40bba8: local_c = 400; iVar3 = *param_3;
                #                    flag = (iVar3 <= 3)
                iVar3 = param_3.value
                local_c = 400
                while True:  # row loop head at 0x40bbab
                    # 0x40bbab/0x40bbae: iVar12 = iVar3; rowoff = local_c
                    iVar12 = iVar3
                    rowoff = local_c
                    # 0x40bbb1-0x40bbb3: if (iVar12 <= 0) next row
                    if 0 < iVar12:
                        # 0x40bbb5-0x40bbd3: src base element =
                        #   element_counter_4 + iVar7  (address 0x1cceffc + 4*base)
                        src = _i32(element_counter_4.value + iVar7)
                        dst = _i32(rowoff // 4)   # element index into
                                                  # singles_scratch
                        # 0x40bbcf-0x40bbd9: if (flag != 0) scalar loop only
                        if not (iVar3 <= 3):
                            # 0x40bbdb-0x40bc01: unrolled 4-dword copy
                            while True:
                                singles_scratch.set(dst, DAT_01cceffc.get(src + 1))
                                singles_scratch.set(dst + 1, DAT_01cceffc.get(src + 2))
                                singles_scratch.set(dst + 2, DAT_01cceffc.get(src + 3))
                                singles_scratch.set(dst + 3, DAT_01cceffc.get(src + 4))
                                iVar7 = _i32(iVar7 + 4)
                                src = _i32(src + 4)
                                dst = _i32(dst + 4)
                                iVar12 = _i32(iVar12 - 4)
                                # 0x40bbfe-0x40bc01: loop while 3 < iVar12
                                if not (3 < iVar12):
                                    break
                            # 0x40bc03-0x40bc05: if (iVar12 <= 0) next row
                            if iVar12 <= 0:
                                pass  # fall to row end below
                            else:
                                # 0x40bc07-0x40bc16: scalar remainder loop
                                while True:
                                    singles_scratch.set(dst, DAT_01cceffc.get(src + 1))
                                    iVar7 = _i32(iVar7 + 1)
                                    src = _i32(src + 1)
                                    dst = _i32(dst + 1)
                                    iVar12 = _i32(iVar12 - 1)
                                    if not (0 < iVar12):
                                        break
                        else:
                            # 0x40bc07-0x40bc16: scalar loop (flag set)
                            while True:
                                singles_scratch.set(dst, DAT_01cceffc.get(src + 1))
                                iVar7 = _i32(iVar7 + 1)
                                src = _i32(src + 1)
                                dst = _i32(dst + 1)
                                iVar12 = _i32(iVar12 - 1)
                                if not (0 < iVar12):
                                    break
                    # LAB_0040bc18 (row end): 0x40bc18-0x40bc26
                    local_c = _i32(local_c + 400)
                    iVar11 = _i32(iVar11 - 1)
                    if not (0 < iVar11):
                        break
            # 0x40bc2c-0x40bc32: element_counter_4 += iVar7
            element_counter_4.value = _i32(iVar7 + element_counter_4.value)
            # 0x40bc38: JMP 0x0040bd70 (common tail below)

        else:
            # ---- default path (0x40bcff) ----
            float_matrix_converter_default(param_3, param_4)

    else:
        # ---- default path for *param_1 == 2 (0x40bb69 -> 0x40bcff) ----
        float_matrix_converter_default(param_3, param_4)

    # ---- LAB_0040bd70: common float32 -> float64 copy tail ----
    # 0x40bd70-0x40bd7a: iVar11 = *param_4; if (iVar11 <= 0) return
    iVar11 = param_4.value
    if 0 < iVar11:
        # 0x40bd82-0x40bd99: iVar7 = *param_3 (read once); iVar3 = 400;
        #                    local_8 = 800; flag = (iVar7 <= 3)
        iVar7 = param_3.value
        iVar3 = 400
        local_8 = 800
        while True:  # row loop head at 0x40bd9c
            # 0x40bd9c-0x40bda4: iVar12 = iVar7; rowstride = local_8
            iVar12 = iVar7
            rowstride = local_8
            # 0x40bda2-0x40bda4: if (iVar12 <= 0) next row
            if 0 < iVar12:
                # 0x40bda6-0x40bdaf: dest double element index =
                #   (rowstride + param_2_base - 800) / 8;
                #   src float element index = iVar3 / 4 into singles_scratch
                dst = _i32((rowstride - 800) // 8)   # param_2 is index 0
                src = _i32(iVar3 // 4)
                # 0x40bdb5-0x40bdb9: if (flag != 0) scalar loop only
                if not (iVar7 <= 3):
                    # 0x40bdbb-0x40bddd: unrolled 4-element float->double copy
                    while True:
                        # FLD float / FSTP double x4 (exact binary32->64)
                        param_2.set(dst, singles_scratch.get(src))
                        param_2.set(dst + 1, singles_scratch.get(src + 1))
                        param_2.set(dst + 2, singles_scratch.get(src + 2))
                        param_2.set(dst + 3, singles_scratch.get(src + 3))
                        iVar12 = _i32(iVar12 - 4)
                        src = _i32(src + 4)
                        dst = _i32(dst + 4)
                        # 0x40bdc5-0x40bddd: loop while 3 < iVar12
                        if not (3 < iVar12):
                            break
                    # 0x40bddf-0x40bde1: if (iVar12 <= 0) next row
                    if iVar12 <= 0:
                        pass  # fall to row end below
                    else:
                        # 0x40bde3-0x40bdf0: scalar remainder loop
                        while True:
                            param_2.set(dst, singles_scratch.get(src))
                            iVar12 = _i32(iVar12 - 1)
                            src = _i32(src + 1)
                            dst = _i32(dst + 1)
                            if not (0 < iVar12):
                                break
                else:
                    # 0x40bde3-0x40bdf0: scalar loop (flag set)
                    while True:
                        param_2.set(dst, singles_scratch.get(src))
                        iVar12 = _i32(iVar12 - 1)
                        src = _i32(src + 1)
                        dst = _i32(dst + 1)
                        if not (0 < iVar12):
                            break
            # LAB_0040bdf2 (row end): 0x40bdf2-0x40be06
            local_8 = _i32(local_8 + 800)
            iVar3 = _i32(iVar3 + 400)
            iVar11 = _i32(iVar11 - 1)
            if not (0 < iVar11):
                break

    # 0x40be08-0x40be0e: epilogue; RET 0x10
    return


def float_matrix_converter_default(param_3, param_4):
    """Default block at 0x40bcff-0x40bd6d (reached for *param_1 == 2 or
    any value other than 3/4). Clamps the counts at 0, fills the argument
    block and calls FUN_0044f4c0. Falls through to the common tail in the
    native code (handled by the caller of this helper)."""
    from pansym import trace as _trace_mod
    _trace = _trace_mod.path("PANSYM_TRACE_RSEQ")
    if _trace:
        with open(_trace, "a") as _f:
            _f.write("bb55_default entry cols=%r rows=%r\n"
                     % (param_3.value, param_4.value))
    # 0x40bcff-0x40bd0e: EBX = *param_3; if (EBX < 0) EBX = 0
    ebx = param_3.value
    if ebx < 0:
        ebx = 0
    # 0x40bd10-0x40bd19: EDI = *param_4; if (EDI < 0) EDI = 0
    edi = param_4.value
    if edi < 0:
        edi = 0

    # 0x40bd1b-0x40bd4e: fill the argument block (stack EBP-0x40 .. EBP-0x20)
    # in store order: -0x40, -0x3c, -0x38, -0x34, -0x20, -0x28, -0x30, -0x2c,
    # -0x24 (Ghidra names: local_44, local_40, local_3c, local_38, local_24[0],
    # local_2c, local_34, local_30, local_28)
    local_44 = _I32(2)              # @ EBP-0x40  (0x40bd1d)
    local_40 = _Ptr(DAT_004b3b44)   # @ EBP-0x3c  (0x40bd24)
    local_3c = _I32(1)              # @ EBP-0x38  (0x40bd27)
    local_38 = _I32(ebx)            # @ EBP-0x34  (0x40bd2e)
    local_24 = [0] * 6              # @ EBP-0x20  (0x40bd31, control block)
    local_2c = _I32(edi)            # @ EBP-0x28  (0x40bd34)
    local_34 = _I32(4)              # @ EBP-0x30  (0x40bd37)
    local_30 = _I32(1)              # @ EBP-0x2c  (0x40bd41)
    local_28 = _I32(400)            # @ EBP-0x24  (0x40bd4e)

    # 0x40bd55-0x40bd6d: FUN_0044f4c0(local_24, 2, 0x784ff00,
    #                                 &DAT_0047a844, &local_44)
    # The iolist descriptor block the native code leaves on the stack at
    # EBP-0x40 .. EBP-0x18, contiguous with the 6-dword control block at
    # EBP-0x20; staged as one stream by the descriptor bridge (see
    # FUN_0040f36c for the layout notes).
    desc_block = [2, DAT_004b3b44, 1, local_38.value, 4, 1,
                  local_2c.value, 400] + list(local_24)
    FUN_0044f4c0(local_24, 2, 0x784FF00, _Ptr(DAT_0047a844),
                 _Ptr(desc_block))


# Native-name alias (registry keeps FUN_0040bb55 canonical for address lookups).
FUN_0040bb55 = float_matrix_converter
