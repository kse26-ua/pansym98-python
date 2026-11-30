"""narrow (matrix_type_converter, FUN_0040f36c) — literal Python translation of Pansym98.exe code at 0x40f36c.

Native address range: 0x40f36c .. 0x40f664 (exclusive end), 760 bytes,
36 basic blocks (Ghidra 12.2, body range 0x40f36c-0x40f664).
Native signature:  void FUN_0040f36c(int *param_1,int param_2,int *param_3,
                   int *param_4)   [stdcall, RET 0x10: callee cleans the
                   four 4-byte arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x44; PUSH EBX/ESI/EDI;
                   ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x10
Globals touched:   DAT_005e8a08 (float32 buffer @ 0x5e8a08 — 400-byte row
                   stride, destination of the float64 -> float32 copy),
                   DAT_005e8b98 (address-only @ 0x5e8b98, passed in the
                   FUN_00450ae0 argument block, never dereferenced here),
                   DAT_0047a844 (address-only @ 0x47a844, passed in the
                   FUN_00450ae0 argument block, never dereferenced here),
                   DAT_00d8cbfc (float32 dest array @ 0xd8cbfc, case 3),
                   DAT_01cceffc (float32 dest array @ 0x1cceffc, case 4),
                   DAT_024e47f0 (int32 element counter @ 0x24e47f0, case 3),
                   DAT_024e47f4 (int32 element counter @ 0x24e47f4, case 4)
Calls:             FUN_00450ae0 (0x450ae0) — reached only on the default
                   path (*param_1 == 2 or not 3/4); cdecl call site
                   (SUB ESP,0x4 alignment + 5 pushes, ADD ESP,0x18 cleanup)
Caller:            0x00406af4 (per bulk-export header)

Translation notes:
- Phase 1 (0x40f39b-0x40f443): copies *param_4 rows x *param_3 columns of
  float64 (source base = param_2, index 0) into DAT_005e8a08 as float32.
  Destination rows advance 400 bytes (100 float32); source rows advance
  800 bytes (100 float64). The first destination row starts at
  0x5e8a08 + 400 (element index 100 of the array model).
- Conversion: FLD double ptr (binary64 -> 80-bit, exact) then
  FSTP float ptr (80-bit -> binary32, round-to-nearest-even). Python
  _f32(value) reproduces the binary32 rounding exactly for all inputs
  (including subnormals); no residual 80-bit concern.
- Dispatch (0x40f443+): *param_1 == 2 -> default; == 3 -> case-3 append to
  DAT_00d8cbfc (counter DAT_024e47f0); == 4 -> case-4 append to
  DAT_01cceffc (counter DAT_024e47f4); anything else -> default.
  Case 3 and case 4 return immediately after updating their counter;
  the default path falls through to the FUN_00450ae0 call.
- Case 3/4 loops copy dwords (bit patterns) from DAT_005e8a08 into the
  destination arrays; the first source dword read per row is at
  source base + 400 (0x40f4be/0x40f4f3 region: LEA EDX,[EDX+0x5e8a08]
  with EDX starting at 0x190) and the first dest write is at +0x4
  (0x40f4c5-0x40f4f3), i.e. element indices start at 100+1 in both
  arrays — kept verbatim. Counters are added the same way as in
  FUN_0040bb55 (iVar11 accumulates per-element increments).
- Default path clamps *param_3 / *param_4 at 0 and fills the same
  argument-block layout as FUN_0040bb55's default block, but calls
  FUN_00450ae0 instead of FUN_0044f4c0.


Moved from the flat ``port_sync/FUN_0040f36c.py`` to
``pansym/influence/narrow.py`` (deep-refactor step 26,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040f36c.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.runtime.forrtl.wseq_transfer_entry import FUN_00450ae0 as wseq_transfer_entry  # native 0x450ae0 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f32(x):
    """Round a Python float to binary32, modelling an x87 FSTP float cell."""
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

    Source of the float64 -> float32 copy in phase 1.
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
f32_frame_buffer = _SF32Arr(0x5E8A08)   # @ 0x5e8a08  float32 buffer (100/row) (arena-backed: shared native array)
f32_case3_buffer = _SF32Arr(0xD8CBFC)   # @ 0xd8cbfc  float32 dest (case 3) (arena-backed: shared native array)
f32_case4_buffer = _SF32Arr(0x1CCEFFC)   # @ 0x1cceffc float32 dest (case 4) (arena-backed: shared native array)
element_counter_3 = _SI32(0x24E47F0)                    # @ 0x24e47f0 element counter (case 3) (arena-backed: shared native cell)
element_counter_4 = _SI32(0x24E47F4)                    # @ 0x24e47f4 element counter (case 4) (arena-backed: shared native cell)
DAT_005e8b98 = 0x5E8B98                   # @ 0x5e8b98  data pointer (arg block; native &cell)
DAT_0047a844 = 0x47A844                  # @ 0x47a844  format-cursor cell address (arg block; native &cell)


def matrix_type_converter(param_1, param_2, param_3, param_4) -> None:
    """Mirror of 0x40f36c..0x40f661.

    param_1: _Ptr32 — native `int *param_1` (operation selector: 2/3/4).
    param_2: _F64Arr — caller-owned double array; native `int param_2` is
             its base address (index 0 of the array).
    param_3: _Ptr32 — native `int *param_3` (column count).
    param_4: _Ptr32 — native `int *param_4` (row count).
    """
    # Interop: some callers pass their own module-local `_Ptr(slot)` LEA
    # wrappers or raw address tokens instead of _Ptr32.  Normalise here:
    # a wrapper exposes .slot (a cell, an array, or an int native address).
    def _norm_cell(p):
        if hasattr(p, "value"):
            # VERIFY iteration-14 fix: an int-slot pointer wrapper (LEA of a
            # native global such as &DAT_0047a5d4) must resolve THROUGH the
            # arena — its .value property returns the raw ADDRESS, so the
            # old order short-circuited here and the selector compared
            # 0x47a5d4/0x47a700/0x47a864 (addresses) against 2/3/4, sending
            # every call down the default path and leaving the 0xd8cbfc /
            # 0x1cceffc streams empty (native fills them via the case-3/4
            # appends; verified frida 2026-11-22).  Address tokens therefore
            # take precedence over the .value fast path.
            slot0 = getattr(p, "slot", None)
            if not isinstance(slot0, int):
                return p
        slot = getattr(p, "slot", None)
        if hasattr(slot, "value"):
            return slot                      # LEA of a caller-local cell
        if isinstance(slot, int):
            # address token: *p reads the shared image arena at that VA
            # (e.g. the operation-selector dword at 0x47a864/0x47a5d4).
            from pansym.native.arena import image_arena
            a = image_arena()
            off = slot & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _Ptr32(_i32(v))
        return p

    def _norm_arr(p):
        if hasattr(p, "get"):
            return p
        slot = getattr(p, "slot", None)
        if hasattr(slot, "get"):
            return slot
        return p

    param_1 = _norm_cell(param_1)
    param_2 = _norm_arr(param_2)
    param_3 = _norm_cell(param_3)
    param_4 = _norm_cell(param_4)
    from pansym import trace as _trace
    _f36c_trace = _trace.path("PANSYM_TRACE_F36C")
    if _f36c_trace:
        with open(_f36c_trace, "a") as _f:
            _f.write("f36c sel=%r p3=%r p4=%r c3=%r c4=%r\n"
                     % (param_1.value, param_3.value, param_4.value,
                        element_counter_3.value, element_counter_4.value))
    # cycle-23 evidence hook (env-gated, inert by default): full f64 source
    # rows of the case-4 narrowing calls, for the native f64tab.log diff.
    _f36c_tab = _trace.path("PANSYM_TRACE_F36C_TAB")
    if _f36c_tab and param_1.value == 4:
        import json as _json
        _rows = []
        for _r in range(max(0, param_4.value)):
            _rows.append([param_2.get(_r * 100 + _c)
                          for _c in range(max(0, param_3.value))])
        with open(_f36c_tab, "a") as _f:
            _f.write(_json.dumps({"sel": param_1.value,
                                  "p3": param_3.value,
                                  "p4": param_4.value,
                                  "c4": element_counter_4.value,
                                  "rows": _rows}) + "\n")
    # 0x40f377-0x40f3a1: local_c = *param_4; local_10 = (local_c < 1)
    local_c = param_4.value
    local_10 = 1 if local_c < 1 else 0
    # 0x40f397-0x40f3a1: if (local_10 != 0) skip the copy phase
    if local_10 == 0:
        # ---- phase 1: float64 -> float32 copy into f32_frame_buffer ----
        # 0x40f3a6-0x40f3b1: local_8 = 400; iVar6 = 800; local_14 = *param_3;
        #                    local_18 = (local_14 <= 3)
        local_8 = 400
        iVar6 = 800
        local_14 = param_3.value
        local_18 = 1 if local_14 <= 3 else 0
        iVar11 = local_c
        while True:  # row loop head at 0x40f3b1
            # 0x40f3b1-0x40f3b3: if (local_14 <= 0) next row
            if 0 < local_14:
                # 0x40f3b5-0x40f3c2: dst float base elem = (local_8)/4 into
                #   f32_frame_buffer; src double elem = (iVar6 - 800)/8 into
                #   param_2 (i.e. row * 100)
                pfVar3 = _i32(local_8 // 4)          # element index into f32_frame_buffer
                pdVar9 = _i32((iVar6 - 800) // 8)    # element index into param_2
                # VERIFY iteration-24 FIX: the scalar remainder loops continue
                # with the ADVANCED pdVar9/pfVar3 (native 0x40f413 reuses the
                # same EAX/EBX the unrolled loop advanced); the earlier
                # separate pfVar4/pdVar10 row-start snapshots stranded the
                # last (local_14 % 4) columns unwritten (frame cols 56,57 =
                # 0 for local_14 == 58) and re-wrote columns 0,1.
                pfVar4 = pfVar3
                pdVar10 = pdVar9
                iVar7 = local_14
                # 0x40f3c4-0x40f3c6: if (local_18 != 0) scalar loop only
                if local_18 == 0:
                    # 0x40f3d3-0x40f411: unrolled 4-element float64->float32 copy
                    while True:
                        # FLD double / FSTP float x4; binary64->80-bit exact,
                        # 80-bit->binary32 round-to-nearest-even == _f32
                        iVar7 = _i32(iVar7 - 4)
                        dVar1 = param_2.get(pdVar9 + 1)
                        f32_frame_buffer.set(pfVar3, param_2.get(pdVar9))
                        dVar2 = param_2.get(pdVar9 + 2)
                        f32_frame_buffer.set(pfVar3 + 1, dVar1)
                        local_1c = param_2.get(pdVar9 + 3)
                        f32_frame_buffer.set(pfVar3 + 2, dVar2)
                        f32_frame_buffer.set(pfVar3 + 3, local_1c)
                        pfVar3 = _i32(pfVar3 + 4)
                        pdVar9 = _i32(pdVar9 + 4)
                        # 0x40f40e-0x40f411: loop while 3 < iVar7
                        if not (3 < iVar7):
                            break
                    # 0x40f413-0x40f415: if (iVar7 < 1) next row
                    if iVar7 < 1:
                        pass  # fall to row end below (goto LAB_0040f428)
                    else:
                        # 0x40f413-0x40f421: scalar remainder loop (continues
                        # at the ADVANCED pdVar9/pfVar3 — native reuses EAX/EBX)
                        while True:
                            local_1c = param_2.get(pdVar9)
                            iVar7 = _i32(iVar7 - 1)
                            f32_frame_buffer.set(pfVar3, local_1c)
                            pfVar3 = _i32(pfVar3 + 1)
                            pdVar9 = _i32(pdVar9 + 1)
                            if not (0 < iVar7):
                                break
                else:
                    # 0x40f413-0x40f421: scalar loop (flag set)
                    while True:
                        local_1c = param_2.get(pdVar10)
                        iVar7 = _i32(iVar7 - 1)
                        f32_frame_buffer.set(pfVar4, local_1c)
                        pfVar4 = _i32(pfVar4 + 1)
                        pdVar10 = _i32(pdVar10 + 1)
                        if not (0 < iVar7):
                            break
            # LAB_0040f428 (row end): 0x40f428-0x40f43e
            local_8 = _i32(local_8 + 400)
            iVar6 = _i32(iVar6 + 800)
            iVar11 = _i32(iVar11 - 1)
            if not (0 < iVar11):
                break

    # ---- dispatch on *param_1 (0x40f443+) ----
    if param_1.value != 2:
        if param_1.value == 3:
            # ---- case 3: append rows to f32_case3_buffer (0x40f52c+) ----
            iVar11 = 0
            # 0x40f52c-0x40f531: if (local_10 != 0) skip the row loop
            if local_10 == 0:
                iVar6 = param_3.value
                local_10 = 400
                _app_log = _trace.path("PANSYM_TRACE_F36C_APPEND")
                while True:  # row loop head at 0x40f558
                    if 0 < iVar6:
                        # 0x40f558-0x40f576: src elem = local_10/4 into
                        #   f32_frame_buffer; dst elem = element_counter_3 + iVar11
                        #   into f32_case3_buffer (first write at +0x4)
                        puVar8 = _i32(local_10 // 4)
                        puVar5 = _i32(element_counter_3.value + iVar11)
                        if _app_log:
                            with open(_app_log, "a") as _af:
                                _af.write("row c0=%r i6=%r pu5=%r pu8=%r\n"
                                          % (element_counter_3.value, iVar6,
                                             puVar5, puVar8))
                                if element_counter_3.value == 0 and puVar5 == 0:
                                    _af.write("frame100-159=%r\n" % (
                                        [f32_frame_buffer.get(100 + t)
                                         for t in range(60)],))
                        iVar7 = iVar6
                        if 3 < iVar6:
                            # 0x40f588-0x40f5b5: unrolled 4-dword copy
                            while True:
                                iVar11 = _i32(iVar11 + 4)
                                f32_case3_buffer.set(puVar5 + 1, f32_frame_buffer.get(puVar8))
                                f32_case3_buffer.set(puVar5 + 2, f32_frame_buffer.get(puVar8 + 1))
                                f32_case3_buffer.set(puVar5 + 3, f32_frame_buffer.get(puVar8 + 2))
                                f32_case3_buffer.set(puVar5 + 4, f32_frame_buffer.get(puVar8 + 3))
                                puVar5 = _i32(puVar5 + 4)
                                puVar8 = _i32(puVar8 + 4)
                                iVar7 = _i32(iVar7 - 4)
                                if not (3 < iVar7):
                                    break
                            if iVar7 < 1:
                                pass  # fall to row end below (goto LAB_0040f5c9)
                            else:
                                # 0x40f5b8-0x40f5c7: scalar remainder loop
                                while True:
                                    iVar11 = _i32(iVar11 + 1)
                                    f32_case3_buffer.set(puVar5 + 1, f32_frame_buffer.get(puVar8))
                                    puVar5 = _i32(puVar5 + 1)
                                    puVar8 = _i32(puVar8 + 1)
                                    iVar7 = _i32(iVar7 - 1)
                                    if not (0 < iVar7):
                                        break
                        else:
                            # 0x40f5b8-0x40f5c7: scalar loop
                            while True:
                                iVar11 = _i32(iVar11 + 1)
                                f32_case3_buffer.set(puVar5 + 1, f32_frame_buffer.get(puVar8))
                                puVar5 = _i32(puVar5 + 1)
                                puVar8 = _i32(puVar8 + 1)
                                iVar7 = _i32(iVar7 - 1)
                                if not (0 < iVar7):
                                    break
                    # LAB_0040f5c9 (row end): 0x40f5c9-0x40f5d9
                    local_10 = _i32(local_10 + 400)
                    local_c = _i32(local_c - 1)
                    if not (0 < local_c):
                        break
            # 0x40f5de-0x40f5e4: element_counter_3 += iVar11
            element_counter_3.value = _i32(iVar11 + element_counter_3.value)
            # 0x40f5e9: JMP 0x0040f65b (epilogue)
            return

        if param_1.value == 4:
            # ---- case 4: append rows to f32_case4_buffer (0x40f495+) ----
            iVar11 = 0
            # 0x40f495-0x40f49a: if (local_10 != 0) skip the row loop
            # (native re-tests [EBP-0xc]; local_10 here is the *param_4<1 flag)
            if local_c >= 1:  # local_10 == 0  (same predicate)
                iVar6 = param_3.value
                local_14 = 400
                while True:  # row loop head at 0x40f4c5
                    if 0 < iVar6:
                        # 0x40f4c5-0x40f4e3: src elem = local_14/4 into
                        #   f32_frame_buffer; dst elem = element_counter_4 + iVar11
                        #   into f32_case4_buffer (first write at +0x4)
                        puVar8 = _i32(local_14 // 4)
                        puVar5 = _i32(element_counter_4.value + iVar11)
                        iVar7 = iVar6
                        if 3 < iVar6:
                            # 0x40f4c5-0x40f4f3: unrolled 4-dword copy
                            while True:
                                iVar11 = _i32(iVar11 + 4)
                                f32_case4_buffer.set(puVar5 + 1, f32_frame_buffer.get(puVar8))
                                f32_case4_buffer.set(puVar5 + 2, f32_frame_buffer.get(puVar8 + 1))
                                f32_case4_buffer.set(puVar5 + 3, f32_frame_buffer.get(puVar8 + 2))
                                f32_case4_buffer.set(puVar5 + 4, f32_frame_buffer.get(puVar8 + 3))
                                puVar5 = _i32(puVar5 + 4)
                                puVar8 = _i32(puVar8 + 4)
                                iVar7 = _i32(iVar7 - 4)
                                if not (3 < iVar7):
                                    break
                            if iVar7 < 1:
                                pass  # fall to row end below (goto LAB_0040f506)
                            else:
                                # 0x40f4f3-0x40f502: scalar remainder loop
                                while True:
                                    iVar11 = _i32(iVar11 + 1)
                                    f32_case4_buffer.set(puVar5 + 1, f32_frame_buffer.get(puVar8))
                                    puVar5 = _i32(puVar5 + 1)
                                    puVar8 = _i32(puVar8 + 1)
                                    iVar7 = _i32(iVar7 - 1)
                                    if not (0 < iVar7):
                                        break
                        else:
                            # 0x40f4f3-0x40f502: scalar loop
                            while True:
                                iVar11 = _i32(iVar11 + 1)
                                f32_case4_buffer.set(puVar5 + 1, f32_frame_buffer.get(puVar8))
                                puVar5 = _i32(puVar5 + 1)
                                puVar8 = _i32(puVar8 + 1)
                                iVar7 = _i32(iVar7 - 1)
                                if not (0 < iVar7):
                                    break
                    # LAB_0040f506 (row end): 0x40f506-0x40f516
                    local_14 = _i32(local_14 + 400)
                    local_c = _i32(local_c - 1)
                    if not (0 < local_c):
                        break
            # 0x40f51b-0x40f521: element_counter_4 += iVar11
            element_counter_4.value = _i32(iVar11 + element_counter_4.value)
            # 0x40f526: JMP 0x0040f65b (epilogue)
            return

    # ---- default path (0x40f5ec): *param_1 == 2 or not 3/4 ----
    # 0x40f5ec-0x40f5fb: local_38 = *param_3; if (local_38 < 0) local_38 = 0
    local_38 = param_3.value
    if local_38 < 0:
        local_38 = 0
    # 0x40f606-0x40f60f: local_2c = local_c; if (local_c < 0) local_2c = 0
    local_2c = local_c
    if local_c < 0:
        local_2c = 0

    # 0x40f610-0x40f646: fill the argument block (stack EBP-0x40 .. EBP-0x20)
    # in store order: -0x40, -0x3c, -0x38, -0x34, -0x20, -0x28, -0x30, -0x2c,
    # -0x24 (Ghidra names: local_44, local_40, local_3c, local_38, local_24[0],
    # local_2c, local_34, local_30, local_28)
    local_44 = _I32(2)              # @ EBP-0x40  (0x40f610)
    local_40 = _Ptr(DAT_005e8b98)   # @ EBP-0x3c  (0x40f617)
    local_3c = _I32(1)              # @ EBP-0x38  (0x40f61e)
    local_24 = [0] * 6              # @ EBP-0x20  (0x40f625, control block)
    local_34 = _I32(4)              # @ EBP-0x30  (0x40f628)
    local_30 = _I32(1)              # @ EBP-0x2c  (0x40f632)
    local_28 = _I32(400)            # @ EBP-0x24  (0x40f63f)
    # 0x40f606-0x40f60f: -0x34 = clamped *param_3; -0x28 = clamped local_c
    # (stored via EDI/EBX at 0x40f623/0x40f62b)
    local_38 = _I32(local_38)       # @ EBP-0x34
    local_2c = _I32(local_2c)       # @ EBP-0x28

    # 0x40f646-0x40f65b: wseq_transfer_entry(local_24, 2, 0x784ff00,
    #                                 &DAT_0047a844, &local_44); cdecl cleanup
    # The iolist descriptor block the native code leaves on the stack at
    # EBP-0x40 .. EBP-0x18 (eight dwords: count word, data ptr, ndim triple
    # bounds, sizes, row count, stride) followed by the 6-dword control
    # block at EBP-0x20, contiguous in memory order; the descriptor bridge
    # stages it as one stream and the callee's cursor advances persist in
    # the list across the driver's parse loop.
    desc_block = [2, DAT_005e8b98, 1, local_38.value, 4, 1,
                  local_2c.value, 400] + list(local_24)
    # env-gated cycle-8 evidence hook (inert without env): log every
    # unit-2 wseq write with its descriptor dims and staged data head,
    # for comparison against the native 13456-byte record stream.
    _wseq_log = _trace.path("PANSYM_TRACE_WSEQ")
    if _wseq_log:
        import json as _wjson
        _seq = getattr(matrix_type_converter, "_wseq_seq", 0)
        matrix_type_converter._wseq_seq = _seq + 1
        _rec = {
            "seq": _seq, "sel": param_1.value, "cols": local_38.value,
            "rows": local_2c.value,
            "head": [f32_frame_buffer.get(100 + t) for t in range(4)],
            "frame_first": [f32_frame_buffer.get(t) for t in range(4)],
        }
        try:
            from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_cbs as _wtcs
            _cb2 = _wtcs[7]
            if _cb2 is not None:
                _rec["cb2_0x90_pre"] = _cb2.get32(0x90)
                for _fo in (0xB0, 0x100, 0x104, 0x10C, 0x118, 0x11C, 0x120,
                            0x28, 0x30):
                    _rec["cb2_%03x_pre" % _fo] = _cb2.get32(_fo)
                for _fo in (0x2C, 0x34, 0x38, 0x3C):
                    _p = _cb2.get_ptr(_fo)
                    if (isinstance(_p, tuple) and len(_p) >= 3
                            and isinstance(_p[2], int)):
                        _rec["cb2_%03x_pre" % _fo] = _p[2]
                    else:
                        _rec["cb2_%03x_pre" % _fo] = repr(_p)
        except Exception as _we:
            _rec["cb2_err"] = repr(_we)
        # cycle-30 evidence hook (env-gated, inert without
        # PANSYM_TRACE_WSEQ_FULL): dump the FULL staged f32 frame
        # (elements 100..100+rows*100, stride-100 rows) so the staged
        # source payload can be compared against the committed SCRATCH
        # record content.
        if _trace.enabled("PANSYM_TRACE_WSEQ_FULL"):
            _nf = int(local_2c.value) * 100
            _rec["frame_full"] = [f32_frame_buffer.get(100 + t)
                                  for t in range(min(max(_nf, 0), 40000))]
        with open(_wseq_log, "a") as _wf:
            _wf.write(_wjson.dumps(_rec) + "\n")
    wseq_transfer_entry(local_24, 2, 0x784FF00, _Ptr(DAT_0047a844),
                        _Ptr(desc_block))
    if _wseq_log:
        import json as _wjson
        try:
            from pansym.runtime.forrtl.unit_control_block_acquire import _unit_table_cbs as _wtcs
            _cb2 = _wtcs[7]
            _post = {"seq": _seq, "cb2_0x90_post": _cb2.get32(0x90)}
            for _fo in (0xB0, 0x100, 0x104, 0x10C, 0x118, 0x11C, 0x120,
                        0x28, 0x30):
                _post["cb2_%03x_post" % _fo] = _cb2.get32(_fo)
            for _fo in (0x2C, 0x34, 0x38, 0x3C):
                _p = _cb2.get_ptr(_fo)
                if (isinstance(_p, tuple) and len(_p) >= 3
                        and isinstance(_p[2], int)):
                    _post["cb2_%03x_post" % _fo] = _p[2]
                else:
                    _post["cb2_%03x_post" % _fo] = repr(_p)
            with open(_wseq_log, "a") as _wf:
                _wf.write(_wjson.dumps(_post) + "\n")
        except Exception:
            pass

    # 0x40f65b-0x40f661: epilogue; RET 0x10
    return


# Native-name alias (registry keeps FUN_0040f36c canonical for address lookups).
FUN_0040f36c = matrix_type_converter
