"""contour_band_driver (FUN_0042558c) — readable translation of
Pansym98.exe code at 0x42558c.

Native address range: 0x42558c .. 0x42608a (exclusive end), 2814 addresses,
73 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0042558c()  [cdecl]
Callers:           0x4018c8.
Callees:           contour_row_march (0x42608a, contour-row worker,
                   polished in this batch); formatted_write (0x444f80,
                   forrtl WRITE entry, pending export); write_record_value
                   (0x4455e0, forrtl format engine, pending export);
                   read_list_item (0x449050, forrtl READ entry, pending
                   export — this stream, index 125); read_list_value
                   (0x4495b0, forrtl reader helper, pending export — this
                   stream, index 126).
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x9c; PUSH EBX/ESI/EDI.
Semantics:         contour band driver: repeats contour_repeat_count
                   times — reads the record/point/repeat counts and the
                   band start/end/step plus mirror_plane_offset (1.2),
                   seeds the contour record pool, then loops bands
                   (start..end by step, local_7c precompute per band):
                   refills the level ramp array, runs contour_row_march
                   per record and packs its outputs into
                   contour_packed_records, broadcast-fills the pool and
                   prints per-level/per-record reports with the two
                   monotonicity trackers (local_5c/local_64 pair cells).
Constants (image-verified):  double@0x47aa58 = 1.2 (copied to
                   mirror_plane_offset), double@0x47aa68 = 490.0 (local_1c
                   start), double@0x47aa60 = 5.0 (local_24 step),
                   double@0x47aa70 = 470.0 (local_14 end),
                   double@0x47aa00 = 0.1, double@0x47a948 = 1.0,
                   dword@0x47a9f8 = 0, dword@0x47a9fc = 46 (0x2e).
Translation notes (preserved verbatim from the raw translation):
- Ghidra's two tiny-double constants are (length, ptr) format tokens:
  2.63280940815297e-307 == bits (lo=0x10, hi=0x47aa38) and
  2.632727923514606e-307 == bits (lo=0x27, hi=0x47aa08); both modelled
  as _Pair8(lo, hi).  local_94 = 0x5f46d000000001 / 0x5f479800000001 /
  0x47a9fc00000001 are likewise _Pair8(1, ptr) tokens.
- ROUND(): the FILD/FMUL/FISTP sequences set the x87 control word to
  round-toward-zero (CW OR 0xc00); modelled with int() (truncation).
- Record-copy block (0x425bee-0x425c6f): Ghidra's typed indices are
  re-based (+100 elements dst, +4 src vs the native LEA bases) and its
  line-227 base expression contradicts its own indices; translated per
  the native addressing: dst element = counter + 100*g + field with
  fields {0,650,-75,675,-50,700,-25,725} per 4-group g, src element =
  4*g + {0,26,-3,27,-2,28,-1,29}; scalar tail writes dst element
  counter + 100*G + 25*r + {0,750} from src element 4*G + r + {0,30}.
- Broadcast-fill block (0x425ce0-0x425d50): Ghidra's rendering matches
  the native addressing (verified element by element); translated as
  shown, with pdVar5 base = element index local_8c/8 (local_8c is a BYTE
  offset, starts at 200).
- Branch-condition check at 0x425ee7-0x425ef5: native executes the
  local_64 update body iff (local_64 + 0.1) <= G[0] (ordered);
  Ghidra's pseudo renders a strict `<`.  Translated per assembly
  (AND AH,0x5; JP = greater-or-unordered skip) and flagged here.
- The loop-exit condition (0x425fa7-0x425fd8) decompiles exactly to
  Ghidra's pseudo line 375-376 rendering (verified arm by arm against
  the FCOMP/FNSTSW/AND AH,0x41|0x5 + JNZ/JP/JNP polarity).
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_0042558c.py`` to
``pansym/report/contour_band_driver.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0042558c.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct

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
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050  # native 0x449050 (pending, idx 125)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_00449050(*args):
        raise NotImplementedError("FUN_00449050 (0x449050) is a pending export")
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0  # native 0x4495b0 (pending, idx 126)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_004495b0(*args):
        raise NotImplementedError("FUN_004495b0 (0x4495b0) is a pending export")

from pansym.report.contour_row_march import contour_row_march  # native 0x42608a (polished)
from pansym.report.contour_row_march import _PairD            # dword-pair-as-double cell
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F64:
    """One float64 slot; models a double global or stack cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32:
    """One signed 32-bit slot; models an int32 cell."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _Pair8:
    """One 8-byte cell viewed as two dwords (lo, hi) — values, tokens,
    or (int, stale/ptr) pairs per the native dword stores."""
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
    """Sparse int32 array; index 0 is the named native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(_i32(idx), 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[_i32(idx)] = _i32(v)


# ------------------------------------------------------------- constants
C_1P2 = 1.2              # double at 0x47aa58
C_START = 490.0          # double at 0x47aa68 (local_1c init)
C_STEP = 5.0             # double at 0x47aa60 (local_24)
C_END = 470.0            # double at 0x47aa70 (local_14)
C_0P1 = 0.1              # double at 0x47aa00
C_ONE = 1.0              # double at 0x47a948
C_47A9F8 = 0             # dword at 0x47a9f8

# ------------------------------------------------------------- globals
contour_repeat_count = _SI32(0x26C5DEC)   # @ 0x26c5dec (outer repeat count) (arena-backed: shared 0x26c5d block)
mirror_plane_offset = _F64(C_1P2)  # @ 0x2673538 (written: 1.2; registry)

# Read targets of the read_list_item/read_list_value calls (runtime set
# values).
contour_read_cell = _SF64(0x5F7A00)      # @ 0x5f7a00 (arena-backed: shared native cell)
contour_record_count = _SF64(0x5F79F8)   # @ 0x5f79f8 (record count -> local_4c) (arena-backed: shared native cell)
contour_point_count = _SF64(0x5F79F0)    # @ 0x5f79f0 (point count -> local_68) (arena-backed: shared native cell)
contour_inner_repeat = _SF64(0x5F79E8)   # @ 0x5f79e8 (inner repeat -> local_c) (arena-backed: shared native cell)

contour_record_pool = _SF64Arr(0x5F4860)  # @ 0x5f4860 (record (arena-backed: shared native array)
                                     # pool; [-0x32]/[-0x19] alias lower
                                     # cells; also read as dword pairs)
contour_level_array = _SF64Arr(0x5F7A08)  # @ 0x5f7a08 (level/ (arena-backed: shared native array)
                                     # sample array, filled per band)
contour_out_block = _SF64Arr(0x5F7808)      # @ 0x5f7808 (arena-backed: shared native array)
                                     # (contour_row_march output block)
contour_out_block_b = _SF64Arr(0x5F78F8)  # @ 0x5f78f8 (arena-backed: shared native array)
                                     # (contour_row_march secondary block)
contour_packed_records = _SF64Arr(0x5F4920)  # @ 0x5f4920 (arena-backed: shared native array)
                                     # (packed record destination; fields at
                                     # counter + 100*g + {0,650,-75,675,
                                     # -50,700,-25,725} and tail +25*r +
                                     # {0,750})

# Format-descriptor / string globals: address-only opaque cells.
DAT_0047a958 = object()  # @ 0x47a958
DAT_0047a960 = object()  # @ 0x47a960
DAT_0047aa4c = object()  # @ 0x47aa4c
DAT_0047aa30 = object()  # @ 0x47aa30
DAT_0047a8e0 = object()  # @ 0x47a8e0
DAT_0047a8e8 = object()  # @ 0x47a8e8
DAT_0047a8f0 = object()  # @ 0x47a8f0
DAT_0047a8d8 = object()  # @ 0x47a8d8
DAT_0047a90c = object()  # @ 0x47a90c
DAT_0047a9f0 = object()  # @ 0x47a9f0
DAT_0047a9e8 = object()  # @ 0x47a9e8
DAT_0048254c = object()  # @ 0x48254c
DAT_00482560 = object()  # @ 0x482560
DAT_00482574 = object()  # @ 0x482574
DAT_0048258c = object()  # @ 0x48258c
DAT_00482598 = object()  # @ 0x482598
DAT_004825b8 = object()  # @ 0x4825b8
DAT_004825d8 = object()  # @ 0x4825d8
DAT_004825e8 = object()  # @ 0x4825e8
DAT_00482600 = object()  # @ 0x482600


def contour_band_driver() -> None:
    """Mirror of 0x42558c..0x42607b."""
    local_28 = contour_repeat_count.value
    while True:                       # joined_r0x004255a3
        # 0x425595: TEST EAX,EAX; JLE 0x42607b (exit).
        if local_28 < 1:
            return
        # 0x42559f-0x4255fb: constant block + scratch init.
        local_1c = C_START            # CONCAT44(0x47aa6c, 0x47aa68)
        local_14 = C_END              # CONCAT44(0x47aa74, 0x47aa70)
        local_24 = C_STEP             # CONCAT44(0x47aa64, 0x47aa60)
        mirror_plane_offset.value = C_1P2  # FLD [0x47aa58]; FSTP [0x2673538]
        local_54 = _F64(C_ONE)        # pair := 1.0 (0x47a948/0x47a94c)
        local_64 = _F64(0.0)          # pair := 0.0 (0x47a938/0x47a93c)
        local_5c = _F64(0.0)          # pair := 0.0
        local_48_0 = 0                # local_48[0] iolist head cell
        local_6c = contour_read_cell  # &contour_read_cell
        # 0x4255d9: READ(0x21) unit -> contour_read_cell.
        FUN_00449050([local_48_0], 0x21, 0x784FF00, DAT_0047a958,
                     local_6c, DAT_0048254c)
        local_6c = contour_record_count  # &contour_record_count
        FUN_00449050([0], 0x21, 0x784FF00, DAT_0047a960,
                     local_6c, DAT_00482560)
        # 0x425631-0x4256ba: six read_list_value reads into locals/globals.
        local_6c = contour_point_count
        FUN_004495b0([0], DAT_0047a960, local_6c)
        local_6c = contour_inner_repeat
        FUN_004495b0([0], DAT_0047a960, local_6c)
        local_6c = _F64(local_1c)
        FUN_004495b0([0], DAT_0047a960, local_6c)
        local_1c = local_6c.value     # native writes through the pointer
        local_6c = _F64(local_14)
        FUN_004495b0([0], DAT_0047a960, local_6c)
        local_14 = local_6c.value
        local_6c = _F64(local_24)
        FUN_004495b0([0], DAT_0047a960, local_6c)
        local_24 = local_6c.value
        local_6c = mirror_plane_offset
        FUN_004495b0([0], DAT_0047a960, local_6c)
        local_6c = local_54
        FUN_004495b0([0], DAT_0047a958, local_6c)
        local_54 = _Pair8(0x5F7A00 & 0xFFFFFFFF, 0)   # local_84 lo := ptr
        # 0x4256c6-0x4256f6: round the three counts (CW truncate FISTP).
        local_4c = _i32(int(contour_record_count.value))
        local_68 = _i32(int(contour_point_count.value))
        local_c = _i32(int(contour_inner_repeat.value))
        # 0x4256fd-0x425729: local_74 / local_7c precompute (x87
        # keep-copy idiom; see FUN_00424732 header for the convention).
        local_74 = local_c * local_24 * mirror_plane_offset.value
        local_7c = local_1c + local_c * local_24
        local_8 = local_c
        # 0x42572e: re-read contour_read_cell through the (ptr, ...) token.
        local_84 = _Pair8(0x5F7A00, 0)
        FUN_00449050([0], 0x21, 0x784FF00, DAT_0047a958,
                     local_84, DAT_0048254c)
        # 0x425736-0x42574c: pdVar6 = max(local_4c, 0).
        pdVar6 = local_4c if 0 <= local_4c else 0
        # 0x42574e-0x4257ad: two FORMAT/READ calls writing the two
        # record-pool headers via (1, ptr) tokens.
        local_94 = _Pair8(1, 0x5F46D0)
        local_8c = 1
        local_84 = _Pair8(8, 0)
        local_88 = pdVar6
        FUN_00449050([0], 0x21, 0x784FF00, DAT_0047aa4c,
                     local_94, DAT_00482560)
        local_94 = _Pair8(1, 0x5F4798)
        local_8c = 1
        local_84 = _Pair8(8, 0)
        local_88 = pdVar6
        FUN_00449050([0], 0x21, 0x784FF00, DAT_0047aa4c,
                     local_94, DAT_00482560)
        # 0x4257af-0x4257f3: header WRITE + count echo.
        local_84 = _Pair8(0x10, 0x47AA38)     # (16, 0x47aa38) token
        FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047aa30,
                     local_84, DAT_00482574)
        local_84 = _Pair8(local_4c, 0x47AA38)  # lo := local_4c (hi stale)
        FUN_004455e0([0], DAT_0047a8e0, local_84)
        local_84 = _Pair8(0x27, 0x47AA08)     # (39, 0x47aa08) token
        FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a8f0,
                     local_84, DAT_0048258c)
        # 0x42590d-0x42591c: local_6c := (local_4c <= 0).
        local_8 = local_4c
        local_6c_flag = 1 if local_4c < 1 else 0
        if local_6c_flag == 0:
            # 0x42591e-0x425a68: seed the pool[0..local_4c-1] with
            # local_1c and echo each record header.
            iVar12 = 1
            for rec in range(local_4c):
                contour_record_pool[rec] = local_1c
                local_84 = _Pair8(iVar12, 0x47AA08)   # hi stale from token
                FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a8e8,
                             local_84, DAT_00482598)
                local_84 = local_1c
                FUN_004455e0([0], DAT_0047a90c, local_84)
                local_84 = contour_record_pool[rec - 0x32]
                FUN_004455e0([0], DAT_0047a90c, local_84)
                local_84 = contour_record_pool[rec - 0x19]
                FUN_004455e0([0], DAT_0047a8d8, local_84)
                iVar12 += 1
        # 0x425a6a-0x425a75: local_84 = ((local_4c <= 3) << 32, 0).
        local_84 = _Pair8(0, 1 if local_4c <= 3 else 0)
        pdVar6 = local_68
        # ================= band loop (do-while, 0x425a8f) ================
        while True:
            # ---- 0x425aae-0x425b31: (re)fill the level array[0..pdVar6)
            #      with the linear ramp local_24*fVar14/pdVar6 + local_1c.
            if 0 < pdVar6:
                fVar14 = float(local_c)
                fVar13 = float(local_c) * C_ONE
                in_ST2 = float(pdVar6)
                fill = pdVar6
                k = 0
                if 3 < pdVar6:
                    while 3 < fill:
                        fill -= 4
                        contour_level_array[k] = (
                            (local_24 * fVar14) / in_ST2 + local_1c)
                        contour_level_array[k + 1] = (
                            (local_24 * (fVar14 + fVar13)) / in_ST2
                            + local_1c)
                        fVar14 += fVar13 + fVar13
                        contour_level_array[k + 2] = (
                            (local_24 * fVar14) / in_ST2 + local_1c)
                        fVar14 += fVar13
                        contour_level_array[k + 3] = (
                            (local_24 * fVar14) / in_ST2 + local_1c)
                        fVar14 += fVar13
                        k += 4
                    if fill < 1:
                        pass                       # goto LAB_00425b22
                    else:
                        while 0 < fill:
                            fill -= 1
                            contour_level_array[k] = (
                                (local_24 * fVar14) / in_ST2 + local_1c)
                            fVar14 += fVar13
                            k += 1
                else:
                    while 0 < fill:
                        fill -= 1
                        contour_level_array[k] = (
                            (local_24 * fVar14) / in_ST2 + local_1c)
                        fVar14 += fVar13
                        k += 1
            # ---- LAB_00425b22: per-record contour worker ----------------
            local_84.lo = 1
            if local_6c_flag == 0:
                piVar10 = 0                    # dword cursor into the pool
                rec_count = local_4c
                while 0 < rec_count:
                    # piVar10 is a DWORD cursor; record r sits at element
                    # r (8 bytes = 2 dwords per record).
                    local_8c = _as_dword(contour_record_pool, piVar10 // 2)
                    local_88 = _hi_dword(contour_record_pool, piVar10 // 2)
                    local_9c = _as_dword(contour_record_pool,
                                         piVar10 // 2 - 0x19)  # [-0x32]
                    # (dword offset -0x32 from an even dword base =
                    # element -25, low half)
                    local_94 = _Pair8(
                        _as_dword(contour_record_pool, piVar10 // 2 - 100),
                        _hi_dword(contour_record_pool,
                                  piVar10 // 2 - 100))
                    local_98 = _hi_dword(contour_record_pool,
                                         piVar10 // 2 - 0x19)  # [-0x31]
                    # 0x425b96: 11-arg stdcall call; local_68 is updated
                    # through the pointer by the callee.  param_4/param_6
                    # are the caller's (local_8c, local_88) / (local_9c,
                    # local_98) dword pairs read as doubles; param_5 is
                    # the local_94 double cell.
                    local_68 = contour_row_march(
                        contour_level_array, contour_out_block,
                        contour_out_block_b,
                        _PairD(local_8c, local_88),
                        _Cell64(_pair8_to_double(local_94)),
                        _PairD(local_9c, local_98),
                        local_54, _Cell64(local_74), _Cell64(local_7c),
                        _Cell32(local_68), _Cell32(local_c))
                    if 0 < local_68:
                        # 0x425bee-0x425c6f: pack local_68 src elements
                        # into the packed records (native field layout,
                        # see header).
                        groups, rem = divmod(local_68, 4)
                        for g in range(groups):
                            counter = local_84.lo
                            for df, sf in ((0, 0), (650, 26), (-75, -3),
                                           (675, 27), (-50, -2), (700, 28),
                                           (-25, -1), (725, 29)):
                                contour_packed_records[counter + 100 * g + df] \
                                    = contour_out_block[4 * g + sf]
                        for r in range(rem):
                            counter = local_84.lo
                            contour_packed_records[
                                counter + 100 * groups + 25 * r] = \
                                contour_out_block[4 * groups + r]
                            contour_packed_records[
                                counter + 100 * groups + 25 * r + 750] = \
                                contour_out_block[4 * groups + r + 30]
                    local_84.lo += 1
                    piVar10 += 2
                    rec_count -= 1
            # ---- LAB_00425c70: broadcast-fill + per-level report -------
            local_8 = local_68
            local_84 = _Pair8(local_68, local_84.hi)
            if 0 < local_68:
                n_cursor = 0                   # element cursor into the
                                               # level array
                byte_off = 200                 # local_8c (BYTE offset)
                left = local_68
                while 0 < left:
                    if local_6c_flag == 0:
                        dVar2 = contour_level_array[n_cursor]
                        # 0x425ce0-0x425d50: fill pool records at byte
                        # offset byte_off; record fields per Ghidra lines
                        # 281-295 (verified against the native stores).
                        fill = local_4c
                        base = 0               # record base element
                        src_base = byte_off // 8   # pdVar5 element index
                        if local_84.hi == 0:
                            while 3 < fill:
                                fill -= 4
                                for k in range(4):
                                    contour_record_pool[base + k] = dVar2
                                    contour_record_pool[base + k - 0x32] = \
                                        contour_record_pool[src_base + k]
                                    contour_record_pool[base + k - 0x19] = \
                                        contour_record_pool[src_base + 0x2ee + k]
                                base += 4
                                src_base += 4
                            if fill < 1:
                                pass           # goto LAB_00425d71
                            else:
                                while 0 < fill:
                                    contour_record_pool[base] = dVar2
                                    fill -= 1
                                    contour_record_pool[base - 0x32] = \
                                        contour_record_pool[src_base]
                                    contour_record_pool[base - 0x19] = \
                                        contour_record_pool[src_base + 0x2ee]
                                    base += 1
                                    src_base += 1
                        else:
                            while 0 < fill:
                                contour_record_pool[base] = dVar2
                                fill -= 1
                                contour_record_pool[base - 0x32] = \
                                    contour_record_pool[src_base]
                                contour_record_pool[base - 0x19] = \
                                    contour_record_pool[src_base + 0x2ee]
                                base += 1
                                src_base += 1
                    # ---- LAB_00425d71: per-record report ---------------
                    iVar12 = 1
                    if local_6c_flag == 0:
                        for rec in range(local_4c):
                            local_94 = _Pair8(iVar12, _cell_hi(local_94))
                            FUN_00444f80([0], 0x42, 0x784FF00,
                                         DAT_0047a8e8, local_94,
                                         DAT_004825b8)
                            local_94 = contour_record_pool[rec]
                            FUN_004455e0([0], DAT_0047a90c, local_94)
                            local_94 = contour_record_pool[rec - 0x32]
                            FUN_004455e0([0], DAT_0047a90c, local_94)
                            local_94 = contour_record_pool[rec - 0x19]
                            FUN_004455e0([0], DAT_0047a8d8, local_94)
                            if iVar12 == 1:
                                # 0x425ee7-0x425ef5: JNZ on C3|C0 ->
                                # body iff local_5c + 1.0 <= pool[0].
                                if local_5c.value + C_ONE \
                                        <= contour_record_pool[0]:
                                    local_94 = contour_record_pool[0]
                                    FUN_00444f80(
                                        [0], 0xFFFFFFFF, 0x784FF00,
                                        DAT_0047a8d8, local_94,
                                        DAT_004825e8)
                                    local_5c.value = contour_record_pool[0]
                                # 0x425ef7-0x425ef8: AND AH,0x5; JP skips
                                # iff greater-or-unordered -> body iff
                                # local_64 + 0.1 <= pool[0] (per assembly;
                                # Ghidra renders a strict <, see header).
                                elif local_64.value + C_0P1 \
                                        <= contour_record_pool[0]:
                                    local_94 = _Pair8(1, 0x47A9FC)
                                    FUN_00444f80(
                                        [0], 0xFFFFFFFF, 0x784FF00,
                                        DAT_0047a8f0, local_94,
                                        DAT_004825d8)
                                    local_64.value = contour_record_pool[0]
                            iVar12 += 1
                    n_cursor += 1
                    byte_off += 200
                    left -= 1
                    local_84 = _Pair8(left, local_84.hi)
            # ---- 0x425f7a-0x425fd8: advance the band; exit test --------
            fVar14 = float(local_c) * local_24
            fVar15 = local_1c
            local_1c = fVar15 + fVar14
            local_7c = fVar15 + fVar14 + fVar14
            # break iff ((local_c < 1) or (local_14 <= local_1c)) and
            #           ((local_c > -1) or (local_1c <= local_14))
            if (((local_c < 1) or (local_14 <= local_1c))
                    and ((-1 < local_c) or (local_1c <= local_14))):
                break
            pdVar6 = local_8
        # ---- 0x425fda-0x42607b: trailing summary report -----------------
        local_54 = _Pair8(0xFFFFFFFF, 0)      # local_54 pair lo := -1
        FUN_00444f80([0], 0x42, 0x784FF00, DAT_0047a8e8,
                     local_54, DAT_00482600)
        local_54 = _Pair8(C_47A9F8, 0)        # dword@0x47a9f8 (0)
        FUN_004455e0([0], DAT_0047a9f0, local_54)
        local_54 = _Pair8(C_47A9F8, 0)
        FUN_004455e0([0], DAT_0047a9f0, local_54)
        local_54 = _Pair8(C_47A9F8, 0)
        FUN_004455e0([0], DAT_0047a9e8, local_54)
        local_28 -= 1


class _Cell32:
    """Address-taken int32 cell (models `&local` passed to a callee that
    may write through the pointer)."""
    __slots__ = ("value",)

    def __init__(self, value: int = 0):
        self.value = _i32(value)


class _Cell64:
    """Address-taken float64 cell."""
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


def _as_dword(arr, elem_idx: int) -> int:
    """Read the low dword of the double cell at element index (the native
    int* views of the record pool)."""
    bits = struct.unpack("<Q", struct.pack("<d", arr[elem_idx]))[0]
    return _i32(bits & 0xFFFFFFFF)


def _hi_dword(arr, elem_idx: int) -> int:
    """Read the high dword of the double cell at element index."""
    bits = struct.unpack("<Q", struct.pack("<d", arr[elem_idx]))[0]
    return _i32(bits >> 32)


def _hi32_of_double(x) -> int:
    """High dword of the binary64 bit pattern of x (models the stale
    `._4_4_` half of a cell after a full-double store)."""
    bits = struct.unpack("<Q", struct.pack("<d", float(x)))[0]
    return _i32(bits >> 32)


def _cell_hi(cell) -> int:
    """High dword of an 8-byte cell holding either a _Pair8 or a float."""
    if isinstance(cell, _Pair8):
        return cell.hi
    return _hi32_of_double(cell)


def _pair8_to_double(cell) -> float:
    """A _Pair8 cell read as one double (its two dwords)."""
    bits = (cell.lo & 0xFFFFFFFF) | ((cell.hi & 0xFFFFFFFF) << 32)
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


FUN_0042558c = contour_band_driver  # legacy alias for callers
