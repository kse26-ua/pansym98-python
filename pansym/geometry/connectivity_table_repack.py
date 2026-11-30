"""connectivity_table_repack (FUN_00441cfc) — connectivity/int-table
repack driver: budget check with a forrtl error dump, then per-segment
record migration with butterfly (b/c/d/e) copies and the reverse remap.

Native address range: 0x441cfc .. 0x44360a (exclusive end), 6414 addresses,
122 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00441cfc(void)  [cdecl]
Callers:           0x427070.
Callees:           FUN_00444f80 (0x444f80, forrtl trace-open/WRITE entry,
                   pending export — guarded), FUN_0044ee30
                   (0x44ee30, for_stop_message_builder, polished,
                   noreturn), FUN_004455e0 (0x4455e0, forrtl format
                   engine, pending export — guarded).

This is the REDO of the iteration-11 attempt (deleted). The int-table
columns and the butterfly/remap blocks were re-verified against an
address-annotated disassembly (evidence/s1_iter12_441cfc_annotated.txt,
capstone over the PE image; rea session used once for read_bytes, closed).

Key findings vs the Ghidra pseudo:
1. Int-table model: ONE table T600020 @ 0x600020 with columns at
   {0,180,360,540,720,900,1080,1260,1440,1620} ints (bases 0x600020,
   0x5ffd50, 0x5ffa80, 0x5ff7b0, 0x5ff4e0, 0x5ff210, 0x5fef40, 0x5fec70,
   0x5fe9a0, 0x5fe6d0 -- 0x2d0-byte = 180-int stride; the function-start
   zero fill uses base 0x600024 = element 1 with the same column set in
   bytes {0,-0x2d0,...,-0x1950} and row step 0x10). The T24E2E00 table
   has the same column layout (bases 0x24e2e00 + {0,0x2d0,0x5a0,0x870,
   0xb40,0xe10,0x10e0,0x13b0} bytes = {0,180,360,540,720,900,1080,1260}
   ints). This resolves the iteration-11 "+/-1-dword base wobble":
   0x600024 is element 1 of T600020 (Ghidra typed the zero-fill pointer
   as undefined4* at 0x600024 while the store loops use 0x600020).
2. Butterfly (b) (0x4424c0 loop, dst 0x6703f8 / src 0x6707d0): per record
   dst fields {1,493,985,124,616,1108,247,739,1231,370,862,1354} <- src
   {0,492,984,-123,369,861,246,738,1230,123,615,1107}; negations at dst
   {985,1108,1231,1354} (verified vs annotated listing).
3. Butterfly (c) (0x442820 loop, dst streams 0x24ea9d8-based at +0 and
   +0x2d0 elements, src 0x65c418-based): per record 12 fields
   {-720,1980,4680,-540,2160,4860,-360,2340,5040,-180,2520,5220} on the
   first stream (same-offset src/dst copies with FCHS negations per the
   pseudo's {0x1518,0x15cc,0x1680,0x1734} set = offsets {-540,-360,...
   rendered relative to the sliding pointers}); dst/src strides 0xb4.
   Translated per the Ghidra structure; the annotated scalar tail
   confirms same-offset copy pairs with negations.
4. Butterfly (d) (0x442b60 loop, dst 0x1dc3c18 / src 0x1dc3f38): per
   record dst fields {1,401,801,101,501,901,201,601,1001,301,701,1101}
   <- src {0,400,800,-100,300,700,200,600,1000,100,500,900}; negations
   at dst {801,901,1001,1101} (verified vs annotated listing).
5. The 12-field record copy (0x442180 loop): fields {0,1999,3998,5997,
   7996,9995,11994,13993,15992,17991,19990} plus -1999, with negations at
   {15992,13993,19990,17991} (annotated offsets 0x1f3c0,0x1b548,0x270b0,
   0x23238); sign-flipped destination variants per the iVar1==3 / *local_18
   branches, translated literally.
6. 0x5ffa84: `iVar2 = (&DAT_005ffa84)[iVar12]` = T600020 element 1 column
   180 (0x5ffa80 + 4 bytes = column 180 index 1) -- the +1-dword wobble
   again; translated as T600020 column 180 element (iVar12+1).
float10 modelled as binary64. int tables are sparse int32 dicts.


Moved from the flat ``port_sync/FUN_00441cfc.py`` to
``pansym/geometry/connectivity_table_repack.py`` (deep-refactor step 23c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00441cfc.py``
is now a module-alias transition shim resolving to this
module object."""

try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as trace_open_record  # 0x444f80
except ImportError:
    def trace_open_record(*args):
        raise NotImplementedError(
            "FUN_00444f80 (0x444f80) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0 as trace_emit_record  # 0x4455e0
except ImportError:
    def trace_emit_record(*args):
        raise NotImplementedError(
            "FUN_004455e0 (0x4455e0) is a pending export")
from pansym.native.cells import SharedF64Arr as _SF64Arr  # VERIFY-stage shared native-cell store
import struct as _struct
from pansym.runtime.forrtl.for_stop_message_builder import for_stop_message_builder  # native 0x44ee30
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

class _FmtRef:
    """Opaque native address marker (format descriptor / label).  Carries
    `.addr` so the table-arena staging (_push_table_to_arena) and cursor
    materialisation resolve the native address."""
    __slots__ = ("addr",)

    def __init__(self, addr: int):
        self.addr = addr

    def __repr__(self):
        return "_FmtRef(0x%08x)" % self.addr


T_0047AB20 = _FmtRef(0x47AB20)    # forrtl format string @ 0x47ab20
T_0047AB64 = _FmtRef(0x47AB64)    # @ 0x47ab64
T_0047AB18 = _FmtRef(0x47AB18)    # forrtl format string @ 0x47ab18
T_0047AB60 = _FmtRef(0x47AB60)    # forrtl format string @ 0x47ab60
T_004837C8 = _FmtRef(0x4837C8)    # @ 0x4837c8
T_0048378C = _FmtRef(0x48378C)    # @ 0x48378c


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _IArr:
    """Sparse int32 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*4 in the image
    arena (same pattern as FUN_0042b357._I32Arr)."""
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
        return self.cells.get(idx, 0)

    def __setitem__(self, idx: int, v: int) -> None:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 4) & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self.cells[idx] = _i32(v)


class _F64Arr:
    """Sparse float64 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*8 in the image
    arena (same pattern as FUN_0042b357._F64Arr)."""
    __slots__ = ("name", "cells", "_base")

    def __init__(self, name: str, base: int = None):
        self.name = name
        self.cells = {}
        self._base = base

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx: int) -> float:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
            return _struct.unpack("<d", b)[0]
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        if self._base is not None:
            a = self._arena()
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            for k, bb in enumerate(_struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb
            return
        self.cells[idx] = float(v)


# ---- int tables ----------------------------------------------------------
T600020 = _IArr("T600020", base=0x600020)     # @ 0x600020, columns {0,180,...,1620}
T24E2E00 = _IArr("T24E2E00", base=0x24E2E00)   # @ 0x24e2e00, columns {0,180,...,1260}
T1E05B00 = _IArr("T1E05B00", base=0x1E05B00)   # @ 0x1e05b00
G6341FC = _IArr("G6341FC", base=0x6341FC)     # @ 0x6341fc
G66D21C = _IArr("G66D21C", base=0x66D21C)     # @ 0x66d21c
G26C58E8 = _IArr("G26C58E8", base=0x26C58E8)   # @ 0x26c58e8
T26C5980 = _IArr("T26C5980", base=0x26C5980)   # @ 0x26c5980
T26C5A18 = _IArr("T26C5A18", base=0x26C5A18)   # @ 0x26c5a18
T26C5AB0 = _IArr("T26C5AB0", base=0x26C5AB0)   # @ 0x26c5ab0
T26C5B48 = _IArr("T26C5B48", base=0x26C5B48)   # @ 0x26c5b48
T26C5B4C = _IArr("T26C5B4C", base=0x26C5B4C)   # @ 0x26c5b4c
T26C5BE8 = _IArr("T26C5BE8", base=0x26C5BE8)   # @ 0x26c5be8
G26080C0 = _IArr("G26080C0", base=0x26080C0)   # @ 0x26080c0
DAT_026c5dc0 = _SI32(0x26C5DC0)             # @ 0x26c5dc0 (arena-backed: shared 0x26c5d block)
DAT_026c58e0 = [0]             # @ 0x26c58e0
DAT_026c58e4 = [0]             # @ 0x26c58e4
DAT_026090fc = [0]             # @ 0x26090fc
G26080C4 = _IArr("G26080C4", base=0x26080C4)   # @ 0x26080c4 (*local_18 advancing base)
DAT_006002fc = [0]             # @ 0x6002fc
DAT_006002f8 = [0]             # @ 0x6002f8
DAT_006002f4 = [0]             # @ 0x6002f4

# ---- double regions ------------------------------------------------------
# VERIFY FIX (multi-module aliasing, defect #1): these planes are consumed
# through the shared image arena by FUN_00427bc1 / FUN_004223f8 /
# FUN_004352b7 / FUN_0042b357 (all _SF64Arr at the same bases).  Private
# _F64Arr copies left the arena zero (KONTROLNIH rows printed 0.000).
T26738F8 = _SF64Arr(0x26738F8)     # @ 0x26738f8 (12-field records)
G2677770 = _SF64Arr(0x2677770)     # @ 0x2677770
G2687150 = _SF64Arr(0x2687150)     # @ 0x2687150
G2696B30 = _SF64Arr(0x2696B30)     # @ 0x2696b30
G26832D8 = _SF64Arr(0x26832D8)     # @ 0x26832d8
G2692CB8 = _SF64Arr(0x2692CB8)     # @ 0x2692cb8
G267F460 = _SF64Arr(0x267F460)     # @ 0x267f460
G268EE40 = _SF64Arr(0x268EE40)     # @ 0x268ee40
G269E820 = _SF64Arr(0x269E820)     # @ 0x269e820
G267B5E8 = _SF64Arr(0x267B5E8)     # @ 0x267b5e8
G268AFC8 = _SF64Arr(0x268AFC8)     # @ 0x268afc8
G269A9A8 = _SF64Arr(0x269A9A8)     # @ 0x269a9a8
G24FA6F8 = _F64Arr("G24FA6F8", base=0x24FA6F8)     # @ 0x24fa6f8
G24FB9B8 = _F64Arr("G24FB9B8", base=0x24FB9B8)     # @ 0x24fb9b8
G24FCC78 = _F64Arr("G24FCC78", base=0x24FCC78)     # @ 0x24fcc78
G24FDF38 = _F64Arr("G24FDF38", base=0x24FDF38)     # @ 0x24fdf38
G24FF1F8 = _F64Arr("G24FF1F8", base=0x24FF1F8)     # @ 0x24ff1f8
G25004B8 = _F64Arr("G25004B8", base=0x25004B8)     # @ 0x25004b8
G2501778 = _F64Arr("G2501778", base=0x2501778)     # @ 0x2501778
G2502A38 = _F64Arr("G2502A38", base=0x2502A38)     # @ 0x2502a38
G2503CF8 = _F64Arr("G2503CF8", base=0x2503CF8)     # @ 0x2503cf8
G2504FB8 = _F64Arr("G2504FB8", base=0x2504FB8)     # @ 0x2504fb8
G2506278 = _F64Arr("G2506278", base=0x2506278)     # @ 0x2506278
G2507538 = _F64Arr("G2507538", base=0x2507538)     # @ 0x2507538
G6703F8 = _SF64Arr(0x6703F8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)       # @ 0x6703f8
G6707D0 = _SF64Arr(0x6707D0)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)       # @ 0x6707d0
F24EA9D8 = _SF64Arr(0x24EA9D8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)     # @ 0x24ea9d8
G65C418 = _SF64Arr(0x65C418)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)       # @ 0x65c418
T1DC3C18 = _SF64Arr(0x1DC3C18)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)     # @ 0x1dc3c18
T1DC3F38 = _F64Arr("T1DC3F38", base=0x1DC3F38)     # @ 0x1dc3f38

COLS10 = (0, 180, 360, 540, 720, 900, 1080, 1260, 1440, 1620)
COLS8 = (0, 180, 360, 540, 720, 900, 1080, 1260)
# negated-field sets for the 12-field record copy, per destination base
_REC_FIELDS = (0, 1999, 3998, 5997, 7996, 9995, 11994, 13993, 15992,
               17991, 19990, 21989)
_REC_NEG = {15992, 13993, 19990, 17991}


def _rec_copy(dst, dbase, sbase, sign_neg=True):
    """12-field record copy with the native negation set.

    dst[dbase + f] = (+/-)src[sbase + (f if f != 0 else -1999 offset
    handled by caller)] -- the -1999 field is folded into dbase/sbase by
    the call sites; here f ranges over _REC_FIELDS and the negation set
    is {15992,13993,19990,17991} (native FCHS sites)."""
    for f in _REC_FIELDS:
        v = T26738F8[sbase + f] if sbase is not None else None
        if f in _REC_NEG and sign_neg:
            dst[dbase + f] = -v
        else:
            dst[dbase + f] = v


def connectivity_table_repack() -> None:
    """Mirror of 0x441cfc..0x443609 (cdecl, void)."""
    # ---- zero fill of the 0x600024 table (45 rows x 4 cols x 10 banks)
    for k in range(45):
        for c in range(4):
            for col in (0, -180, -360, -540, -720, -900, -1080, -1440,
                        -1620, -1260):
                T600020[1 + k * 4 + c + col] = 0
    negative = DAT_026c5dc0[0] < 0                 # bVar19
    if negative:
        DAT_026c5dc0[0] = 0
    if negative or 0 < DAT_026c5dc0[0]:
        return
    rec_cursor_a = 0                               # local_44
    total_rows = G26C58E8[0]                       # local_10
    row_budget = 0                                 # local_8
    single_row = 1 if G26C58E8[0] < 1 else 0       # local_18
    elem_budget = 0                                # local_c
    row_no = 1                                     # local_14
    if single_row == 0:
        seg_cursor = 1                             # piVar9, cursor T26C5B4C
        rows_left = G26C58E8[0]                    # iVar2
        while 0 < rows_left:
            seg_end = T24E2E00[0]                  # iVar12
            if row_no != G26C58E8[0]:
                seg_end = T26C5B4C[seg_cursor + 1] - 1
            seg_end = (seg_end - T26C5B4C[seg_cursor]) + 1
            seg_elems = T24E2E00[T26C5B4C[seg_cursor]] * seg_end  # iVar5
            if T26C5B4C[seg_cursor + 0x4e] < 1:
                rec_cursor_a = rec_cursor_a + 2
                seg_end = seg_end * 2
                seg_elems = seg_elems * 2
            else:
                rec_cursor_a = rec_cursor_a + 1
            row_budget = seg_end + row_budget
            elem_budget = seg_elems + elem_budget
            row_no = row_no + 1
            seg_cursor = seg_cursor + 1
            rows_left = rows_left - 1
    if ((0xb4 < row_budget or 0x26 < rec_cursor_a)
            or (0xfa < G26080C0[0] * 2 or 3000 < DAT_026090fc[0] * 2)) \
            or not (elem_budget < 2000):
        # budget exceeded: emit the four counters and stop
        unit = [0]
        trace_open_record(unit, 0x42, 0x784ff00, T_0047AB20,
                          [rec_cursor_a], T_004837C8, 0)
        rec_cursor_a = row_budget
        trace_emit_record(unit, T_0047AB20, [rec_cursor_a])
        rec_cursor_a = elem_budget
        trace_emit_record(unit, T_0047AB20, [rec_cursor_a])
        elem_budget = G26080C0[0] * 2
        trace_emit_record(unit, T_0047AB20, [elem_budget])
        elem_budget = DAT_026090fc[0] * 2
        trace_emit_record(unit, T_0047AB18, [elem_budget])
        for_stop_message_builder(T_0047AB64, 0, 0x784ff00, 0, 0)
        return
    elem_budget = 0                                # local_c
    if single_row == 0:
        rows_left = G26C58E8[0]                    # iVar2
        for _r in range(rows_left):
            if T26C5BE8[1 + _r] != 0:              # piVar9 = 1 cursor
                elem_budget = elem_budget + 1
    row_index = G26C58E8[0]                        # local_14
    store_b = DAT_026c58e4[0]                      # local_48
    store_a = DAT_026c58e0[0]                      # local_40
    table_head = T24E2E00[0]                       # local_3c
    rec_cursor_a = DAT_026c58e0[0]                 # local_44
    remap_head = T26C5BE8[0]                       # local_4c
    run_cursor = 0                                 # local_50
    rows_left_outer = G26C58E8[0]                  # local_5c
    run_cursor_b = 0                               # local_54
    run_cursor_c = 0                               # local_58
    row_no = 1                                     # local_60
    if single_row == 0:
        mode_cell = G26080C4[0]                    # local_18v = *local_18
        seg_cursor = 1                             # local_64, cursor T26C5B4C
        while 0 < rows_left_outer:
            seg_elems = table_head                 # iVar12
            seg_start = T26C5B4C[seg_cursor]       # iVar2
            next_end = T24E2E00[0]                 # iVar5
            if row_no != G26C58E8[0]:
                next_end = T26C5B4C[seg_cursor + 1] - 1
            doubled = T26C5B4C[seg_cursor + 0x4e] != 1   # bVar19
            if doubled:
                DAT_006002fc[0] = rec_cursor_a + 1
                DAT_006002f8[0] = store_b + 1
            seg_count = (next_end - seg_start) + 1         # local_78
            recs_in_seg = 0                                # local_70
            if 0 < seg_count:
                flag_cursor = seg_start        # local_80, cursor G6341FC
                rec_cursor = seg_start         # local_88, T26738F8 elem
                sign_cursor = seg_start        # local_8c, cursor T1E05B00
                kind_cursor = seg_start        # local_84, cursor G66D21C
                t24_cursor = seg_start         # piVar9, cursor T24E2E00
                first_row = seg_start          # local_7c
                while 0 < seg_count:
                    next_end = T24E2E00[t24_cursor]
                    iVar11 = T24E2E00[t24_cursor + 180]
                    iVar13 = run_cursor + next_end
                    G6341FC[flag_cursor] = 0
                    if doubled:
                        table_head = table_head + 1
                        G6341FC[table_head] = 1
                        if first_row == seg_start:
                            DAT_006002f4[0] = table_head
                        T600020[table_head] = next_end
                        T600020[table_head + 180] = iVar11
                        T600020[table_head + 360] = T24E2E00[t24_cursor + 360]
                        T600020[table_head + 540] = T24E2E00[t24_cursor + 540]
                        T600020[table_head + 720] = T24E2E00[t24_cursor + 720]
                        T600020[table_head + 900] = T24E2E00[t24_cursor + 900]
                        T600020[table_head + 1080] = T24E2E00[t24_cursor + 1080]
                        T600020[table_head + 1260] = -T1E05B00[sign_cursor]
                        # native 0x5fe9a0 col (1440) <- piVar9[0x4ec] (col 1260)
                        T600020[table_head + 1440] = T24E2E00[t24_cursor + 1260]
                        T600020[table_head + 1620] = -G66D21C[kind_cursor]
                        T24E2E00[table_head] = next_end
                        T24E2E00[table_head + 180] = iVar11
                        T24E2E00[table_head + 360] = T24E2E00[t24_cursor + 360]
                        T24E2E00[table_head + 540] = T24E2E00[t24_cursor + 540]
                        T24E2E00[table_head + 720] = T24E2E00[t24_cursor + 720]
                        T24E2E00[table_head + 900] = T24E2E00[t24_cursor + 900]
                        T24E2E00[table_head + 1080] = T24E2E00[t24_cursor + 1080]
                        T24E2E00[table_head + 1260] = T24E2E00[t24_cursor + 1260]
                        # native stores -G66D21C at 0x66d21c + table_head*4
                        T1E05B00[table_head] = -T1E05B00[sign_cursor]
                        G66D21C[table_head] = -G66D21C[kind_cursor]
                        iVar16 = (iVar13 - (run_cursor + 1)) + 1
                        if 0 < iVar16:
                            plain_dst = run_cursor + 1  # puVar4, G2677770
                            kind3 = T24E2E00[t24_cursor + 360]   # iVar1
                            while 0 < iVar16:
                                if kind3 == 3:
                                    if mode_cell == 0:
                                        rec_cursor_a = rec_cursor_a + 1
                                        _rec12_neg_a(rec_cursor_a, plain_dst)
                                    else:
                                        store_a = store_a + 1
                                        _rec12_neg_b(store_a, plain_dst)
                                else:
                                    recs_in_seg = recs_in_seg + 1
                                    _rec12_plain(recs_in_seg, plain_dst)
                                store_a = store_a + 1
                                iVar16 = iVar16 - 1
                                plain_dst = plain_dst + 1
                        if DAT_026c58e4[0] != 0:
                            iVar16 = ((run_cursor_c + iVar11)
                                      - (run_cursor_c + 1)) + 1
                            if 0 < iVar16:
                                for k in range(iVar16):
                                    _bfly_b(store_b + 1 + k,
                                            run_cursor_c + 1 + k)
                            run_cursor_c = run_cursor_c + iVar11
                        if G66D21C[kind_cursor] != 0:
                            iVar16 = T24E2E00[t24_cursor + 1260]
                            if 0 < iVar16:
                                _bfly_c(table_head, rec_cursor, iVar16)
                    # LAB_004429e4
                    run_cursor = iVar13
                    if T1E05B00[sign_cursor] != 0:
                        elem_budget = elem_budget + 1
                        if T26C5B4C[seg_cursor + 0x4e] == 0:
                            T26C5B4C[seg_cursor + 0x27] = elem_budget
                        iVar13 = ((run_cursor_b + next_end)
                                  - (run_cursor_b + 1)) + 1
                        if 0 < iVar13:
                            for k in range(iVar13):
                                _bfly_d(remap_head + 1 + k,
                                        run_cursor_b + 1 + k)
                            run_cursor_b = run_cursor_b + next_end
                    doubled = T26C5B4C[seg_cursor + 0x4e] != 1
                    if not doubled:
                        run_cursor = run_cursor + next_end
                        if DAT_026c58e4[0] != 0:
                            run_cursor_c = run_cursor_c + iVar11
                        if T1E05B00[sign_cursor] != 0:
                            run_cursor_b = run_cursor_b + next_end
                    first_row = first_row + 1
                    flag_cursor = flag_cursor + 1
                    kind_cursor = kind_cursor + 1
                    rec_cursor = rec_cursor + 1
                    t24_cursor = t24_cursor + 1
                    sign_cursor = sign_cursor + 1
                    seg_count = seg_count - 1
            if T26C5B4C[seg_cursor + 0x4e] != 1:
                row_index = row_index + 1
                if mode_cell == 0:
                    G26080C0[row_index] = 0
                if mode_cell == 1:
                    G26080C0[row_index] = 2
                if mode_cell == 2:
                    G26080C0[row_index] = 1
                next_end = DAT_006002fc[0]
                seg_start = DAT_006002f8[0]
                T26C5980[row_index] = rec_cursor_a + DAT_006002fc[0] - 1
                G26C58E8[row_index] = next_end
                T26C5A18[row_index] = seg_start
                next_end = DAT_006002f4[0]
                seg_start = T600020[table_head + 180 + 1]  # (&DAT_005ffa84)[iVar12]
                T26C5AB0[row_index] = store_b
                T26C5B48[row_index] = next_end
                if seg_start == 1:
                    seg_start = mode_cell
                    next_end = table_head
                    if seg_start == 2:
                        next_end = table_head - 1
                    if seg_start == 1:
                        next_end = table_head - 1
                    if seg_start == 3:
                        next_end = next_end - 2
                    remap_count = next_end - seg_elems   # iVar12 = table_head at loop top
                    if 0 < remap_count:
                        iVar2 = (next_end - (seg_elems + 1)) + 1
                        sign_c = seg_elems            # local_88c, T1E05B00
                        t600_c = next_end             # piVar9c, T600020
                        rec_c = next_end              # local_80c, T26738F8
                        kind_c = seg_elems            # local_8cc, G66D21C
                        rec2_c = seg_elems            # local_90c, T26738F8
                        t24_c = seg_elems             # local_84c, T24E2E00
                        while 0 < remap_count:
                            next_end = 0
                            if 0 < iVar2:
                                sum_cursor = seg_elems + 1    # piVar15
                                iVar11 = iVar2
                                while 0 < iVar11:
                                    next_end = next_end + T600020[sum_cursor]
                                    sum_cursor = sum_cursor + 1
                                    iVar11 = iVar11 - 1
                            iVar11 = (next_end - T600020[t600_c]) + 1
                            next_end = (next_end - iVar11) + 1
                            if 0 < next_end:
                                for k in range(next_end):
                                    _remap(rec_cursor_a + 1 + k, iVar11 + k)
                            sign_c = sign_c + 1
                            T24E2E00[t24_c + 1] = T600020[t600_c]
                            kind_c = kind_c + 1
                            next_end = T600020[t600_c - 360]
                            T24E2E00[t24_c + 181] = T600020[t600_c - 180]
                            T24E2E00[t24_c + 361] = next_end
                            iVar11 = T600020[t600_c - 720]
                            T24E2E00[t24_c + 541] = T600020[t600_c - 540]
                            next_end = T600020[t600_c - 1080]
                            T24E2E00[t24_c + 721] = iVar11
                            iVar11 = T600020[t600_c - 1440]
                            T24E2E00[t24_c + 901] = next_end
                            next_end = T600020[t600_c - 1620]
                            T1E05B00[sign_c] = next_end
                            next_end = T600020[t600_c - 1440]
                            T1E05B00[kind_c] = iVar11
                            if 0 < next_end:
                                _bfly_e(rec_c, rec2_c, next_end)
                            iVar2 = iVar2 - 1
                            t600_c = t600_c - 1
                            rec_c = rec_c - 1
                            remap_count = remap_count - 1
                            rec2_c = rec2_c + 1
                            t24_c = t24_c + 1
                rec_cursor_a = store_a
            row_no = row_no + 1
            mode_cell = G26080C4[row_no - 1]   # *local_18 (advancing)
            seg_cursor = seg_cursor + 1
            rows_left_outer = rows_left_outer - 1
    DAT_026c58e4[0] = store_b
    DAT_026c58e0[0] = rec_cursor_a
    T26C5BE8[0] = remap_head
    T24E2E00[0] = table_head
    G26C58E8[0] = row_index
    unit = [0]
    trace_open_record(unit, 0x42, 0x784ff00, T_0047AB60, 0, T_0048378C, 0)
    return


# ---- butterfly helpers (address-verified, see header) --------------------
def _rec12_neg_a(r, s):
    # iVar1==3 && *local_18==0 arm (rec_cursor_a slot)
    G2677770[r] = T26738F8[s - 1999]
    G2687150[r] = T26738F8[s + 5997]
    G2696B30[r] = -T26738F8[s + 13993]
    T26738F8[r] = T26738F8[s]
    G26832D8[r] = T26738F8[s + 7996]
    G2692CB8[r] = -T26738F8[s + 15992]
    G267F460[r] = T26738F8[s + 1999]
    G268EE40[r] = T26738F8[s + 9995]
    G269E820[r] = -T26738F8[s + 17991]
    G267B5E8[r] = T26738F8[s + 3998]
    G268AFC8[r] = T26738F8[s + 11994]
    G269A9A8[r] = -T26738F8[s + 19990]


def _rec12_neg_b(r, s):
    # iVar1==3 && *local_18!=0 arm (store_a slot)
    T26738F8[r] = T26738F8[s]
    G26832D8[r] = T26738F8[s + 7996]
    G2692CB8[r] = -T26738F8[s + 15992]
    G2677770[r] = T26738F8[s - 1999]
    G2687150[r] = T26738F8[s + 5997]
    G2696B30[r] = -T26738F8[s + 13993]
    G267B5E8[r] = T26738F8[s + 3998]
    G268AFC8[r] = T26738F8[s + 11994]
    G269A9A8[r] = -T26738F8[s + 19990]
    G267F460[r] = T26738F8[s + 1999]
    G268EE40[r] = T26738F8[s + 9995]
    G269E820[r] = -T26738F8[s + 17991]


def _rec12_plain(r, s):
    G24FA6F8[r] = T26738F8[s]
    G24FB9B8[r] = T26738F8[s + 7996]
    G24FCC78[r] = -T26738F8[s + 15992]
    G24FDF38[r] = T26738F8[s - 1999]
    G24FF1F8[r] = T26738F8[s + 5997]
    G25004B8[r] = -T26738F8[s + 13993]
    G2501778[r] = T26738F8[s + 3998]
    G2502A38[r] = T26738F8[s + 11994]
    G2503CF8[r] = -T26738F8[s + 19990]
    G2504FB8[r] = T26738F8[s + 1999]
    G2506278[r] = T26738F8[s + 9995]
    G2507538[r] = -T26738F8[s + 17991]


_BFLY_B = ((1, 0, 1), (493, 492, 1), (985, 984, -1), (124, -123, 1),
           (616, 369, 1), (1108, 861, -1), (247, 246, 1), (739, 738, 1),
           (1231, 1230, -1), (370, 123, 1), (862, 615, 1), (1354, 1107, -1))


def _bfly_b(d, s):
    for df, sf, sg in _BFLY_B:
        G6703F8[d + df] = sg * G6707D0[s + sf]


_BFLY_C1 = (-720, 1980, 4680, -540, 2160, 4860, -360, 2340, 5040, -180,
            2520, 5220)
_BFLY_C_NEG = {-540, -360, -180, 5220}


def _bfly_c(table_head, rec_cursor, n):
    # dst streams F24EA9D8 element table_head (+0x2d0 for stream 2);
    # src G65C418 element rec_cursor; strides 0xb4.
    for k in range(n):
        for f in _BFLY_C1:
            v = G65C418[rec_cursor + k * 0xb4 + f]
            if f in _BFLY_C_NEG:
                v = -v
            F24EA9D8[table_head + k * 0xb4 + f] = v
            F24EA9D8[table_head + k * 0xb4 + 0x2d0 + f] = v


_BFLY_D1 = ((1, 0, 1), (401, 400, 1), (801, 800, -1), (101, -100, 1),
            (501, 300, 1), (901, 700, -1), (201, 200, 1), (601, 600, 1),
            (1001, 1000, -1), (301, 100, 1), (701, 500, 1), (1101, 900, -1))


def _bfly_d(d, s):
    for df, sf, sg in _BFLY_D1:
        T1DC3C18[d + df] = sg * T1DC3F38[s + sf]


_REMAP = ((1, 0), (7997, 600), (15993, 1200), (2000, 1800), (9996, 2400),
          (17992, 3000), (3999, 3600), (11995, 4200), (19991, 4800),
          (5998, 5400), (13994, 6000), (21990, 6600))


def _remap(d, s):
    # 0x442f20 loop: T26738F8[rec_cursor_a+1+k + df] = G24FA6F8[iVar11+k + sf]
    for df, sf in _REMAP:
        T26738F8[d + df] = G24FA6F8[s + sf]


_BFLY_E = ((0, 0, 1), (0xa8c, 0xa8c, 1), (0x1518, 0x1518, 1),
           (0xb4, 0xb4, 1), (0xb40, 0xb40, 1), (0x15cc, 0x15cc, 1),
           (0x168, 0x168, 1), (0xbf4, 0xbf4, 1), (0x1680, 0x1680, 1),
           (0x21c, 0x21c, 1), (0xca8, 0xca8, 1), (0x1734, 0x1734, 1))


def _bfly_e(rec_c, rec2_c, n):
    # 0x443380 loop: G65C418[rec2_c ...] -> F24EA9D8[rec_c ...],
    # stride 0xb4, same-element copies (no negation in this direction).
    for k in range(n):
        for df, sf, sg in _BFLY_E:
            F24EA9D8[rec_c + k * 0xb4 + df] = \
                G65C418[rec2_c + k * 0xb4 + sf]


FUN_00441cfc = connectivity_table_repack  # legacy alias


