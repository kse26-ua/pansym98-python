"""sections (section_profile_normalize_emit, FUN_0043fd18) — readable translation of
Pansym98.exe code at 0x43fd18.

Native address range: 0x43fd18 .. 0x440def (exclusive end), 4311
addresses, 131 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0043fd18()  [unknown; body shows
                   void FUN_0043fd18(void)]
Callers:           0x427070.
Callees:           FUN_00444f80 (0x444f80, forrtl WRITE entry, pending);
                   FUN_00452960 / FUN_00449050 / FUN_00452cd0 /
                   FUN_004495b0 (0x44xxxx / 0x452xxx Fortran runtime
                   entries, pending); FUN_004455e0 (0x4455e0, pending);
                   FUN_0044a58c (0x44a58c, pending).

Semantics:
  Section profile (airfoil table) read/normalize/emit stage.
    1. Reads the section mode/tables through the Fortran READ entry
       (0x449050) into the shared input_strip (0x24f8ad8) depending on
       io_mode (0x6754cc): mode-0 sign flips, mode-1 delta tables, mode-2
       direct butterfly-column reads.
    2. Packs the reversed/forward records into section_records
       (0x63f278, 40-element records; field 0 = x, field 4800 = y).
    3. Min/max scan -> minmax_index_out (0x652060); normalizes the x/y
       columns into [0,1] x [0,1] with the amplitude/rotation block
       (cos/sin of amplitude_scale / 0x47abe8).
    4. Optional butterfly symmetry normalization (amplitude parity check
       over the column pair, gated on the io flags and amplitude_scale).
    5. Emits the section report through the Fortran WRITE entry when
       verbose_level (0x26c5dc8) > 2.

Constants:         double@0x47ab50 = 0.0, double@0x47ab40 = 1.0,
                   double@0x47ab38 = 0.5, double@0x47ab10 = 1e-5,
                   0x47abd8/0x47abe0/0x47abe8/0x47ac08/0x47ac00 =
                   UNRESOLVED runtime values.
Translation notes (preserved verbatim from the raw translation):
- The big I/O blocks are Fortran runtime call sequences
  (FUN_00449050 = READ entry, FUN_004495b0 = WRITE); the 1.507e-297
  "constants" are raw 8-byte descriptors decoded as
  _Pair8(lo=1, hi=0x24f8ae0/0x24f8ea0/0x24f9260/0x24f9620/0x24f99e0)
  (decoded with struct; see tools history) -- modelled as _Pair8.
- Table model: section_records @ 0x63f278 (40-elem-stride records; the
  copy loops write section_records[fc0 + 40*(r+1) + {0,4800}]);
  0x63f3b8 = section_records+40 (the min/max scans walk
  section_records[fc0 + 40 + 40*r], +0x28 elem per step -- BYTE offsets
  0x140 verified in the listing).  section_slot @ 0x651fc0 is an int
  table whose element [0] IS DAT_00651fc0 (live view below); minmax_index_out
  (0x652060) / record_count_out (0x652100) int tables.  butterfly_a
  @ 0x648878 and butterfly_b @ 0x6489b8 hold the butterfly pair columns
  (both 40-elem records).
- local_c / local_5c / local_4c slot repacks are _Pair8 (lo/hi dwords).
- fVar13 clamp (pseudo line 396): `fVar13 < 1e-5 -> 1.0` (FCOMP idiom;
  not independently re-verified this iteration -- routine rendering
  kept per Ghidra).
- UNRESOLVED: (1) the 4x-unrolled butterfly block (pseudo lines
  484-512): the .asm.txt within-block offsets could not be fully
  reconciled with Ghidra's unrolled rendering (strides -160/+160 elem)
  from the unannotated listing; Ghidra's structure is complete and
  consistent with the scalar tail and was translated -- flagged for a
  future address-annotated check.  (2) values of 0x47abd8 / 0x47abe0 /
  0x47abe8 / 0x47ac00 / 0x47ac08.
- float10 modelled as binary64.
- Polish note: the raw translation carried a redundant first pass of the
  section_records copy loop (a draft that wrote only field 0/4800 of
  each record and was immediately rewritten, final values identical, by
  the full literal pass below); that dead first pass is folded away here
  — the final memory state is unchanged.


Moved from the flat ``port_sync/FUN_0043fd18.py`` to
``pansym/geometry/sections.py`` (deep-refactor step 23,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043fd18.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.cells import SharedF64Arr as _SF64Arr  # VERIFY-stage shared native-cell store
import math
import struct
from typing import Dict, List
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050  # native 0x449050 (pending, READ)
except ImportError:
    def FUN_00449050(*args):
        raise NotImplementedError("FUN_00449050 (0x449050) is a pending export")
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0  # native 0x4495b0 (pending, WRITE)
except ImportError:
    def FUN_004495b0(*args):
        raise NotImplementedError("FUN_004495b0 (0x4495b0) is a pending export")
try:
    from pansym.runtime.forrtl.wseq_write_acquire import FUN_00452960  # native 0x452960 (pending)
except ImportError:
    def FUN_00452960(*args):
        raise NotImplementedError("FUN_00452960 (0x452960) is a pending export")
try:
    from pansym.runtime.forrtl.wseq_record_emit_engine import FUN_00452cd0  # native 0x452cd0 (pending)
except ImportError:
    def FUN_00452cd0(*args):
        raise NotImplementedError("FUN_00452cd0 (0x452cd0) is a pending export")
try:
    from pansym.native.substring_search import FUN_0044a58c  # native 0x44a58c (pending)
except ImportError:
    def FUN_0044a58c(*args):
        raise NotImplementedError("FUN_0044a58c (0x44a58c) is a pending export")
try:
    from pansym.runtime.forrtl.write_record_value import FUN_004455e0  # native 0x4455e0 (pending)
except ImportError:
    def FUN_004455e0(*args):
        raise NotImplementedError("FUN_004455e0 (0x4455e0) is a pending export")
try:
    from pansym.runtime.forrtl.formatted_write import FUN_00444f80  # native 0x444f80 (pending)
except ImportError:
    def FUN_00444f80(*args):
        raise NotImplementedError("FUN_00444f80 (0x444f80) is a pending export")

C_ZERO = 0.0             # double @ 0x47ab50
C_ONE = 1.0              # double @ 0x47ab40
C_HALF = 0.5             # double @ 0x47ab38
C_1EM5 = 1e-05           # double @ 0x47ab10
C_47ABD8 = 0.0           # double @ 0x47abd8 (UNRESOLVED)
C_47ABE0 = 0.0           # double @ 0x47abe0 (UNRESOLVED)
C_47ABE8 = 1.0           # double @ 0x47abe8 (UNRESOLVED)
C_47AC00 = 0.0           # double @ 0x47ac00 (UNRESOLVED)
C_47AC08 = 0.0           # double @ 0x47ac08 (UNRESOLVED)


class _Ref:
    """Opaque native address marker (format descriptor / label / dstring).

    Mirrors the FUN_004018c8 convention: I/O entries read `.addr` to
    materialise cursor cells, or forward the marker to the runtime.
    """
    __slots__ = ("addr", "note")

    def __init__(self, addr, note=""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return "_Ref(0x%08x)" % self.addr

FMT_0047AB80 = _Ref(0x47ab80)
FMT_0047AB60 = _Ref(0x47ab60)
FMT_0047ABA8 = _Ref(0x47aba8)
FMT_0047AB18 = _Ref(0x47ab18)
FMT_0047AB20 = _Ref(0x47ab20)
FMT_0047ABB8 = _Ref(0x47abb8)
FMT_0047ABD0 = _Ref(0x47abd0)
FMT_0047ABF8 = _Ref(0x47abf8)
FMT_0047ABF0 = _Ref(0x47abf0)
for _t in ("0048364c", "00483658", "00483584", "00483664", "00483670",
           "0048367c", "00483688", "00483694", "004836a0", "004836ac",
           "004836b8", "004836c4", "004835c0", "0048362c", "004834ec",
           "00483524"):
    globals()["FMT_" + _t] = _Ref(int(_t, 16))
    # raw-translation call sites spell some of these with uppercase hex
    # digits (e.g. FMT_0048364C); register the alias spelling too.
    globals()["FMT_" + _t.upper()] = globals()["FMT_" + _t]


class _F64:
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
    """One signed 32-bit global slot; models a dword global.  When `addr`
    is given the slot is arena-backed: reads/writes go through the
    image arena at that native address (the global aliases memory that
    the I/O dispatch writes, e.g. read_count @ 0x6754d4 is card int[5])."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value: int = 0, addr: int = None):
        self._v = value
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
        v &= 0xFFFFFFFF
        return v - 0x100000000 if v & 0x80000000 else v

    def _write(self, v):
        self._v = v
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
class _F64Arr:
    """Array of float64 slots.  When `base` (a native address) is given,
    the array is arena-backed: element i lives at base + i*8 in the image
    arena, so I/O dispatch writes into those addresses are visible here
    (input_strip / section_records alias memory the runtime reads and
    writes through raw pointers)."""

    __slots__ = ("name", "cells", "_base")

    def __init__(self, name: str, base: int = None):
        self.name = name
        self.cells: Dict[int, float] = {}
        self._base = base

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx: int) -> float:
        if self._base is not None:
            import struct as _st
            a = self._arena()
            off = (self._base + idx * 8) & 0xFFFFFFFF
            b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
            return _st.unpack("<d", b)[0]
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float):
        if self._base is not None:
            import struct as _st
            a = self._arena()
            off = (self._base + idx * 8) & 0xFFFFFFFF
            for k, bb in enumerate(_st.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb
            return
        self.cells[idx] = float(v)


class _I32Arr:
    """Sparse int32 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*4 in the image
    arena, so writes here are visible to sibling modules bound at the same
    native addresses (e.g. FUN_0042b357's panel_record_counts @ 0x652060)."""
    __slots__ = ("name", "cells", "_base")

    def __init__(self, name: str, base: int = None):
        self.name = name
        self.cells: Dict[int, int] = {}
        self._base = base

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx: int) -> int:
        if self._base is not None:
            a = self._arena()
            off = (self._base + idx * 4) & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            v &= 0xFFFFFFFF
            return v - 0x100000000 if v & 0x80000000 else v
        return self.cells.get(idx, 0)

    def __setitem__(self, idx: int, v: int):
        if self._base is not None:
            a = self._arena()
            off = (self._base + idx * 4) & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self.cells[idx] = int(v)


class _Pair8:
    """One 8-byte slot viewed as two dwords (lo, hi)."""

    __slots__ = ("lo", "hi")

    def __init__(self, lo: int = 0, hi: int = 0):
        self.lo = lo
        self.hi = hi


section_records = _F64Arr("section_records", base=0x63F278)  # @ 0x63f278 (40-elem records)
minmax_index_out = _I32Arr("minmax_index_out", base=0x652060)  # @ 0x652060
record_count_out = _I32Arr("record_count_out", base=0x652100)  # @ 0x652100
section_slot = _I32Arr("section_slot", base=0x651FC0)  # @ 0x651fc0 (int table; [0]
                                 # aliases the scalar below)
butterfly_a = _F64Arr("butterfly_a", base=0x648878)  # @ 0x648878
butterfly_b = _F64Arr("butterfly_b", base=0x6489B8)  # @ 0x6489b8
input_strip = _SF64Arr(0x24F8AD8)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x24f8ad8 (shared strip;
                                 # views 0x24f8ae0=[1+k], 0x24f8ea0=[601+k],
                                 # 0x24f9260=[1201+k], 0x24f9620=[1801+k],
                                 # 0x24f99e0=[2401+k])


class _Cell0:
    """Live view of section_slot[0] (the scalar DAT_00651fc0)."""

    __slots__ = ()

    @property
    def value(self) -> int:
        return section_slot[0]

    @value.setter
    def value(self, v: int):
        section_slot[0] = v


section_index = _Cell0()         # @ 0x651fc0
io_mode = _I32(addr=0x6754CC)      # @ 0x6754cc (card int[3])
read_count = _I32(addr=0x6754D4)   # @ 0x6754d4 (card int[5])
sign_mode = _I32(addr=0x6754D8)    # @ 0x6754d8 (card int[6])
extra_io_flag = _I32(addr=0x6754E0)  # @ 0x6754e0 (card int[8])
aux_io_flag = _I32(addr=0x6754DC)      # @ 0x6754dc (card int[7])
aux_read_flag = _I32(addr=0x6754E0)    # @ 0x6754e0 (alias family; raw reused
                                 # iVar2 = DAT_006754e0)
section_number = _I32(addr=0x6754C8)   # @ 0x6754c8 (card int[2]; arena-backed:
                                 # indexes section_slot/minmax/count tables)
verbose_level = _I32(addr=0x26C5DC8)   # @ 0x26c5dc8
amplitude_scale = _SF64(0x600310)         # @ 0x600310 (arena-backed: shared native cell)


def _token(ptr: int) -> _Pair8:
    # 8-byte descriptor _Pair8(lo=1, hi=ptr) passed by reference.
    return _Pair8(1, ptr)


def section_profile_normalize_emit() -> None:
    """Native 0x43fd18..0x440dee.  See module docstring for semantics."""
    from pansym import trace as _trace
    if _trace.enabled('PANSYM_STRIP_TRACE'):
        with open('stm_trace.log', 'a') as _f:
            _f.write(('strip ENTER: sidx=%d mode=%d sign=%d count=%d aux=%d auxio=%d' + chr(10)) % (
                section_number.value, io_mode.value, sign_mode.value, read_count.value,
                aux_read_flag.value, aux_io_flag.value))
    section_index.value = section_number.value
    record_count_out[section_number.value] = sign_mode.value
    io_stat = [0]
    slot = _Pair8(0x50, 0x600318)          # 0x60031800000050
    fVar13 = FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB80,
                          [slot], FMT_0048364C)
    if io_mode.value == 0:
        # native (asm 0x43fd84-0x43fd9a / 0x43fda2-0x43fdb8):
        # EAX=6 (needle len), ECX=0x50 (haystack len), ESI=0x600318 (card
        # buffer), EDI=0x47ac14 / 0x47ac0c (needle strings)
        token = FUN_0044a58c(0x50, 6, _Ref(0x600318), _Ref(0x47AC14))
        token = token + 1
        if token == 0:
            token = FUN_0044a58c(0x50, 6, _Ref(0x600318), _Ref(0x47AC0C))
            token = token + 1
        if token == 0:
            io_stat[0] = 0
            FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                         FMT_00483658)
            clamped_count = read_count.value
            if read_count.value < 0:
                clamped_count = 0
            io_stat[0] = 0
            tok_a = [1, 0x24f8ae0, 1, clamped_count, 8]  # 20-byte dope vector
            # (native stack slot {ndim=1, ptr, lo=1, hi=count, stride=8})
            slot_b = 1
            slot_c = _Pair8(8, 0)
            FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047ABA8,
                         [tok_a], FMT_00483584)
            from pansym import trace as _trace
            if _trace.enabled('PANSYM_STRIP_TRACE'):
                with open('stm_trace.log', 'a') as _f:
                    _f.write(('tok_a done: cnt=%d strip1=%r strip30=%r rc=%d' + chr(10)) % (
                        clamped_count, input_strip[1], input_strip[30], read_count.value))
            io_stat[0] = 0
            FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                         FMT_00483664)
            clamped_count = read_count.value
            if read_count.value < 0:
                clamped_count = 0
            io_stat[0] = 0
            tok_b = [1, 0x24f8ea0, 1, clamped_count, 8]  # 20-byte dope vector
            slot_b = 1
            slot_c = _Pair8(8, slot_c.hi)
            fVar13 = FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047ABA8,
                                  [tok_b], FMT_00483584)
            if sign_mode.value == 1:
                if 0 < read_count.value:
                    base = 121                    # &DAT_024f8ea0 (elem (0x24f8ea0-0x24f8ad8)/8 = 121)
                    for r in range(read_count.value):
                        input_strip[base + r + 120] = -input_strip[base + r]
            else:
                io_stat[0] = 0
                FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                             FMT_00483670)
                clamped_count = read_count.value
                if read_count.value < 0:
                    clamped_count = 0
                io_stat[0] = 0
                tok_c = [1, 0x24f9260, 1, clamped_count, 8]  # 20-byte dope vector
                slot_b = 1
                slot_c = _Pair8(8, slot_c.hi)
                fVar13 = FUN_00449050(io_stat, 0x21, 0x784ff00,
                                      FMT_0047ABA8, [tok_c], FMT_00483584)
        else:
            io_stat[0] = 0
            FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                         FMT_0048367C)
            io_stat[0] = 0
            FUN_00452960(io_stat, 0x21, 0x784ff00, FMT_0047AC08, 0)
            if 0 < read_count.value:
                base = 1                          # &DAT_024f8ae0
                for r in range(read_count.value):
                    slot = _Pair8(8, 0x24f8ae0 + r * 8)
                    FUN_00452cd0(io_stat, FMT_0047AC00, [slot])
                    slot = _Pair8(8, 0x24f8ae0 + (r + 120) * 8)
                    FUN_00452cd0(io_stat, FMT_0047AC00, [slot])
                    slot = _Pair8(8, 0x24f8ae0 + (r + 240) * 8)
                    FUN_00452cd0(io_stat, FMT_0047AC00, [slot])
            fVar13 = FUN_00452cd0(io_stat, FMT_0047AB60, 0)
    # LAB_004400fd
    if io_mode.value == 1:
        io_stat[0] = 0
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                     FMT_00483688)
        clamped_count = read_count.value
        if read_count.value < 0:
            clamped_count = 0
        io_stat[0] = 0
        tok_d = [1, 0x24f8ae0, 1, clamped_count, 8]  # 20-byte dope vector
        slot_b = 1
        slot_c = _Pair8(8, 0)
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047ABA8, [tok_d],
                     FMT_00483584)
        io_stat[0] = 0
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                     FMT_00483694)
        clamped_count = read_count.value
        if read_count.value < 0:
            clamped_count = 0
        io_stat[0] = 0
        tok_e = [1, 0x24f9620, 1, clamped_count, 8]  # 20-byte dope vector
        slot_b = 1
        slot_c = _Pair8(8, 0)
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047ABA8, [tok_e],
                     FMT_00483584)
        io_stat[0] = 0
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                     FMT_004836A0)
        clamped_count = read_count.value
        if read_count.value < 0:
            clamped_count = 0
        io_stat[0] = 0
        tok_f = [1, 0x24f99e0, 1, clamped_count, 8]  # 20-byte dope vector
        slot_b = 1
        slot_c = _Pair8(8, slot_c.hi)
        fVar13 = FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047ABA8,
                              [tok_f], FMT_00483584)
        if 0 < read_count.value:
            base = 481                        # &DAT_024f99e0 (elem (0x24f99e0-0x24f8ad8)/8 = 481)
            for r in range(read_count.value):
                input_strip[base + r - 240] = input_strip[base + r - 120] - \
                    input_strip[base + r]
                input_strip[base + r - 360] = input_strip[base + r - 120] + \
                    input_strip[base + r]
    from pansym import trace as _trace
    if _trace.enabled('PANSYM_STRIP_TRACE'):
        with open('stm_trace.log', 'a') as _f:
            _f.write(('after-reads: strip1=%r strip30=%r strip121=%r strip241=%r' + chr(10)) % (
                input_strip[1], input_strip[30], input_strip[121], input_strip[241]))
    # LAB_0044037c
    token = read_count.value
    if io_mode.value == 2:
        io_stat[0] = 0
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                     FMT_004836AC)
        clamped_count = read_count.value
        if read_count.value < 0:
            clamped_count = 0
        io_stat[0] = 0
        tok_g = _Pair8(1, 0x63f3b8 + section_index.value * 8)
        slot_b = 1
        slot_c = _Pair8(0x140, 0)
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047ABA8, [tok_g],
                     FMT_00483584)
        io_stat[0] = 0
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                     FMT_004836B8)
        clamped_count = read_count.value
        if read_count.value < 0:
            clamped_count = 0
        io_stat[0] = 0
        tok_h = _Pair8(1, 0x6489b8 + section_index.value * 8)
        slot_b = 1
        slot_c = _Pair8(0x140, slot_c.hi)
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047ABA8, [tok_h],
                     FMT_00483584)
        packed = token
    else:
        # pack the reversed/forward records (literal translation of the
        # unrolled x4 + tail copy; a redundant draft pass present in the
        # raw was folded away — see header)
        packed = 0
        if 0 < read_count.value:
            d4 = read_count.value
            fc0 = section_index.value
            r = 0
            while r < d4:
                src = d4 - r               # puVar7 walks downward
                section_records[fc0 + 40 * (packed + 1)] = input_strip[src]
                section_records[fc0 + 40 * (packed + 1) + 4800] = \
                    input_strip[src + 240]
                if r + 1 < d4:
                    section_records[fc0 + 40 * (packed + 2)] = \
                        input_strip[src - 1]
                    section_records[fc0 + 40 * (packed + 2) + 4800] = \
                        input_strip[src - 1 + 240]
                if r + 2 < d4:
                    section_records[fc0 + 40 * (packed + 3)] = \
                        input_strip[src - 2]
                    section_records[fc0 + 40 * (packed + 3) + 4800] = \
                        input_strip[src - 2 + 240]
                if r + 3 < d4:
                    section_records[fc0 + 40 * (packed + 4)] = \
                        input_strip[src - 3]
                    section_records[fc0 + 40 * (packed + 4) + 4800] = \
                        input_strip[src - 3 + 240]
                r += 4
                # native 0x440414..0x440443: the x4 body is followed by a
                # single-step tail (INC ESI per remaining item), so the
                # packed count tracks WRITES, not iterations (a plain += 4
                # overshoots when read_count % 4 != 0, leaving unwritten
                # garbage slots that later get dumped as extra rows).
                packed += min(4, d4 - (r - 4))
        # LAB_00440445
        from pansym import trace as _trace
        if _trace.enabled('PANSYM_STRIP_TRACE'):
            with open('stm_trace.log', 'a') as _f:
                _f.write(('pack1: fc0=%d packed=%d sec41=%r sec81=%r strip30=%r strip1=%r' + chr(10)) % (
                    fc0, packed, section_records[fc0 + 40], section_records[fc0 + 80], input_strip[30], input_strip[1]))
        token = token + -1
        if 0 < token:
            fc0 = section_index.value
            for r in range(token):
                section_records[fc0 + 40 * (packed + 1)] = input_strip[2 + r]
                section_records[fc0 + 40 * (packed + 1) + 4800] = \
                    input_strip[2 + r + 120]
                packed += 1
    from pansym import trace as _trace
    if _trace.enabled('PANSYM_STRIP_TRACE'):
        with open('stm_trace.log', 'a') as _f:
            _f.write(('post-loop2: x[1..8]=%r x[28..31]=%r y[121..124]=%r z[241..244]=%r' + chr(10)) % (
                [input_strip[i] for i in range(1, 9)],
                [input_strip[i] for i in range(28, 32)],
                [input_strip[i] for i in range(121, 125)],
                [input_strip[i] for i in range(241, 245)]))
    # LAB_00440645
    from pansym import trace as _trace
    if _trace.enabled('PANSYM_STRIP_TRACE'):
        with open('stm_trace.log', 'a') as _f:
            _f.write(('strip: mode=%d sign=%d count=%d packed=%d sidx=%d' + chr(10)) % (
                io_mode.value, sign_mode.value, read_count.value, packed, section_index.value))
            _f.write(('strip: in1=%r in121=%r in241=%r' + chr(10)) % (
                [input_strip[i] for i in range(1, 7)],
                [input_strip[121 + i] for i in range(6)],
                [input_strip[241 + i] for i in range(6)]))
            _f.write(('strip: sec40=%r' + chr(10)) % ([section_records[section_index.value + 40 + i] for i in range(6)],))
    extra_flag = aux_read_flag.value      # iVar2 = *(int*)0x6754e0
    byte_off = section_index.value * 8
    scan_i = 1
    run_i = 1
    count_slot = _Pair8(packed, 0x63f3c0 + byte_off)   # CONCAT44(ptr, count)
    fc0 = section_index.value
    col_max = section_records[fc0 + 40]                # &0x63f3b8 + byte_off
    col_min = section_records[fc0 + 40]
    has_records = 1 if packed < 1 else 0
    if has_records == 0:
        for r in range(packed):
            cand = section_records[fc0 + 40 + 40 * r]
            if col_max <= cand:
                col_max = cand
            if cand <= col_min:
                scan_i = run_i
                col_min = cand
            run_i = run_i + 1
    col_span = col_max - col_min
    minmax_index_out[section_index.value] = scan_i
    scale_x = C_ONE
    rot_sin = C_ZERO
    rot_cos = C_ZERO
    if aux_io_flag.value != 0 or extra_flag != 0:
        val_a = C_ZERO
        val_b = C_ZERO
        io_stat[0] = 0
        val_c = C_ONE
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047AB60, 0,
                     FMT_004836C4)
        io_list = [[val_c]]
        io_stat[0] = 0
        FUN_00449050(io_stat, 0x21, 0x784ff00, FMT_0047ABF8, io_list,
                     FMT_00483584)
        io_list[0] = [val_b]
        FUN_004495b0(io_stat, FMT_0047ABF8, io_list)
        io_list[0] = [val_a]
        FUN_004495b0(io_stat, FMT_0047ABF8, io_list)
        io_list[0] = [amplitude_scale]
        FUN_004495b0(io_stat, FMT_0047ABF0, io_list)
        rot_cos = -val_a
        scale_x = val_c
        rot_sin = val_b
        clamp = C_1EM5
        if (scale_x == scale_x and clamp == clamp) and \
                (scale_x < clamp) != (scale_x == clamp):
            scale_x = C_ONE
    byte_off = section_index.value * 8
    cos_a = math.cos(rot_cos / C_47ABE8)
    sin_a = math.sin(rot_cos / C_47ABE8)
    # NO sin/cos swap here (cycle 20, evidence-captured): the native x87
    # slot that feeds the (nx - SLOT) sub/add pair in the x-chain keeps
    # rot_sin = val_b (+0.0 on the whole oracle), NOT cos_a; the earlier
    # `rot_cos = sin_a; rot_sin = cos_a` swap made the chain
    # ((nx-1.0)*1.0+1.0)-(+0.0), which is NOT the identity in f64 and
    # perturbed 44/118 record x-values by 1 ULP (e.g. 0.4191 ->
    # 0.41910000000000003, native store captured = literal 0.4191).
    # Native ground truth: cdb stack capture at 0x440867 (validation/
    # debug/outchain_xfm_20261126/out_loop_stack.log) shows the slots
    # (Z=+0.0, cos=1.0, sin=-0.0) and the store at 0x440871 = nx exactly;
    # write watch on record qword 0x6407c0 (out_record_watch.log) shows
    # all three native writes = 0x3fdad288ce703afb.
    if has_records == 0:
        fc0 = section_index.value
        for r in range(count_slot.lo):
            b = fc0 + 40 + 40 * r
            nx = (section_records[b] - col_min) / col_span
            ny = (scale_x * section_records[b + 4800]) / col_span
            in_ST5 = ny * sin_a
            section_records[b] = ((nx - rot_sin) * cos_a + rot_sin) - in_ST5
            ny = cos_a * ny
            section_records[b + 4800] = (nx - rot_sin) * sin_a + ny
    col_max = section_records[fc0 + 40]
    packed = 1
    cos_a = section_records[fc0 + 40]
    scan_i = 1
    if has_records == 0:
        for r in range(count_slot.lo):
            b = fc0 + 40 + 40 * r
            cand = section_records[b]
            if col_max <= cand:
                col_max = cand
            if cand <= cos_a:
                packed = scan_i
                cos_a = cand
            scan_i = scan_i + 1
    col_max = col_max - cos_a
    minmax_index_out[section_index.value] = packed
    if has_records == 0:
        for r in range(count_slot.lo):
            b = fc0 + 40 + 40 * r
            cand = (section_records[b] - cos_a) / col_max
            ny = (section_records[b + 4800] * C_ONE) / col_max
            in_ST5 = ny * C_ZERO
            section_records[b] = ((cand - C_ZERO) * C_ONE + C_ZERO) - in_ST5
            ny = C_ONE * ny
            section_records[b + 4800] = (cand - C_ZERO) * C_ZERO + ny
    dVar1 = amplitude_scale.value
    section_slot[section_index.value] = count_slot.lo
    if (aux_io_flag.value != 1 and aux_read_flag.value != 1) or \
            dVar1 <= C_ZERO:
        pass    # goto LAB_00440be2
    else:
        parity_max = C_47ABE0
        half = count_slot.lo >> 1
        if 0 < half:
            fc0 = section_index.value
            n = count_slot.lo
            for r in range(half):
                diff = abs(butterfly_b[fc0 + 40 * r] -
                           butterfly_a[fc0 + 40 * (n - r)])
                if parity_max < diff:
                    parity_max = diff
        parity_max = (amplitude_scale.value / C_47ABD8) / parity_max
        if 0 < half:
            fc0 = section_index.value
            n = count_slot.lo
            for r in range(half):
                a_i = fc0 + 40 * (n - r)      # butterfly_a side
                b_i = fc0 + 40 * r            # butterfly_b side
                sum_ab = (butterfly_a[a_i] + butterfly_b[b_i]) * C_HALF
                dif_ab = (butterfly_a[a_i] - butterfly_b[b_i]) * C_HALF \
                    * parity_max
                butterfly_b[b_i] = sum_ab - dif_ab
                butterfly_a[a_i] = sum_ab + dif_ab
        amplitude_scale.value = C_ZERO
    # LAB_00440be2
    if 2 < verbose_level.value:
        slot = _Pair8(section_index.value, slot.hi)
        io_stat[0] = 0
        FUN_00444f80(io_stat, 0x42, 0x784ff00, FMT_0047AB18, [slot],
                     FMT_004835C0, 0)
        io_stat[0] = 0
        FUN_00444f80(io_stat, 0x42, 0x784ff00, FMT_0047AB60, 0,
                     FMT_0048362C, 0)
        row_i = 1
        if has_records == 0:
            byte_i = 0x140
            rows_left = count_slot.lo
            fc0 = section_index.value
            slot_hi = slot.hi         # hi dword is loop-invariant (native
                                      # stack slot keeps the token pointer)
            while True:
                slot = _Pair8(row_i, slot_hi)
                io_stat[0] = 0
                FUN_00444f80(io_stat, 0x42, 0x784ff00, FMT_0047AB20,
                             [slot], FMT_004834EC, 0)
                # 8-byte double slots passed by reference (native reads
                # the slot's current 8 bytes); staged via the descriptor
                # bridge as dword bit-patterns (floats would stage as 0)
                import struct as _st_f64
                _xv = section_records[fc0 + byte_i // 8]
                _xb = _st_f64.unpack("<II", _st_f64.pack("<d", _xv))
                slot = [_xb[0], _xb[1]]
                FUN_004455e0(io_stat, FMT_0047ABB8, slot)
                _yv = butterfly_a[fc0 + byte_i // 8]
                _yb = _st_f64.unpack("<II", _st_f64.pack("<d", _yv))
                slot = [_yb[0], _yb[1]]
                FUN_004455e0(io_stat, FMT_0047ABD0, slot)
                row_i = row_i + 1
                byte_i = byte_i + 0x140
                rows_left = rows_left + -1
                if not (0 < rows_left):
                    break
            slot = _Pair8(section_index.value, slot_hi)
        io_stat[0] = 0
        FUN_00444f80(io_stat, 0x42, 0x784ff00, FMT_0047AB20, [slot],
                     FMT_00483524, 0)
        slot = _Pair8(section_slot[section_index.value], slot.hi)
        FUN_004455e0(io_stat, FMT_0047AB20, [slot])
        slot = _Pair8(minmax_index_out[section_index.value], slot.hi)
        FUN_004455e0(io_stat, FMT_0047AB20, [slot])
        slot = _Pair8(record_count_out[section_index.value], slot.hi)
        fVar13 = FUN_004455e0(io_stat, FMT_0047AB18, [slot])
    return


FUN_0043fd18 = section_profile_normalize_emit  # legacy alias
