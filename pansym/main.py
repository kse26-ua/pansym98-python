"""main (panel_aero_calc_main, FUN_004018c8) — literal Python translation of Pansym98.exe code at 0x4018c8.

Native address range: 0x4018c8 .. 0x404db4 (non-contiguous: 0x4018c8-0x4049c7,
0x4049cb-0x404bcb, 0x404bcf-0x404db4), 13543 bytes, 177 basic blocks
(Ghidra 12.2, body 0x4018c8-0x404db4).
Native signature:  void FUN_004018c8(void)   [cdecl, no args; caller cleans 0]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xf4; PUSH EBX/ESI/EDI
                   (large EBP-relative locals; repeated in-function alloca
                   stack probes reserve temporary buffers below EBP-0x100)
Globals touched:   see "Globals" section below. This is the panel-method main
                   program: unit descriptors and format strings at 0x47aXXX /
                   0x47eXXX, control block at 0x48b7XX, panel/geometry arrays
                   and scalars at 0x26XXXX.
Calls:             0x401000, 0x401804, 0x401862, 0x404db8, 0x406104, 0x406af4,
                   0x408ab2, 0x40f664, 0x41062a, 0x4223f8, 0x424732, 0x42558c,
                   0x4267a4, 0x426c35, 0x427070, 0x444f80, 0x4455e0, 0x448d90,
                   0x448e00, 0x448f80, 0x449010, 0x449050, 0x4495b0, 0x44a58c,
                   0x44a5ec, 0x44a705, 0x44a80d, 0x44a820, 0x44bd70, 0x44bd90,
                   0x44c058, 0x44c790, 0x44cde0, 0x44ebd0, 0x44ee30
                   (0x44ee30 is hasNoReturn: STOP/exit path)
Caller:            FUN_004789a0 (0x4789a0)

Translation notes (conventions used throughout):
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- Fortran runtime I/O (Watcom register+stack convention): formatted_write
  formatted WRITE, read_list_item/read_list_value list-directed READ items,
  io_open_unit open/query unit, io_query_unit unit query, inquire_unit INQUIRE,
  write_unit_string/write_unit_int write values/strings, io_close_unit close. Where
  the Ghidra pseudocode dropped argument lists, they were reconstructed from
  the listing (push order reversed = cdecl argument order). Iolist records
  (3-dword {len,addr,0} groups) are modelled as plain Python lists.
- The trace family trace_hook_a/trace_hook_b/trace_hook_c/trace_hook_d takes
  its arguments in registers (EAX/ECX/EDX/ESI/EDI). They are called below with
  the register values as positional arguments in the order EAX, ECX, EDX, ESI,
  EDI (only the registers actually loaded at the call site are passed), and
  the native fake return address (a source-line id) is preserved in a comment.
- The alloca sequences (LEA EDX,[EBP-0x100]; probe loop SUB 0x1000 / TEST /
  JG; MOV ESP,EDX) only reserve stack; the Ghidra "for (uVar4 = n+10 & ~7 ...)
  puVar7 = puVar7 - 0x1000" loops have no semantic effect and are rendered as
  comments. Each is followed by a call whose native return address (written
  into the freshly allocated slot by the CALL itself) is noted.
- 8-byte stack slots are modelled by _Q (lo/hi dwords plus an f64 view);
  "(double)CONCAT44(a,b)" == _Q with hi=a, lo=b (Ghidra CONCAT44(hi,lo)).
- x87: native code keeps intermediates in 80-bit extended precision; Python
  floats are binary64, so results of the FPU accumulation chains (min-search
  loops, trig block) can differ in the last ulp from the native 80-bit
  computation. This is flagged with "80-bit" comments at each site.
- runtime_stop (STOP) is modelled as "call, then return" (documented choice:
  control never returns to the native caller; raising SystemExit would also
  be valid but the call is kept so the translation stays a call site).
- UNRESOLVED items are flagged inline with address and both readings.
- Control flow verified against the listing at the three tricky spots: the
  0x402053 rewind do-while repeats while READ == -1 and the 0x402108 block
  below it runs once; the 0x4044e2 stop test jumps to 0x404bcf on equality;
  the 0x404874-0x4048a7 inner-loop tail is a three-way branch
  (80c0==0 -> inner head 0x403d1d; de8!=0 && 80c0!=0 -> outer head 0x4034c3;
  de8==0 && 80c0!=0 -> stop block 0x404bcf), as is the changed-angles path
  (0x404924 JMP 0x4034c3, outer head).  Python `break`/`continue` plus the
  stop_requested/restart_outer flags model these gotos.


Moved from the flat ``port_sync/FUN_004018c8.py`` to
``pansym/main.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004018c8.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.export.dxf_write_entities import FUN_00401000 as dxf_write_entities  # native 0x401000
from pansym.util_beep_tone import FUN_00401804 as beep_tone  # native 0x401804
from pansym.util_local_time_seconds import FUN_00401862 as local_time_seconds  # native 0x401862
from pansym.solver.surface_geometry_relaxation import FUN_00404db8 as surface_geometry_relaxation  # native 0x404db8
from pansym.solver.outer_iteration_driver import FUN_00406104  # native 0x406104
from pansym.influence.assembly import FUN_00406af4 as apply_gunpack_transform  # native 0x406af4
from pansym.report.stage_boundary_reset import FUN_00408ab2  # native 0x408ab2
from pansym.solver.coupled import FUN_0040f664 as combine_unit_flow_solutions  # native 0x40f664
from pansym.viscous.build_viscous_profile_factors import FUN_0041062a  # native 0x41062a
from pansym.report.pressure_force_moment_integrate import FUN_004223f8 as pressure_coefficient  # native 0x4223f8
from pansym.report.induction import FUN_00424732  # native 0x424732
from pansym.report.contour_band_driver import FUN_0042558c  # native 0x42558c
from pansym.report.point_plane_report import FUN_004267a4  # native 0x4267a4
from pansym.report.record_descent_link_report import FUN_00426c35  # native 0x426c35
from pansym.input.cards import FUN_00427070  # native 0x427070
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80
from pansym.runtime.forrtl.write_record_value import FUN_004455e0 as write_record_value  # native 0x4455e0
from pansym.runtime.forrtl.check_pentium_fdiv_flaw import FUN_00448d90 as io_runtime_init  # native 0x448d90
from pansym.runtime.forrtl.init import FUN_00448e00 as io_register_unit  # native 0x448e00
from pansym.runtime.forrtl.init import FUN_00448f80 as io_query_unit  # native 0x448f80
from pansym.runtime.forrtl.init import FUN_00449010 as io_open_unit  # native 0x449010
from pansym.runtime.forrtl.open_unit_setup import FUN_00449050 as read_list_item  # native 0x449050
from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0 as read_list_value  # native 0x4495b0
from pansym.native.substring_search import FUN_0044a58c as trace_hook_a  # native 0x44a58c
from pansym.native.memmove_min_count import FUN_0044a5ec as trace_hook_b  # native 0x44a5ec
from pansym.native.memmove_single_count import FUN_0044a705 as trace_hook_c  # native 0x44a705
from pansym.native.memset_byte_fill import FUN_0044a80d as trace_hook_d  # native 0x44a80d
from pansym.runtime.forrtl.open_unit_control_dispatch import FUN_0044a820 as inquire_unit  # native 0x44a820
from pansym.native.string_length import FUN_0044bd70 as string_length  # native 0x44bd70
from pansym.runtime.forrtl.io_rewind_unit import FUN_0044bd90 as io_rewind_unit  # native 0x44bd90
from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058
from pansym.runtime.forrtl.wseq_lis_acquire import FUN_0044c790 as write_unit_string  # native 0x44c790
from pansym.runtime.forrtl.wseq_lis_write_engine import FUN_0044cde0 as write_unit_int  # native 0x44cde0
from pansym.runtime.forrtl.namelist_write_entry import FUN_0044ebd0 as io_close_unit  # native 0x44ebd0
from pansym.runtime.forrtl.for_stop_message_builder import FUN_0044ee30 as runtime_stop  # native 0x44ee30 (hasNoReturn)

import math
import struct
from pansym import trace as _trace
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _u32(x):
    """Unsigned 32-bit view of a value."""
    return x & 0xFFFFFFFF


def _i16(x):
    """Wrap to signed 16-bit, modelling x86 16-bit memory arithmetic."""
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def _trunc_f2i(x):
    """x87 FISTP with RC=chop (control word OR 0xc00 at 0x403770-0x403784):
    truncation toward zero of an 80-bit value; binary64 int() matches for
    every value the counter can reach here (counter starts at 0.0, +1.0)."""
    return int(x)  # int() truncates toward zero, as does chop mode


# Magic source-line cookie pushed on every Fortran I/O call.
_COOKIE = 0x784FF00


class _I16:
    """One signed 16-bit global slot (word ptr)."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i16(value)


class _I32:
    """One signed 32-bit global slot (dword ptr).

    When `addr` (a native address) is given the slot is arena-backed:
    the dword lives at `addr` in the image arena, so writers in other
    modules (same pattern as FUN_0042b357._I32 / FUN_00427070._I32)."""
    __slots__ = ("_value", "_addr")

    def __init__(self, value=0, addr=None):
        self._value = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _i32(v)
        return self._value

    @value.setter
    def value(self, v):
        v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self._value = v

    # one-dword cell interop (callees modelled with the [0] list-cell
    # convention read/write *param through subscript).
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v


class _F64:
    """One double global slot (qword / double ptr).  When `addr` (a native
    address) is given the slot is arena-backed: reads/writes go through the
    image arena at that address, so values delivered by the raw-memory
    Fortran I/O path (read_list_item/read_list_value staging) are visible
    here (multi-module aliasing convention, cf. FUN_00427070._F64)."""
    __slots__ = ("_v", "_addr")

    def __init__(self, value=0.0, addr=None):
        self._v = float(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is None:
            return self._v
        a = self._arena()
        off = self._addr & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return struct.unpack("<d", b)[0]

    @value.setter
    def value(self, v):
        self._v = float(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            for k, bb in enumerate(struct.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb


class _Q:
    """One 8-byte slot viewed either as a double or as two dwords.

    Models the EBP-relative 8-byte locals that the native code fills either
    with FLD/FSTP (double view) or with two dword MOVs (CONCAT44 view), and
    that are passed by reference into the Fortran I/O runtime.
    """
    __slots__ = ("lo", "hi")

    def __init__(self, lo=0, hi=0):
        self.lo = _i32(lo)
        self.hi = _i32(hi)

    @property
    def f(self):
        """Double view (little-endian: lo = low dword, hi = high dword)."""
        return struct.unpack("<d", struct.pack("<II", _u32(self.lo), _u32(self.hi)))[0]

    @f.setter
    def f(self, v):
        lo, hi = struct.unpack("<II", struct.pack("<d", float(v)))
        self.lo = _i32(lo)
        self.hi = _i32(hi)

    def set_i32(self, lo=None, hi=None):
        if lo is not None:
            self.lo = _i32(lo)
        if hi is not None:
            self.hi = _i32(hi)
        return self


class _F64Arr:
    """Sparse double array stand-in for the big panel/geometry arrays.

    Native negative and positive dword offsets are given in ELEMENTS
    (the translation divides the listing's byte offsets by 8 where noted).
    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(idx, 0.0)

    def set(self, idx, v):
        self.cells[idx] = float(v)


class _I32Arr:
    """Sparse int32 array (dword elements) for small native int arrays."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}


def _iarr_get(arr, idx):
    return _i32(arr.cells.get(idx, 0))


def _iarr_set(arr, idx, v):
    arr.cells[idx] = _i32(v)


class _Ref:
    """Opaque native address marker (unit descriptor, format string, label).

    This function only passes these addresses to the runtime; nothing here
    dereferences them, so no width is modelled.
    """
    __slots__ = ("addr", "note")

    def __init__(self, addr, note=""):
        self.addr = addr
        self.note = note

    def __repr__(self):
        return f"_Ref(0x{self.addr:08x})"


class _Ptr32:
    """Pointer to one int32 slot; models LEA of a stack local or global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)


# ---------------------------------------------------------------------------
# Globals at their native addresses.
#
# Near data 0x47aXXX / 0x47eXXX: unit descriptors, format strings, literal
# pools. Only console_unit_number (word) and the DAT_0048b7XX block are actually
# dereferenced by this function; the rest are address-only operands.
# ---------------------------------------------------------------------------

console_unit_number = _I16()      # @ 0x48b7f0  unit number (word ptr, CMP -1 @ 0x40196c)


class _NameBuf(_Ref):
    """char[60] file name buffer @ 0x48b7f4 — opaque native-address
    marker that is also a writable char list (fetch_runtime_message
    @ 0x448f80 fills it; later sites only pass the address on)."""

    def __init__(self, addr, note=""):
        super().__init__(addr, note)
        self.chars = ['\0'] * 0x3C

    def __getitem__(self, i):
        return self.chars[i]

    def __setitem__(self, i, v):
        self.chars[i] = v
        # publish into the shared image arena so raw-mem consumers read
        # the buffer at its native address (0x48b7f4).
        try:
            from pansym.native.arena import image_arena
            image_arena()[(self.addr + i) & 0xFFFFFFFF] =                 ord(v) & 0xFF if isinstance(v, str) and len(v) == 1 else 0
        except Exception:
            pass


input_file_name = _NameBuf(0x48B7F4, "char[60] file name buffer (PUSH 0x3c @ 0x40193e)")
time_now_seconds = _I32()      # @ 0x48b7e8  time-of-day seconds (dword)
time_start_seconds = _I32()      # @ 0x48b7ec  start time seconds (dword)
input_alpha_next = _F64()      # @ 0x48b7e0  double (FLD @ 0x4046ad)
input_beta_next = _F64()      # @ 0x48b7d8  double
input_gamma_next = _F64()      # @ 0x48b7d0  double
input_mach_next = _F64()      # @ 0x48b7c8  double
title_card_buffer = _Ref(0x48B830, "byte[0x50] scratch buffer (MOVSD.REP 0x14 dwords)")

# Opaque descriptor / string / literal addresses (address-only in this body).
DAT_0047a4ac = _Ref(0x47A4AC)
# Data-cell models for dwords the polished callees dereference (image
# values not part of the code export — UNRESOLVED, modelled per the
# package's zero-filled convention; see each call site).
_DATA_0047A4AC_CELL = [0]      # @ 0x47a4ac (save_flag_clear_unless_code3 *param)
_DATA_0047A480_CELL = [1]      # @ 0x47a480 (scratch-name index: argv[1])
DAT_0047a48c = _Ref(0x47A48C, '" Panel Aerodynamic Calculation"')
DAT_0047a484 = _Ref(0x47A484)
DAT_0047e47c = _Ref(0x47E47C)
DAT_0047a480 = _Ref(0x47A480)
DAT_0047e488 = _Ref(0x47E488)
DAT_0047a464 = _Ref(0x47A464)
DAT_0047e498 = _Ref(0x47E498)
DAT_0047a460 = _I32(0x1F4)    # @ 0x47a460  int arg to beep_tone (default
                              # beep frequency 500 Hz, per the PE image)
DAT_0047a440 = _Ref(0x47A440)
DAT_0047e4a4 = _Ref(0x47E4A4)
DAT_0047a43c = _Ref(0x47A43C)
DAT_0047a45c = _Ref(0x47A45C, "trace arg EDI @ 0x401a01 (trace_hook_a call)")
DAT_0048B7F4 = _Ref(0x48B7F4, "trace arg ESI @ 0x401a10 (60-byte scratch haystack)")


def _stage_scratch_spaces() -> int:
    """Stage the alloca-probe scratch content ("   ", the third probe's
    memset) into the shared arena; returns its address.  UNRESOLVED
    seam: the native pointer is an untracked stack address; only the
    three-space content is modelled."""
    from pansym.native.arena import image_arena
    arena = image_arena()
    for k, b in enumerate(b"   " + bytes([0])):
        arena[0x2B000100 + k] = b
    return 0x2B000100


_SCRATCH_SPACES_ADDR = _stage_scratch_spaces()

_INQUIRE_GROUP_BASE = 0x2B000200      # three contiguous 8-byte groups


def _stage_scratch_name(name_buf, override=None) -> None:
    """Stage the fetched file name (or the override bytes) into the
    alloca-probe scratch buffer.  UNRESOLVED seam: natively this buffer
    is stale stack residue whose exact writer is untracked; the
    evidenced content is the fetched name (the group length
    rec_48.lo = local_30+3 = len(name) is asm-derived), and the open
    path's space trim recovers it verbatim."""
    from pansym.native.arena import image_arena
    arena = image_arena()
    if override is not None:
        data = bytes(override)
    else:
        data = b""
        for ch in name_buf.chars if hasattr(name_buf, "chars") else []:
            if ch == chr(0):
                break
            data += (ch.encode("ascii", "replace") if isinstance(ch, str)
                     else bytes([ch & 0xFF]))
    data += bytes([0])
    for k, b in enumerate(data):
        arena[(0x2B000100 + k) & 0xFFFFFFFF] = b


def _stage_inquire_groups(groups):
    """Lay out the three INQUIRE 8-byte groups ({count,pointer} pairs) in
    the shared arena at _INQUIRE_GROUP_BASE (native &rec_48 analogue)."""
    from pansym.native.arena import image_arena
    arena = image_arena()
    addr = _INQUIRE_GROUP_BASE
    for lo, hi in groups:
        for off, v in ((0, lo), (4, hi)):
            v &= 0xFFFFFFFF
            for k in range(4):
                arena[addr + off + k] = (v >> (8 * k)) & 0xFF
        addr += 8
    return _INQUIRE_GROUP_BASE


def _read_inquire_groups():
    """Read back the six group dwords after the INQUIRE."""
    from pansym.native.arena import image_arena
    arena = image_arena()
    out = []
    for i in range(6):
        v = 0
        for k in range(4):
            v |= (arena.get(_INQUIRE_GROUP_BASE + i * 4 + k, 0) & 0xFF) << (8 * k)
        out.append(v)
    return out
DAT_0047a458 = _Ref(0x47A458, "trace arg EDI @ 0x401a34 / ESI @ 0x402f59")
DAT_0047a418 = _Ref(0x47A418)
DAT_0047a438 = _Ref(0x47A438)
DAT_0047a42c = _Ref(0x47A42C)
DAT_0047a414 = _Ref(0x47A414)
DAT_0047a40c = _Ref(0x47A40C)
DAT_0047a404 = _Ref(0x47A404)
PTR_DAT_0047a400 = _Ref(0x47A400, "pointer global (LEA @ 0x401e89)")
DAT_0047a400 = _Ref(0x47A400, "\"res\" string @ 0x401e2f/0x401e42")
DAT_0047a3f8 = _Ref(0x47A3F8)
DAT_0047a3e0 = _Ref(0x47A3E0)
DAT_0047a3d8 = _Ref(0x47A3D8)
DAT_0047a3cc = _Ref(0x47A3CC)
DAT_0047a3bc = _Ref(0x47A3BC)
DAT_0047a3b8 = _Ref(0x47A3B8)
DAT_0047a3b4 = _Ref(0x47A3B4)
DAT_0047a348 = _Ref(0x47A348)
DAT_0047a340 = _Ref(0x47A340)
DAT_0047a338 = _Ref(0x47A338)
DAT_0047a328 = _Ref(0x47A328)
DAT_0047a320 = _Ref(0x47A320)
DAT_0047a300 = _Ref(0x47A300)
DAT_0047a2f8 = _Ref(0x47A2F8)
DAT_0047a2f0 = _Ref(0x47A2F0)
DAT_0047a2e0 = _Ref(0x47A2E0)
DAT_0047a2d8 = _Ref(0x47A2D8)
DAT_0047a2d0 = _Ref(0x47A2D0)
DAT_0047a2cc = _Ref(0x47A2CC)
DAT_0047a2c4 = _Ref(0x47A2C4)
DAT_0047a2bc = _Ref(0x47A2BC)
DAT_0047a2b4 = _Ref(0x47A2B4, '" .geo"')
DAT_0047a2ac = _Ref(0x47A2AC)
DAT_0047a2a0 = _Ref(0x47A2A0, '"O\'k  .dxf"')
DAT_0047a298 = _Ref(0x47A298)
DAT_0047a290 = _Ref(0x47A290)
DAT_0047a288 = _Ref(0x47A288)
DAT_0047a280 = _Ref(0x47A280)
CONST_1E_4 = _F64(0.0001)  # @ 0x47a278  double literal 1e-4 (FCOMP @ 0x40340d)
CONST_1E6 = _F64(1000000.0)  # @ 0x47a270  double literal 1e6 (FMUL @ 0x40343d)
CONST_DEG_PER_RAD = _F64(57.29999923706055)  # @ 0x47a268  deg/rad factor
DAT_0047a260 = _Ref(0x47A260, "double 10000.0 low dword (@ 0x4035c9)")
DAT_0047a264 = _Ref(0x47A264, "double 10000.0 high dword (@ 0x4035d2)")
CONST_0_4 = _F64(0.4000000059604645)  # @ 0x47a250  double 0.4 (FMUL @ 0x403910)
CONST_0_5 = _F64(0.5)     # @ 0x47a258  double 0.5 (FMUL @ 0x40360a etc.)
DAT_0047a208 = _Ref(0x47A208)
DAT_0047a220 = _Ref(0x47A220)
DAT_0047a22c = _Ref(0x47A22C)
DAT_0047a24c = _Ref(0x47A24C)
DAT_0047a248 = _Ref(0x47A248)
DAT_0047a244 = _Ref(0x47A244)
DAT_0047a23c = _Ref(0x47A23C)
DAT_0047a1fc = _Ref(0x47A1FC)
DAT_0047a1f0 = _Ref(0x47A1F0)
DAT_0047a1e8 = _Ref(0x47A1E8, '"DELETE"')
DAT_0047a1dc = _Ref(0x47A1DC)
DAT_0047a1d8 = _I32()        # @ 0x47a1d8  int arg to beep_tone
DAT_0047a1b4 = _Ref(0x47A1B4)
DAT_0047a1ac = _Ref(0x47A1AC)
DAT_0047a1a0 = _Ref(0x47A1A0)
DAT_0047a19c = _Ref(0x47A19C)
DAT_0047a198 = _Ref(0x47A198)
CONST_1_0 = _F64(1.0)     # @ 0x47a310  double 1.0
CONST_0_0 = _F64(0.0)     # @ 0x47a318  double 0.0
DAT_0047a31c = _Ref(0x47A31C, "double 0.0 high dword (@ 0x40373e)")
DAT_0047e4b4 = _Ref(0x47E4B4)
DAT_0047e4c0 = _Ref(0x47E4C0)
DAT_0047e4cc = _Ref(0x47E4CC)
DAT_0047e4d8 = _Ref(0x47E4D8)
DAT_0047e4e4 = _Ref(0x47E4E4)
DAT_0047e4f0 = _Ref(0x47E4F0)
DAT_0047e4fc = _Ref(0x47E4FC)
DAT_0047e510 = _Ref(0x47E510)
DAT_0047e51c = _Ref(0x47E51C)
DAT_0047e52c = _Ref(0x47E52C)
DAT_0047e53c = _Ref(0x47E53C)
DAT_0047e550 = _Ref(0x47E550)
DAT_0047e570 = _Ref(0x47E570)
DAT_0047e5c4 = _Ref(0x47E5C4)
DAT_0047e5dc = _Ref(0x47E5DC)
DAT_0047e5f0 = _Ref(0x47E5F0)
DAT_0047e610 = _Ref(0x47E610)
DAT_0047e64c = _Ref(0x47E64C)
DAT_0047e658 = _Ref(0x47E658)
DAT_0047e668 = _Ref(0x47E668)
DAT_0047e230 = _Ref(0x47E230)
DAT_0047e258 = _Ref(0x47E258)
DAT_0047e21c = _Ref(0x47E21C)
DAT_0047e208 = _Ref(0x47E208)
DAT_0047e2f0 = _Ref(0x47E2F0)
DAT_0047e324 = _Ref(0x47E324)
DAT_0047e2c0 = _Ref(0x47E2C0)

# ---------------------------------------------------------------------------
# Far data 0x26XXXX: control flags, scalars and panel/geometry arrays.
# ---------------------------------------------------------------------------

iteration_continue_flag = _I32(addr=0x26080C0)      # @ 0x26080c0  iteration-continue flag (dword; arena-backed: set by FUN_00427bc1)
DAT_02618ee0 = _F64(addr=0x2618EE0)      # @ 0x2618ee0  double (FSTP @ 0x403adb / 0x403e85) (arena-backed: shared native cell)
DAT_02634430 = _SF64Arr(0x2634430)  # @ 0x2634430 double array (zero-filled @ 0x4039e6/0x403d86) (arena-backed: shared native array)
DAT_02643e20 = _SF64Arr(0x2643E20)  # @ 0x2643e20 double array (zero-filled) (arena-backed: shared native array)
DAT_02653800 = _I32(addr=0x2653800)      # @ 0x2653800  saved flag dword (arena-backed: shared native cell)
DAT_02653804 = _I32(addr=0x2653804)      # @ 0x2653804 (arena-backed: shared native cell)
DAT_02653808 = _I32(addr=0x2653808)      # @ 0x2653808 (arena-backed: shared native cell)
DAT_0265380c = _I32(addr=0x265380C)      # @ 0x265380c (arena-backed: shared native cell)
DAT_02653810 = _I32(addr=0x2653810)      # @ 0x2653810 (arena-backed: shared native cell)
min_half_diagonal = _F64(addr=0x2653818)      # @ 0x2653818  double (FSTP @ 0x403916) (arena-backed: shared native cell)
DAT_0265382c = _SI32Arr(0x265382C)  # @ 0x265382c int32 group counts ([edx]/[edx+0xc] @ 0x403739/0x403751) (arena-backed: shared native array)
DAT_02664080 = _SF64Arr(0x2664080)  # @ 0x2664080 double array, +0x960 bytes per group (@ 0x4038eb) (arena-backed: shared native array)

rot_r11 = _F64(addr=0x26734C0)      # @ 0x26734c0  rotation element (FSTP @ 0x403489) (arena-backed: shared native cell)
rot_r21 = _F64(addr=0x26734C8)      # @ 0x26734c8 (arena-backed: shared native cell)
rot_r31 = _F64(addr=0x26734D0)      # @ 0x26734d0 (arena-backed: shared native cell)
rot_r11_copy = _F64(addr=0x26734A8)      # @ 0x26734a8  copy of 0x26734c0 (@ 0x4034a9) (arena-backed: shared native cell)
rot_r21_copy = _F64(addr=0x26734B0)      # @ 0x26734b0  copy of 0x26734c8 (@ 0x4034b1) (arena-backed: shared native cell)
rot_r31_copy = _F64(addr=0x26734B8)      # @ 0x26734b8  copy of 0x26734d0 (@ 0x4034bd) (arena-backed: shared native cell)
area_sign_flag = _I32(addr=0x26734D8)      # @ 0x26734d8  sign flag dword (@ 0x4033d9) (arena-backed: shared native cell)
ref_moment_y = _F64(addr=0x2673448)      # @ 0x2673448  double (FSUB @ 0x40353a) (arena-backed: shared native cell)
ref_moment_x = _F64(addr=0x2673450)      # @ 0x2673450  double (FSUB @ 0x40351d) (arena-backed: shared native cell)
DAT_026734e0 = _F64(addr=0x26734E0)      # @ 0x26734e0  double (arena-backed: shared native cell)
DAT_026734e4 = _F64(addr=0x26734E4)      # @ 0x26734e4  double (arena-backed: shared native cell)
reference_area = _F64(addr=0x26734E8)      # @ 0x26734e8  double (reference area; ABS'd) (arena-backed: shared native cell)
DAT_02673500 = _F64(addr=0x2673500)      # @ 0x2673500  double (=1.0 @ 0x40392f) (arena-backed: shared native cell)
DAT_02673508 = _F64(addr=0x2673508)      # @ 0x2673508  double scale factor (arena-backed: shared native cell)
DAT_02673510 = _F64(addr=0x2673510)      # @ 0x2673510  double (read via pointer by runtime) (arena-backed: shared native cell)
DAT_02673518 = _F64(addr=0x2673518)      # @ 0x2673518  double (arena-backed: shared native cell)
DAT_02673520 = _F64(addr=0x2673520)      # @ 0x2673520  double (arena-backed: shared native cell)
flow_second_angle = _F64(addr=0x2673538)      # @ 0x2673538  double (roll-ish input) (arena-backed: shared native cell)
flow_alpha_rad = _F64(addr=0x2673540)      # @ 0x2673540  double (pitch-ish input) (arena-backed: shared native cell)
flow_skew_rad = _F64(addr=0x2673548)      # @ 0x2673548  double (negated before use) (arena-backed: shared native cell)
mach_number = _F64(addr=0x26735B0)      # @ 0x26735b0  double (cos of freestream angle) (arena-backed: shared native cell)
beta_compressibility = _F64(addr=0x26735B8)      # @ 0x26735b8  double (C058(1-b0^2)) (arena-backed: shared native cell)
inv_beta_compressibility = _F64(addr=0x26735C0)      # @ 0x26735c0  double (1.0/result) (arena-backed: shared native cell)
DAT_026735e0 = _I32(addr=0x26735E0)      # @ 0x26735e0  flag dword (arena-backed: shared native cell)
DAT_026735e4 = _I32(addr=0x26735E4)      # @ 0x26735e4 (arena-backed: shared native cell)
DAT_026735e8 = _I32(addr=0x26735E8)      # @ 0x26735e8 (arena-backed: shared native cell)
DAT_026735ec = _I32(addr=0x26735EC)      # @ 0x26735ec (arena-backed: shared native cell)
DAT_026735f0 = _I32(addr=0x26735F0)      # @ 0x26735f0 (arena-backed: shared native cell)
DAT_026735f4 = _I32(addr=0x26735F4)      # @ 0x26735f4 (arena-backed: shared native cell)

DAT_0267b5f0 = _SF64Arr(0x267B5F0)  # @ 0x267b5f0 panel corner array (loop1 @ 0x4035eb) (arena-backed: shared native array)
DAT_02673600 = _Ref(0x2673600, "double/int geometry array (@ 0x402f03)")
DAT_02673900 = _SF64Arr(0x2673900)  # @ 0x2673900 panel-corner column array (loop @ 0x402cf9) (arena-backed: shared native array)
DAT_02677778 = _Ref(0x2677778, "dxf_write_entities arg (@ 0x403b5e)")
DAT_0267f468 = _Ref(0x267F468, "dxf_write_entities arg")
DAT_026832e0 = _Ref(0x26832E0, "dxf_write_entities arg")
DAT_02687158 = _Ref(0x2687158, "dxf_write_entities arg")
DAT_0268afd0 = _Ref(0x268AFD0, "dxf_write_entities arg")
DAT_0268ee48 = _Ref(0x268EE48, "dxf_write_entities arg")
DAT_02692cc0 = _Ref(0x2692CC0, "dxf_write_entities arg")
DAT_02696b38 = _Ref(0x2696B38, "dxf_write_entities arg")
DAT_0269a9b0 = _Ref(0x269A9B0, "dxf_write_entities arg")
DAT_0269e828 = _Ref(0x269E828, "dxf_write_entities arg")

panel_count = _I32(addr=0x26C58E0)      # @ 0x26c58e0  panel count (dword; SHL 2 @ 0x402c3e) (arena-backed: shared native cell)
section_count = _I32(addr=0x26C58E8)      # @ 0x26c58e8  group/section count (arena-backed: shared native cell)
section_ranges = _SI32Arr(0x26C58EC)  # @ 0x26c58ec int32 per-group ranges ([ebx]/[ebx+0x98] @ 0x402fa9) (arena-backed: shared native array)
DAT_026c5d20 = _F64(addr=0x26C5D20)      # @ 0x26c5d20  double parameter (arena-backed: read_list_value target)
DAT_026c5d40 = _F64(addr=0x26C5D40)      # @ 0x26c5d40  double parameter (arena-backed: aliases FUN_00427070 state_scale_divisor)
DAT_026c5d48 = _F64(addr=0x26C5D48)      # @ 0x26c5d48  double parameter (arena-backed: read_list_value target)
DAT_026c5d50 = _F64(addr=0x26C5D50)      # @ 0x26c5d50 (arena-backed: aliases FUN_00427070 dyn_pressure_cell)
DAT_026c5d58 = _F64(addr=0x26C5D58)      # @ 0x26c5d58 (arena-backed: read_list_value target)
DAT_026c5d60 = _F64(addr=0x26C5D60)      # @ 0x26c5d60 (arena-backed: read_list_value target)
DAT_026c5d68 = _F64(addr=0x26C5D68)      # @ 0x26c5d68 (arena-backed: read_list_value target)
DAT_026c5d70 = _F64(addr=0x26C5D70)      # @ 0x26c5d70 (arena-backed: aliases FUN_00427070 flow_ref_length_a)
DAT_026c5d78 = _F64(addr=0x26C5D78)      # @ 0x26c5d78 (arena-backed: aliases FUN_00427070 flow_ref_length_b)
side_output_flag = _I32(addr=0x26C5D80)      # @ 0x26c5d80  flag dword (arena-backed: shared 0x26c5d block)
last_iteration_flag = _I32(addr=0x26C5D84)      # @ 0x26c5d84  last-iteration flag dword (arena-backed: shared 0x26c5d block)
DAT_026c5d88 = _I32(addr=0x26C5D88)      # @ 0x26c5d88  (arena-backed: read_list_value target, filled via pointer @ 0x402549)
iteration_passes = _I32(addr=0x26C5D90)      # 0x26c5d90  iteration count (arena-backed: read_list_value target)
DAT_026c5da0 = _I32(addr=0x26C5DA0)      # @ 0x26c5da0  body/wake group count (arena-backed: aliases FUN_00427070 carry_copy_row_count)
wake_coupling_flag = _I32(addr=0x26C5DAC)      # @ 0x26c5dac  flag dword (arena-backed: read_list_value target)
DAT_026c5dc0 = _I32(addr=0x26C5DC0)      # @ 0x26c5dc0  (arena-backed: aliases FUN_00427070 mirror_pass_selector_a)
DAT_026c5dc4 = _I32(addr=0x26C5DC4)      # @ 0x26c5dc4 (arena-backed: read_list_value target)
DAT_026c5dc8 = _I32(addr=0x26C5DC8)      # @ 0x26c5dc8 (arena-backed: aliases FUN_00427070 iteration_complete_flag)
param_card_present = _I32(addr=0x26C5DCC)      # @ 0x26c5dcc (arena-backed: aliases FUN_00427070 aux_counter_dcc)
iteration_target = _I32(addr=0x26C5DD0)      # @ 0x26c5dd0  target iteration count for stop test
side_force_pass_flag = _I32(addr=0x26C5DD4)      # @ 0x26c5dd4  flag dword (arena-backed: read_list_value target)
param_extra_read_flag = _I32(addr=0x26C5DD8)      # @ 0x26c5dd8 (arena-backed: read_list_value target)
DAT_026c5de0 = _I32(addr=0x26C5DE0)      # @ 0x26c5de0 (arena-backed: read_list_value target)
output_format_selector = _I32(addr=0x26C5DE4)      # @ 0x26c5de4  output-format selector (arena-backed: read_list_value target)
refine_enable_flag = _I32(addr=0x26C5DE8)      # @ 0x26c5de8  flag dword (arena-backed: aliases FUN_00427bc1 panel_merge_mode)
second_side_pass_flag = _I32(addr=0x26C5DEC)      # @ 0x26c5dec  flag dword (arena-backed: read_list_value target)


def panel_aero_calc_main() -> None:
    """Mirror of 0x4018c8..0x404db4 (panel aerodynamic calculation main).

    No native parameters; all storage is module-level globals plus the
    EBP-relative locals declared below (addresses noted for cross-reference).
    """
    # ------------------------------------------------------------------
    # Stack locals (EBP-relative; Ghidra names kept where meaningful).
    # ------------------------------------------------------------------
    local_34 = _i32(0)          # @ EBP-0x30  iolist len / iteration counter / alloca ptr
    local_30 = _i32(0)          # @ EBP-0x2c  iolist string addr / alloca size
    local_28 = [0]              # @ EBP-0x28  local_2c iolist record head (dword 0)
    local_2c = local_28         # Ghidra local_2c[8] @ EBP-0x28 (iolist record)
    local_38 = _Q()             # @ EBP-0x38  local_3c  8-byte value slot
    local_40 = _Q()             # @ EBP-0x40  local_44  8-byte value slot
    local_48 = _Q()             # @ EBP-0x48  local_4c  8-byte value slot / running min
    local_50 = _i32(0)          # @ EBP-0x4c/0x50  scratch pointer/word
    local_54 = _i32(0)          # @ EBP-0x54  scratch int
    local_5x = _Q()             # @ EBP-0x58  loop-2 counter double (lo@-0x58 hi@-0x54)
    istp = _i32(0)              # @ EBP-0x5c  FISTP chop result
    local_60 = _Q()             # @ EBP-0x60  local_64 double
    local_68 = _Q()             # @ EBP-0x68  local_6c double
    local_70 = _Q()             # @ EBP-0x70  local_74 double
    local_78 = _Q()             # @ EBP-0x78  local_7c double
    local_80 = _Q()             # @ EBP-0x80  local_8c double
    local_88 = _Q()             # @ EBP-0x88  local_84 double
    local_90 = _Q()             # @ EBP-0x90  local_94 double
    local_98 = _Q()             # @ EBP-0x98  local_9c double
    local_8 = _i32(0)           # @ EBP-0x4    pressure_coefficient flag argument
    local_c = _i32(0)           # @ EBP-0x8    FUN_0041062a argument
    local_f4 = [0] * 0x50       # @ EBP-0xf4..  80-byte title copy buffer (dwords)

    # ==================================================================
    # 0x4018c8-0x401929: runtime init, banner, unit query
    # ==================================================================
    io_runtime_init()                                   # 0x4018da
    io_register_unit(_DATA_0047A4AC_CELL)                       # 0x4018ec (ESI=0x47a4ac)
    # 0x4018ff-0x401909: iolist record {0x1e, 0x47a48c, 0}
    iol_banner = [0x1E, " Panel Aerodynamic Calculation", 0]
    # 0x401923: CALL 0x444f80.  Native arg7 only used when param_3 bit31
    # is set; _COOKIE = 0x784FF00 has bit31 clear, so it is passed as 0.
    formatted_write(local_2c, -1, _COOKIE, DAT_0047a484, iol_banner, DAT_0047e47c, 0)  # 0x401923
    # 0x401945: CALL 0x448f80 — message/scratch-name fetch: copies argv
    # entry *0x47a480 into the file-name buffer (0x3c chars, space-padded)
    # and returns the source length through the word at 0x48b7f0.
    _name_len = [0]
    io_query_unit(_DATA_0047A480_CELL, input_file_name, 0x3C, _name_len)                 # 0x401945
    console_unit_number.value = _name_len[0]
    # 0x401962: CALL 0x449010 — counted-buffer compare with space fill
    # (PUSH 0x20 = fill char): nonzero iff the fetched name is all blank.
    # len_a/len_b are the 0x3c-char buffer capacity on both sides
    # (ECX/EAX; UNRESOLVED reconstruction — only the all-blank verdict is
    # consumed by the OR/SETZ guard below).
    iVar3 = io_open_unit(0x3C, 0x3C, input_file_name, [' '] * 0x3C, 0x20)                       # 0x401962 (cdecl, 1 arg)

    # 0x40196c-0x401979: CMP word ptr [0x48b7f0],-1; SETZ CL; OR CL,AL; JZ
    if _i16(console_unit_number.value) == -1 or iVar3 != 0:
        # 0x40197b-0x4019ea: prompt for the input file name
        iol_prompt = [0x15, " input file name <== ", 0]            # 0x40198f-0x401999
        formatted_write(local_2c, -1, _COOKIE, DAT_0047a484, iol_prompt, DAT_0047e488)  # 0x4019ad
        iol_name = [0x3C, input_file_name, 0]                          # 0x4019cf-0x4019d2
        read_list_item(local_2c, -4, _COOKIE, DAT_0047a484, iol_name, DAT_0047e498)    # 0x4019ea

    # ==================================================================
    # 0x4019f2-0x401a86: start time, "input file =" banner, alloca
    # ==================================================================
    beep_tone(DAT_0047a460)                       # 0x401a08 (stdcall, 1 ptr arg)
    # 0x401a10-0x401a40: iVar3 = trace_hook_a(EAX=1, ECX=0x3c, ESI=0x48b7f4,
    #                    EDI=0x47a45c) + 1; if 0, retry once with EDI=0x47a458
    iVar3 = _i32(trace_hook_a(1, 0x3C, None, DAT_0048B7F4, DAT_0047a45c) + 1)
    if iVar3 == 0:
        iVar3 = _i32(trace_hook_a(1, 0x3C, None, DAT_0048B7F4, DAT_0047a458) + 1)
    # 0x401a42-0x401a77: print "  input file = " + name (record {0xf, 0x47a448, 0})
    iol_infile = [0x0F, DAT_0047a440, 0]
    formatted_write(local_2c, -1, _COOKIE, DAT_0047a440, iol_infile, DAT_0047e4a4)  # 0x401a77
    # 0x401a7f-0x401a84: DEC EBX; TEST; JGE — clamp (iVar3-1) at 0
    iVar3 = _i32(iVar3 - 1)
    if iVar3 < 0:
        iVar3 = 0
    local_30 = iVar3            # 0x401a95: [EBP-0x2c] = EBX (alloca size seed)
    local_34 = 3                # 0x401a88: [EBP-0x4] = 3 (trace arg)
    # 0x401a8f-0x401acc: alloca probe (reserves iVar3+10 rounded up to 8;
    #                    no semantic effect) then trace call with native
    #                    return address 0x401ada:
    trace_hook_b(local_30, 3, None, input_file_name, None)   # EAX=[EBP-0x2c] ECX=EBX ESI=0x48b7f4
    # 0x401ada: trace with ESI=0x47a43c, EAX=3:
    trace_hook_b(3, 3, None, DAT_0047a43c, None)          # 0x401ae3 (ret addr 0x401ae8)
    # 0x401ae8-0x401b20: second alloca probe; trace_hook_c (register args
    #                    EAX=[EBP-4], ECX=EBX, EDX=EBX, ESI=EDX, EDI=alloc):
    trace_hook_c(local_34, local_30, local_30, local_30, local_30)   # 0x401b20 (ret 0x401b25)
    # 0x401b25-0x401b63: third alloca probe; trace with EAX=[EBP-0x2c],
    #                    ECX=EDX, ESI=[EBP-4]:
    trace_hook_b(local_30, local_30, None, local_34, None)           # 0x401b5e (ret 0x401b63)
    # 0x401b63-0x401b7c: EAX=0x20; CALL 0x44a80d (register arg EAX):
    r_44a80d = trace_hook_d(0x20)                        # 0x401b6b; ST0/EDX carry results
    extraout_EDX_00 = None                               # EDX after call (untracked)
    # 0x401b7e-0x401ba1: local_3c = CONCAT44(local_34(=alloca ptr EDI), EDX);
    #                    write_record_value(&local_2c, 0x47a484, &local_3c)
    local_38.set_i32(lo=0, hi=local_34)
    write_record_value(local_2c, DAT_0047a484, local_38)       # 0x401b9c

    # ==================================================================
    # 0x401ba4-0x401f4c: OPEN statements, format reads (title card loop)
    # ==================================================================
    # 0x401ba4: EDX = [EBP-0x2c] (alloca size seed); [EBP-0x4] = 3
    local_34 = 3                                       # 0x401ba9
    # 0x401ba9-0x401bed: alloca probe; trace EAX=[EBP-0x2c] ESI=0x48b7f4:
    trace_hook_b(local_30, local_34, None, input_file_name, None)   # 0x401bed (ret 0x401bf2)
    trace_hook_b(local_34, local_34, None, DAT_0047a43c, None)   # 0x401bfb (ret 0x401c00)
    # 0x401c00-0x401c4f: local_30rec = {0x47a42c, 0x47a438, 0}; alloca; trace_hook_c:
    trace_hook_c(0, local_30, None, DAT_0047a438, DAT_0047a42c)  # 0x401c4f (ret 0x401c54)
    # 0x401c54-0x401c8d: alloca; trace EAX=[EBP-0x2c] ESI=[EBP-0x4c]:
    trace_hook_b(local_30, local_30, None, DAT_0047a42c, None)   # 0x401c8d (ret 0x401c92)
    r2_44a80d = trace_hook_d(0x20)                       # 0x401c97
    # ------------------------------------------------------------------
    # 0x401caa-0x401cef: INQUIRE unit 0x21 (three 8-byte groups;
    #                    listing 0x401cb3-0x401cc6)
    # ------------------------------------------------------------------
    rec_48 = _Q(lo=_i32(local_30 + 3), hi=_SCRATCH_SPACES_ADDR)  # [EBP-0x48]=EBX=EDX=local_30+3 [EBP-0x44]=[EBP-0x50]=alloca("   ")
    rec_44 = _Q(lo=0x03, hi=0x47A438)                    # [EBP-0x40]=3 [EBP-0x3c]=ESI=[EBP-4]=0x47a438 ("OLD")
    rec_40 = _Q(lo=0x09, hi=0x47A42C)                    # [EBP-0x38]=9 [EBP-0x34]=EDI=[EBP-0x30]=0x47a42c ("FORMATTED")
    # The INQUIRE passes &rec_48 (EBP-0x48): the three 8-byte groups are
    # contiguous stack cells consumed by the specifier parse (+8 per item).
    # Stage them in the shared arena and hand the base address as the
    # cursor cell; copy the (possibly INQUIRE-updated) dwords back after.
    _stage_scratch_name(input_file_name)
    _stage_inquire_groups(((rec_48.lo, rec_48.hi),
                           (rec_44.lo, rec_44.hi),
                           (rec_40.lo, rec_40.hi)))
    inquire_unit(local_2c, 0x21, _COOKIE, DAT_0047a418, [_INQUIRE_GROUP_BASE], rec_44, rec_40)  # 0x401cef
    _rd_group = _read_inquire_groups()
    rec_48.set_i32(lo=_rd_group[0], hi=_rd_group[1])
    rec_44.set_i32(lo=_rd_group[2], hi=_rd_group[3])
    rec_40.set_i32(lo=_rd_group[4], hi=_rd_group[5])
    # 0x401cf7-0x401d40: alloca probes + trace (FORMATTED open, unit 0x42 block)
    trace_hook_b(local_30, local_34, None, input_file_name, None)   # 0x401d40 (ret 0x401d45)
    trace_hook_b(local_34, local_34, None, DAT_0047a414, None)   # 0x401d4e (ret 0x401d53)
    trace_hook_c(0, local_30, None, DAT_0047a438, DAT_0047a42c)  # 0x401da2 (ret 0x401da7)
    trace_hook_b(local_30, local_30, None, DAT_0047a42c, None)   # 0x401de0 (ret 0x401de5)
    r3_44a80d = trace_hook_d(0x20)                       # 0x401dea
    # ------------------------------------------------------------------
    # 0x401dfd-0x401e48: INQUIRE unit 0x42 (three 8-byte groups;
    #                    listing 0x401dfd-0x401e19; ESI=0x47a40c, EBX=0x47a404
    #                    live at the call site per 0x401e2f/0x401e42)
    # ------------------------------------------------------------------
    rec_48b = _Q(lo=_i32(local_30 + 3), hi=_SCRATCH_SPACES_ADDR)  # [EBP-0x48]=EBX=EDX=local_30+3 [EBP-0x44]=alloca (output name)
    rec_44b = _Q(lo=0x07, hi=DAT_0047a40c.addr)          # [EBP-0x40]=7 [EBP-0x3c]=ESI=0x47a40c ("UNKNOWN")
    rec_40b = _Q(lo=0x09, hi=DAT_0047a42c.addr)          # [EBP-0x38]=9 [EBP-0x34]=EDI=0x47a42c ("FORMATTED")
    # the output file name is the input stem with the ".ou" extension
    # (the ".ou" string @0x47a414 is copied over the extension natively)
    _stem = b""
    for _ch in input_file_name.chars:
        if _ch == "." or _ch == chr(0):
            break
        _stem += _ch.encode("ascii", "replace") if isinstance(_ch, str) else bytes([_ch & 0xFF])
    _stage_scratch_name(input_file_name, override=_stem + b".ou")
    _stage_inquire_groups(((rec_48b.lo, rec_48b.hi),
                           (rec_44b.lo, rec_44b.hi),
                           (rec_40b.lo, rec_40b.hi)))
    inquire_unit(local_2c, 0x42, _COOKIE, DAT_0047a418, [_INQUIRE_GROUP_BASE], rec_44b, rec_40b)  # 0x401e48
    _rd_group = _read_inquire_groups()
    rec_48b.set_i32(lo=_rd_group[0], hi=_rd_group[1])
    rec_44b.set_i32(lo=_rd_group[2], hi=_rd_group[3])
    rec_40b.set_i32(lo=_rd_group[4], hi=_rd_group[5])
    # ------------------------------------------------------------------
    # 0x401e50-0x401ea0: READ format label 0x23 unit record + OPEN 0x7
    # ------------------------------------------------------------------
    rec_48c = _Q(lo=0x07, hi=DAT_0047a400.addr)          # [EBP-0x48]=7 [EBP-0x44]=0x47a400 ("res")
    rec_46c = _Q(lo=0x07, hi=DAT_0047a40c.addr)          # middle group [EBP-0x40..-0x38]: "UNKNOWN"
    rec_40c = _Q(lo=0x09, hi=DAT_0047a42c.addr)          # [EBP-0x38]=9 [EBP-0x34]=0x47a42c ("FORMATTED")
    _stage_inquire_groups(((rec_48c.lo, rec_48c.hi),
                           (rec_46c.lo, rec_46c.hi),
                           (rec_40c.lo, rec_40c.hi)))
    inquire_unit(local_2c, 0x23, _COOKIE, DAT_0047a418, [_INQUIRE_GROUP_BASE], rec_40c)  # 0x401e9b
    # 0x401ea3-0x401f09: READ format label 0x25 (local_50 = &PTR_DAT_0047a400)
    local_50 = PTR_DAT_0047a400.addr                     # 0x401eb7
    rec_48d = _Q(lo=0x03, hi=DAT_0047a400.addr)          # [EBP-0x50]=3 [EBP-0x4c]=ESI=0x47a400 ("res"):
                                                         # native 0x401e89 LEA ESI,[0x47a400] before the
                                                         # unit-0x23 call; ESI survives into 0x401eb7
                                                         # MOV [EBP-0x4c],ESI (Frida-verified: the unit-37
                                                         # open carries FILE="res" -> appends to res, NOT
                                                         # a fort.37 fallback file).
    rec_46d = _Q(lo=0x07, hi=DAT_0047a40c.addr)          # [EBP-0x48]=7 [EBP-0x44]=0x47a40c ("UNKNOWN")
    rec_44d = _Q(lo=0x06, hi=DAT_0047a3f8.addr)          # [EBP-0x40]=6 [EBP-0x3c]=0x47a3f8 ("append")
    rec_40d = _Q(lo=0x09, hi=DAT_0047a42c.addr)          # [EBP-0x38]=9 [EBP-0x34]=0x47a42c ("FORMATTED")
    _stage_inquire_groups(((rec_48d.lo, rec_48d.hi),
                           (rec_46d.lo, rec_46d.hi),
                           (rec_44d.lo, rec_44d.hi),
                           (rec_40d.lo, rec_40d.hi)))
    inquire_unit(local_2c, 0x25, _COOKIE, DAT_0047a3e0, [_INQUIRE_GROUP_BASE], rec_40d)  # 0x401f04
    # 0x401f0c-0x401f4c: READ format label 0x2
    # RESOLVED (Frida dump of the native unit-2 open spec): the
    # STATUS token value pointer is 0x47a3d8 ("scratch") -
    # STATUS=SCRATCH opens a temporary scratch file (deleted at
    # close).  The earlier guess ("UNKNOWN" @0x47a40c) made the
    # port open a persistent fort.2 and read/write it across
    # runs, corrupting the solver flow and leaving garbage.
    rec_48e = _Q(lo=0x07, hi=DAT_0047a3d8.addr)          # [EBP-0x40]=7 [EBP-0x3c]=EBX ("scratch")
    rec_40e = _Q(lo=0x0B, hi=DAT_0047a3cc.addr)          # [EBP-0x38]=0xb [EBP-0x34]=0x47a3cc ("UNFORMATTED")
    _stage_inquire_groups(((rec_48e.lo, rec_48e.hi),
                           (rec_40e.lo, rec_40e.hi)))
    inquire_unit(local_2c, 0x02, _COOKIE, DAT_0047a3bc, [_INQUIRE_GROUP_BASE], rec_40e)  # 0x401f47

    # ==================================================================
    # 0x401f4f-0x40204d: title-card echo loop (READ until EOF)
    # ==================================================================
    # 0x401f4f-0x401f84: first READ (iolist {0, 0x48b830, 0x50})
    local_28[0] = 0
    iol_title = [0x50, title_card_buffer, 0]   # native memory order (asm 0x401f66-0x401f6c: len@-0x38, ptr@-0x34, term@-0x28)
    iVar3 = read_list_item(local_2c, 0x21, _COOKIE | 2, DAT_0047a484, iol_title, DAT_0047e4b4)  # 0x401f84
    while iVar3 != -1:
        # 0x401f9d-0x401fb0: copy 0x14 dwords from 0x48b830 to local_f4
        # (MOVSD.REP ECX=0x14; EDI=EBP-0xf0, ESI=0x48b830)
        # local_f4 models the 80-byte destination of the REP MOVSD
        # (copy the title bytes from the record buffer @0x48b830)
        from pansym.native.arena import image_arena as _ia
        _arena = _ia()
        for _i in range(0x50):
            local_f4[_i] = _arena.get(0x48B830 + _i, 0) & 0xFF
        iVar3 = string_length(local_f4, 0x50)             # 0x401fbc (stdcall, 2 args)
        if _trace.enabled("PANSYM_TRACE_TITLE_ECHO"):
            with open(_trace.path("PANSYM_TRACE_TITLE_ECHO"), "a") as _tf:
                _tf.write("echo iVar3=%r buf=%r\n" % (iVar3, bytes(local_f4[:48])))
        if iVar3 < 0:
            iVar3 = 0                                    # 0x401fc5
        local_28[0] = 0                                  # 0x401fde
        iol_echo = [0, title_card_buffer, 0]                  # [EBP-0x38] = iVar3
        iol_echo_i = [iVar3]
        formatted_write(local_2c, 0x42, _COOKIE, DAT_0047a484, [iVar3, title_card_buffer, 0], DAT_0047e4c0)  # 0x401ff8
        local_28[0] = 0                                  # 0x402017
        iVar3 = read_list_item(local_2c, 0x21, _COOKIE | 2, DAT_0047a484, iol_title, DAT_0047e4b4)  # 0x402035
    # ==================================================================
    # 0x40204d-0x4020df: REWIND unit 0x21; start-time; skip-cards loop
    # ==================================================================
    # Native shape (listing 0x402053-0x4020d9): do {
    #   local_2c[0] = 0; REWIND(0x21); start-time; READ(0x21, 0x47e4cc)
    # } while (read == -1);   [JZ 0x402053 @ 0x4020d9]
    # On success (read != -1) control falls through to the 0x402108
    # block, which runs exactly ONCE (it is NOT part of the loop).
    while True:
        local_28[0] = 0                                  # 0x40206c
        io_rewind_unit(local_2c, 0x21, _COOKIE)            # 0x402082 (cdecl, 3 args)
        local_time_seconds(time_start_seconds)                       # 0x402094 (stdcall, 1 ptr)
        # 0x40209c-0x4020d9: READ (iolist {0, 0x48b830, 0x50})
        iVar3 = read_list_item(local_2c, 0x21, _COOKIE | 2, DAT_0047a484, iol_title, DAT_0047e4cc)  # 0x4020c9
        if iVar3 != -1:                                  # 0x4020d1 CMP EAX,-1
            break                                        # 0x4020d9 JZ not taken -> 0x4020e1
        # read == -1: JZ 0x402053 taken -> rewind and read again
    # 0x4020e1-0x402108: blank-line read (unit 0x21, &DAT_0047a3b8, 0)
    local_28[0] = 0
    iVar3 = read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a3b8, 0, DAT_0047e4d8)  # 0x402108
    # 0x402110-0x402132: MOVSD.REP 0x14 from 0x48b830; CALL 0x44bd70
    # (the skip-cards READ(0x21,0x47e4cc) refilled 0x48b830 with the FIRST
    # card; native copies it to local_f4 here before string_length)
    from pansym.native.arena import image_arena as _ia3
    _arena3 = _ia3()
    for _i in range(0x50):
        local_f4[_i] = _arena3.get(0x48B830 + _i, 0) & 0xFF
    iVar3 = string_length(local_f4, 0x50)                 # 0x402129
    if iVar3 < 0:
        iVar3 = 0                                        # 0x402132
    # 0x402136-0x40218e: alloca probes + trace calls (return ids 0x40218e/0x402193)
    local_8 = _i32(iVar3 + 1)                            # 0x402145 INC ECX; [EBP-4]=ECX
    trace_hook_b(iVar3, local_8, iVar3, title_card_buffer, None)   # 0x402181 (EAX=EDX=old iVar3, ECX=iVar3+1, ESI=[EBP-0x30]+0x48b830)
    trace_hook_b(1, 1, None, DAT_0047a3b4, None)         # 0x40218e (EAX=EBX=1)
    # 0x402193-0x4021eb: alloca; trace; ESI = [EBP-0x34]+0x48b7f4
    # NATIVE SEMANTICS (capstone 2026-11-23 + frida WriteFile probes): the
    # runtime concatenates, into an alloca buffer,
    #   title(0x48b830, len=iVar3) // "=" (@0x47a3b4) //
    #   input-name stem (0x48b7f4, up to '.') // ".ou" (@0x47a414)
    # and the 0x40230d formatted_write (unit 0x25 = res, format 0x47e4e4)
    # emits it as res line 1: "Lab variant 0: naca-0015=input.ou".
    # The port stages the same bytes into a scratch arena cell.
    from pansym.native.arena import image_arena as _ia2
    _arena2 = _ia2()
    _t = bytes(local_f4[:max(0, iVar3)])
    _nm = bytearray()
    for _k in range(60):
        _b = _arena2.get(0x48B7F4 + _k, 0) & 0xFF
        if _b == 0 or _b == 0x2E:   # NUL or '.'
            break
        _nm.append(_b)
    _s = _t + b"=" + bytes(_nm) + b".ou"
    for _k, _b in enumerate(_s):
        _arena2[(0x48B900 + _k) & 0xFFFFFFFF] = _b
    _res_title = (len(_s), 0x48B900)
    ebx_b = _i32(local_8 + local_30)                     # 0x402198 ADD EBX,[EBP-0x2c]
    local_38.set_i32(lo=0, hi=0)
    trace_hook_b(local_8, ebx_b, None, local_34, None)   # 0x4021da
    trace_hook_b(local_30, ebx_b, None, input_file_name, None)  # 0x4021eb (ESI=[EBP-0x34]+0x48b7f4)
    # 0x4021f0-0x402244: alloca + trace pair (return ids 0x4021f0/0x402244)
    local_34 = 3                                         # 0x4021f5
    ebx_c = _i32(ebx_b + local_34)                       # 0x4021fc
    trace_hook_b(ebx_b, ebx_c, None, local_34, None)     # 0x402236
    trace_hook_b(ebx_b, ebx_c, None, DAT_0047a414, None)  # 0x402244
    # 0x402249-0x40228c: alloca; trace_hook_c; (return id 0x40228c)
    trace_hook_c(0, ebx_c, None, ebx_c, None)            # 0x402287 (EAX=EBX=0x402249 target's EBX)
    # 0x40228c-0x4022c7: alloca; trace (return id 0x4022cc)
    trace_hook_b(ebx_c, ebx_c, None, ebx_c, None)        # 0x4022c7 (EAX=EBX=EBX, ESI=[EBP-4])
    # 0x4022cc-0x4022e8: EAX=0x20; CALL 0x44a80d; FFREE ST6..ST0
    r4_44a80d = trace_hook_d(0x20)                       # 0x4022d7
    # 0x4022ea-0x40230d: local_3c = CONCAT44(alloca ptr, EDX);
    #   formatted_write(&local_2c, 0x25, cookie, 0x47a484, &local_3c, 0x47e4e4)
    local_34 = _res_title[1]                               # staged string addr
    local_38.set_i32(lo=_res_title[0], hi=local_34)        # (len, ptr) record
    formatted_write(local_2c, 0x25, _COOKIE, DAT_0047a484, local_38, DAT_0047e4e4)  # 0x40230d
    # 0x402315-0x402355: same shape, format label 0x25, string 0x47e4f0
    local_28[0] = 0                                      # 0x40232c
    local_38.set_i32(lo=0x69, hi=DAT_0047a348.addr)      # [EBP-0x38]=0x69 [EBP-0x34]=0x47a348
    formatted_write(local_2c, 0x25, _COOKIE, DAT_0047a484, local_38, DAT_0047e4f0)  # 0x402355
    # 0x40235d-0x402385: list-directed reads into the 0x26c5dcx block
    local_28[0] = 0                                      # 0x402371
    local_38.set_i32(lo=0x26C5DC0, hi=0)                 # native: MOV [EBP-0x38], &DAT_026c5dc0
    iVar3 = read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a340, local_38, DAT_0047e4fc)  # 0x402385
    local_38.set_i32(lo=0x26C5DC4, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x4023b1
    local_38.set_i32(lo=0x26C5DC8, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x4023d4
    local_38.set_i32(lo=0x26C5DCC, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x4023f7
    local_38.set_i32(lo=0x26C5DD0, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x40241a
    local_38.set_i32(lo=0x26C5DD4, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x40243d
    local_38.set_i32(lo=0x26C5DD8, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x402460
    local_38.set_i32(lo=0x26C5DAC, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x402483
    local_38.set_i32(lo=0x26C5DE0, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x4024a6
    local_38.set_i32(lo=0x26C5DE4, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x4024c9
    local_38.set_i32(lo=0x26C5DE8, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x4024ec
    local_38.set_i32(lo=0x26C5DEC, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x40250f
    local_38.set_i32(lo=0x26C5DF0, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x402532
    local_38.set_i32(lo=0x26C5D90, hi=0)
    read_list_value(local_2c, DAT_0047a340, local_38)       # 0x402555
    local_38.set_i32(lo=0x26C5D88, hi=0)
    read_list_value(local_2c, DAT_0047a338, local_38)       # 0x40256f

    # ==================================================================
    # 0x402577-0x402719: sign + default of iteration_passes; UNKNOWN-format warn
    # ==================================================================
    # 0x402577-0x402582: if (iteration_passes > 0) side_output_flag = 0;
    if iteration_passes.value > 0:
        side_output_flag.value = 0                           # 0x402588
    # 0x402594-0x4025a2: if (iteration_passes < 0) side_output_flag = 1;
    if iteration_passes.value < 0:
        side_output_flag.value = 1                           # 0x4025a2
    # 0x4025b2-0x4025b9: if (iteration_passes != 0) -> warning block
    if iteration_passes.value != 0:
        # 0x4025bf-0x402614: alloca probes; trace (return ids 0x40260c/0x402619)
        ebx_w = _i32(local_30 + 4)                       # 0x4025c4 ADD EBX,4; EDX=4
        trace_hook_b(local_30, ebx_w, 4, input_file_name, None)  # 0x402607
        trace_hook_b(ebx_w, ebx_w, 4, DAT_0047a330, None)     # 0x402614
        # 0x402619-0x402669: OPEN UNKNOWN record + trace_hook_c (ret 0x40266e)
        trace_hook_c(0, ebx_w, None, DAT_0047a42c, DAT_0047a40c)  # 0x402669
        # 0x40266e-0x4026a9: alloca + trace; EAX=0x20; CALL 0x44a80d (ret 0x4026ae)
        trace_hook_b(ebx_w, ebx_w, None, DAT_0047a42c, None)      # 0x4026a9
        r5_44a80d = trace_hook_d(0x20)                   # 0x4026b3
        # 0x4026c6-0x402705: INQUIRE record + inquire_unit (return id 0x40270a)
        rec_50 = _Q(lo=0, hi=ebx_w)                      # [EBP-0x50]=EDX(untracked) [EBP-0x4c]=EBX
        rec_4x = _Q(lo=0x07, hi=DAT_0047a40c.addr)       # [EBP-0x48]=7 [EBP-0x44]=0x47a40c
        rec_3x = _Q(lo=0x09, hi=DAT_0047a42c.addr)       # [EBP-0x40]=9 [EBP-0x3c]=0x47a42c
        inquire_unit(local_2c, 0x12, _COOKIE, DAT_0047a418, rec_50, rec_4x, rec_3x)  # 0x402705
    # ==================================================================
    # 0x40270d-0x402796: abs(); if (==1) 6 else keep; last_iteration_flag = (==1 &&
    #                    param_extra_read_flag==1)
    # ==================================================================
    esi_n = iteration_passes.value                           # 0x402713
    if esi_n < 0:                                        # 0x40271b JGE
        esi_n = _i32(-esi_n)                             # 0x40271d NEG ESI
    edi_n = 6                                            # 0x40271f
    if esi_n != 1:                                       # 0x402724 CMP 1; JZ 0x40272b skips
        edi_n = esi_n                                    # 0x402729 (native: JZ skips this MOV)
    iteration_passes.value = edi_n                           # 0x402734
    # 0x40273d-0x40274e: if (param_extra_read_flag==1 && param_card_present!=0) -> read 1 value
    if param_extra_read_flag.value == 1 and param_card_present.value != 0:
        local_28[0] = 0                                  # 0x40276c
        iVar3 = read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a3b8, 0, DAT_0047e510)  # 0x402781
    # ==================================================================
    # 0x402789-0x4028f2: if (param_card_present != 0) read parameter block
    # ==================================================================
    if param_card_present.value != 0:
        local_28[0] = 0                                  # 0x4027c4
        local_38.set_i32(lo=0x26C5D40, hi=0)             # 0x4027be
        iVar3 = read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a328, local_38, DAT_0047e230)  # 0x4027d5
        local_38.set_i32(lo=0x26C5D48, hi=0)
        read_list_value(local_2c, DAT_0047a328, local_38)   # 0x4027fe
        local_38.set_i32(lo=0x26C5D50, hi=0)
        read_list_value(local_2c, DAT_0047a328, local_38)   # 0x402821
        local_38.set_i32(lo=0x26C5D58, hi=0)
        read_list_value(local_2c, DAT_0047a328, local_38)   # 0x402844
        local_38.set_i32(lo=0x26C5D60, hi=0)
        read_list_value(local_2c, DAT_0047a328, local_38)   # 0x402867
        local_38.set_i32(lo=0x26C5D68, hi=0)
        read_list_value(local_2c, DAT_0047a328, local_38)   # 0x40288a
        local_38.set_i32(lo=0x26C5D20, hi=0)
        read_list_value(local_2c, DAT_0047a328, local_38)   # 0x40288d (LEA EDI chain; see listing)
        local_38.set_i32(lo=0x26C5D70, hi=0)
        read_list_value(local_2c, DAT_0047a328, local_38)   # 0x4028ad
        local_38.set_i32(lo=0x26C5D78, hi=0)
        read_list_value(local_2c, DAT_0047a320, local_38)   # 0x4028ea
    # ==================================================================
    # 0x4028f2-0x4029b3: zero-default the parameter block if a value is 0.0
    # ==================================================================
    # 0x4028f7-0x402908: FLD _DAT_026c5d48; FCOMP [0x47a318](0.0);
    #   AND AH,0x44; TEST AH,0x44; JNP 0x404929  -> JNP taken when NOT less-or-
    #   equal... native: JNP skips the assignment; assignment happens when
    #   _DAT_026c5d48 < 0.0 OR unordered? Reading: TEST AH,0x44 after FCOMP:
    #   C0|C3|C2 bits; JNP = jump if no parity -> (AH&0x44)==0 has PF... The
    #   decompiler read: if (_DAT_026c5d48 == 0.0) _DAT_026c5d48 = 1.0;
    #   listing bits C3(=equal) is bit 6 (0x40): JNP 0x404929 skips when the
    #   equal bit is CLEAR and C2 clear -> body runs iff ST0 == 0.0 (equal).
    if DAT_026c5d48.value == 0.0:                        # 0x4028f7 (FCOMP 0.0 @ equal)
        DAT_026c5d48.value = CONST_1_0.value          # 0x404929 FLD 1.0; FSTP
    if DAT_026c5d70.value == 0.0:                        # 0x40290e (JNP 0x40493a)
        DAT_026c5d70.value = CONST_1_0.value          # 0x40493a
    if DAT_026c5d78.value == 0.0:                        # 0x40292a (JNP 0x40494b)
        DAT_026c5d78.value = CONST_1_0.value          # 0x40494b
    if DAT_026c5d20.value == 0.0:                        # 0x402946 (JNP 0x40495c)
        DAT_026c5d20.value = CONST_1_0.value          # 0x40495c
    # 0x402962-0x4029b3: if (param_card_present == 0) fill whole block with defaults
    if param_card_present.value == 0:                          # 0x402969 JNZ 0x4029b3
        DAT_026c5d40.value = CONST_1_0.value          # 0x40296b FLD [0x47a310]; FSTP
        DAT_026c5d48.value = CONST_1_0.value          # 0x402977
        DAT_026c5d50.value = CONST_1_0.value          # 0x402983
        DAT_026c5d58.value = CONST_0_0.value          # 0x40298f FLD [0x47a318](0.0)
        DAT_026c5d60.value = CONST_0_0.value          # 0x40299b
        DAT_026c5d68.value = CONST_0_0.value          # 0x4029a7
    # ==================================================================
    # 0x4029b3-0x402a44: banner + FUN_00427070; branch on output_format_selector
    # ==================================================================
    local_28[0] = 0                                      # 0x4029cf
    local_34 = 1                                         # 0x4029db
    iol_banner2 = [1, DAT_0047a300, 0]                   # [EBP-0x30]=1 [EBP-0x34]=0x47a300
    formatted_write(local_2c, -1, _COOKIE, DAT_0047a484, iol_banner2, DAT_0047e51c)  # 0x4029fd
    FUN_00427070()                                      # 0x402a0b (native void FUN_00427070(); ESI=0x47a2f8 is not a callee arg — it feeds the formatted_write below)
    if _trace.enabled("PANSYM_STOP_AFTER_INPUT_CARDS"):
        # VERIFY iteration-18 harness gate: every geometry/consumption
        # array the influence matrices read is fully written by the
        # FUN_00427070 dispatch passes; skip the solver for fast dumps.
        raise SystemExit(0)
    local_28[0] = 0                                      # 0x402a28
    iol_banner3 = [4, DAT_0047a2f8, 0]                   # [EBP-0x38]=4 [EBP-0x34]=ESI
    formatted_write(local_2c, -1, _COOKIE, DAT_0047a484, iol_banner3, DAT_0047e52c)  # 0x402a3f
    # ==================================================================
    # 0x402a47-0x4030e5: if (output_format_selector == 2) -> .geo output block
    # ==================================================================
    if output_format_selector.value == 2:                          # 0x402a4d CMP 2; JNZ 0x4030ea
        ebx_g = _i32(local_30 + 4)                       # 0x402a5f
        trace_hook_b(local_30, ebx_g, 4, input_file_name, None)  # 0x402aa2 (ret 0x402aa7)
        trace_hook_b(ebx_g, ebx_g, 4, DAT_0047a2f0, None)     # 0x402aaf (ret 0x402ab4)
        trace_hook_c(0, ebx_g, None, DAT_0047a42c, DAT_0047a40c)  # 0x402b04 (ret 0x402b09)
        trace_hook_b(ebx_g, ebx_g, None, DAT_0047a42c, None)      # 0x402b44 (ret 0x402b49)
        r6_44a80d = trace_hook_d(0x20)                   # 0x402b4e
        rec_50g = _Q(lo=0, hi=ebx_g)                     # [EBP-0x50]=EDX(untracked) [EBP-0x4c]=EBX
        rec_4xg = _Q(lo=0x07, hi=DAT_0047a40c.addr)      # [EBP-0x48]=7 [EBP-0x44]=0x47a40c
        rec_3xg = _Q(lo=0x09, hi=DAT_0047a42c.addr)      # [EBP-0x40]=9 [EBP-0x3c]=0x47a42c
        inquire_unit(local_2c, 0x22, _COOKIE, DAT_0047a418, rec_50g, rec_4xg, rec_3xg)  # 0x402ba6
        local_28[0] = 0                                  # 0x402bc2
        iol_geo = [0x50, title_card_buffer, 0]                # [EBP-0x38]=0x50 [EBP-0x34]=0x48b830
        formatted_write(local_2c, 0x22, _COOKIE, DAT_0047a440, iol_geo, DAT_0047e53c)  # 0x402be3
        # 0x402bee-0x402bf1: [EBP-0x38]=[EBP-0x2c](local_30) [EBP-0x34]=0x48b7f4
        local_38.set_i32(lo=local_30, hi=input_file_name.addr)   # 0x402bee/0x402bf1
        write_record_value(local_2c, DAT_0047a440, local_38)   # 0x402c0c
        local_38.set_i32(lo=0x0D, hi=DAT_0047e550.addr)  # 0x402c14/0x402c17
        write_record_value(local_2c, DAT_0047a484, local_38)   # 0x402c36
        # 0x402c3e-0x402c71: write panel count (0x22) and value
        ebx_n = _i32(panel_count.value << 2)            # 0x402c44 SHL EBX,2
        local_28[0] = 0                                  # 0x402c58
        local_38.set_i32(lo=ebx_n, hi=0)
        formatted_write(local_2c, 0x22, _COOKIE, DAT_0047a2d8, local_38, DAT_0047e550)  # 0x402c6c
        local_38.set_i32(lo=panel_count.value, hi=0)    # 0x402c7a
        write_record_value(local_2c, DAT_0047a2d8, local_38)   # 0x402c8f
        local_38.set_i32(lo=section_count.value, hi=0)    # 0x402c9a
        write_record_value(local_2c, DAT_0047a2d0, local_38)   # 0x402cb5
        local_28[0] = 0                                  # 0x402cc8
        formatted_write(local_2c, 0x22, _COOKIE, DAT_0047a2cc, 0, DAT_0047e570)  # 0x402cdd
        # 0x402ce5-0x402eb9: for each panel: write 12 corner coordinates
        if panel_count.value > 0:                       # 0x402ced JLE 0x402eb9
            for _pn in range(panel_count.value):
                # 0x402cff-0x402eaa: FLD [ESI+off]; FSTP [EBP-0x38];
                #   write_record_value(&local_2c, 0x47a2c4, &local_3c) x 12
                # ESI advances by 8 per panel (ADD ESI,0x8 @ 0x402ead).
                base = _pn                                # element index of this panel
                # native byte offsets (FLD double ptr [ESI+disp/8] per panel,
                # ESI advances 8 per panel @ 0x402ead):
                geo_boffs = (0x0, 0xF9E0, 0x1F3C0, 0x3E78, 0x13858, 0x23238,
                             0x7CF0, 0x176D0, 0x270B0, 0xBB68, 0x1B548, 0x2AF28)
                for off in geo_boffs:
                    local_38.f = DAT_02673900.get(base + off // 8)   # 80-bit -> binary64 note
                    write_record_value(local_2c, DAT_0047a2c4, local_38)   # 0x402d24..
        # 0x402ec7-0x402ee5: write_record_value(&local_2c, 0x47a3b8, 0)
        write_record_value(local_2c, DAT_0047a3b8, 0)          # 0x402ee0
        # 0x402ee5-0x4030e5: section loop over section_count groups
        # local_4x = CONCAT44(section_count, 1) (@EBP-0x34/-0x38);
        # local_3c = CONCAT44(local_4x.hi, local_3c.lo+1) per iteration
        local_40.set_i32(lo=1, hi=section_count.value)    # 0x402eee-0x402ef4
        if section_count.value > 0:                       # 0x402efb TEST EBX; JLE 0x40496d
            sec_i = 0                                     # walks DAT_02673600 in 5-dword steps
            sec_p = 0                                     # walks section_ranges in 1-dword steps
            while True:                                   # do { ... } while (0 < remaining)
                local_48.set_i32(lo=local_40.lo, hi=local_40.hi)   # 0x402f37 area
                local_28[0] = 0                           # 0x402f3a
                formatted_write(local_2c, 0x22, _COOKIE, DAT_0047a2d8, local_48, DAT_0047e5c4)  # 0x402f4e
                trace_hook_c(None, 1, None, DAT_0047a458, None)      # 0x402f64 (ECX=1, ESI=0x47a458, EDI=EBP-0x60 alloca)
                trace_hook_c(None, 0x14, None, DAT_02673600, None)  # 0x402f74 (ECX=0x14, EDX=EBP-0x60, ESI=[EBP-4]=0x2673600)
                extraout_EDX_09 = None                    # EDX after call (untracked)
                local_48.set_i32(lo=0x15, hi=0)           # 0x402f7f
                write_record_value(local_2c, DAT_0047a484, local_48)               # 0x402f95
                # 0x402fa9-0x402fb8: ESI = [EBX+0x98] - [EBX] + 1 (BX = 0x26c58ec + sec_p)
                iVar3 = _i32((section_ranges  # native: MOV ESI,[EBX+0x98]; SUB [EBX]; INC
                              [sec_p + 0x26]
                              - section_ranges[sec_p]) + 1)
                local_48.set_i32(lo=iVar3, hi=extraout_EDX_09 or 0)
                local_28[0] = 0                           # 0x402fbd
                formatted_write(local_2c, 0x22, _COOKIE, DAT_0047a2d0, local_48, DAT_0047e5dc)  # 0x402fd1
                if iVar3 > 0:                             # 0x402fe9 JLE 0x4030bd
                    iVar17 = _i32(section_ranges[sec_p] * 4 - 3)   # 0x402ff1-0x402ff4
                    iVar16 = iVar17                        # 0x402ff7
                    iVar17 = _i32(iVar17 + 2)              # 0x402ff9 ADD EAX,2 -> -1 total
                    while True:                           # inner do-while over iVar3
                        local_48.set_i32(lo=4, hi=0)      # 0x40300e
                        local_28[0] = 0                   # 0x403015
                        formatted_write(local_2c, 0x22, _COOKIE, DAT_0047a2d8, local_48, DAT_0047e5f0)  # 0x40302c
                        local_48.set_i32(lo=iVar16, hi=0)  # 0x403034
                        write_record_value(local_2c, DAT_0047a2d8, local_48)          # 0x403049
                        local_48.set_i32(lo=_i32(iVar17 - 1), hi=0)             # 0x403057
                        write_record_value(local_2c, DAT_0047a2d8, local_48)          # 0x403069
                        local_48.set_i32(lo=_i32(iVar17 + 1), hi=0)             # 0x403077
                        write_record_value(local_2c, DAT_0047a2d8, local_48)          # 0x403089 (LEA EDX,[0x47a2d8])
                        local_48.set_i32(lo=iVar17, hi=0)
                        write_record_value(local_2c, DAT_0047a2d0, local_48)          # 0x4030a6
                        iVar16 = _i32(iVar16 + 4)          # 0x4030ae
                        iVar17 = _i32(iVar17 + 4)          # 0x4030b1
                        iVar3 = _i32(iVar3 - 1)            # 0x4030b4
                        if not (iVar3 > 0):
                            break
                sec_i += 5                                # 0x4030c4 ADD ECX,0x14
                sec_p += 1                                # 0x4030cd ADD EBX,4
                local_40.set_i32(lo=_i32(local_40.lo + 1), hi=_i32(local_40.hi - 1))  # 0x4030c3/0x4030d9
                if not (local_40.hi > 0):                 # 0x4030dd TEST ESI; JG 0x402f15
                    break
        # 0x4030e5: JMP 0x40496d — close unit 0x22 and STOP(" .geo")
        io_close_unit(local_2c, 0x22, _COOKIE, DAT_0047a2bc, 0)      # 0x4049a3
        # native: hasNoReturn — control does not come back
        runtime_stop(DAT_0047a2b4, 5, _COOKIE, 0, 0)     # 0x4049c3 (" .geo", 5)
        return                                           # runtime_stop does not return
    # ==================================================================
    # 0x4030ea-0x4049c7: if (output_format_selector == 3) -> .dxf output block
    # ==================================================================
    if output_format_selector.value == 3:                          # 0x4030ea CMP 3; JZ 0x4049cb
        ebx_d = _i32(local_30 + 4)                       # 0x4049d0
        trace_hook_b(local_30, ebx_d, 4, input_file_name, None)  # 0x404a19 (ret 0x404a1e)
        trace_hook_b(ebx_d, ebx_d, 4, DAT_0047a2ac, None)     # 0x404a26 (ret 0x404a2b)
        trace_hook_c(0, ebx_d, None, DAT_0047a42c, DAT_0047a40c)  # 0x404a7b
        trace_hook_b(ebx_d, ebx_d, None, DAT_0047a42c, None)      # 0x404abb
        r7_44a80d = trace_hook_d(0x20)                   # 0x404ac5
        rec_50d = _Q(lo=0, hi=ebx_d)                     # [EBP-0x50]=EDX(untracked) [EBP-0x4c]=EBX
        rec_4xd = _Q(lo=0x07, hi=DAT_0047a40c.addr)
        rec_3xd = _Q(lo=0x09, hi=DAT_0047a42c.addr)
        inquire_unit(local_2c, 0x22, _COOKIE, DAT_0047a418, rec_50d, rec_4xd, rec_3xd)  # 0x404b23
        # 0x404b28-0x404b7d: CALL 0x401000 with 13 array pointers (stdcall)
        dxf_write_entities(DAT_02673900, DAT_026832e0, DAT_02692cc0, DAT_02677778,
                     DAT_02687158, DAT_02696b38, DAT_0267b5f0, DAT_0268afd0,
                     DAT_0269a9b0, DAT_0267f468, DAT_0268ee48, DAT_0269e828,
                     panel_count)                       # 0x404b7d (callee cleans 0x34)
        local_28[0] = 0                                  # 0x404b8d
        io_close_unit(local_2c, 0x22, _COOKIE, DAT_0047a2bc, 0)  # 0x404ba1
        runtime_stop(DAT_0047a2a0, 9, _COOKIE, 0, 0)     # 0x404bc7 ("O'k  .dxf", 9)
        return                                           # runtime_stop does not return

    # ==================================================================
    # 0x4030fa-0x4034c3: calculation path — read run parameters, set up
    # rotation matrix, fall into the outer iteration loop at LAB_004034c3
    # ==================================================================
    local_28[0] = 0                                      # 0x403108
    iVar3 = read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a3b8, 0, DAT_0047e258)  # 0x403123
    # 0x40312b-0x40317f: read run-control ints; native record at EBP-0x48:
    #   [EBP-0x48]=1 [EBP-0x44]=0x26735e0 [EBP-0x40]=1 [EBP-0x3c]=5 [EBP-0x38]=4
    local_28[0] = 0                                      # 0x40313f
    rec_run = [1, 0x26735E0, 1, 5, 4]
    read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a298, rec_run, DAT_0047e21c)  # 0x40317a
    local_28[0] = 0                                      # 0x40318d
    read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a3b8, 0, DAT_0047e258)  # 0x4031a8
    # 0x4031b0-0x4031e2: first list-directed read (target 0x26735b0)
    local_28[0] = 0                                      # 0x4031cb
    local_38.set_i32(lo=0x26735B0, hi=0)                 # [EBP-0x38] = &mach_number
    read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a328, local_38, DAT_0047e208)  # 0x4031e2
    local_38.set_i32(lo=0x2673540, hi=0)
    read_list_value(local_2c, DAT_0047a328, local_38)       # 0x40320e
    local_38.set_i32(lo=0x2673548, hi=0)
    read_list_value(local_2c, DAT_0047a328, local_38)       # 0x403231
    local_38.set_i32(lo=0x2673510, hi=0)
    read_list_value(local_2c, DAT_0047a328, local_38)       # 0x403254
    local_38.set_i32(lo=0x2673518, hi=0)
    read_list_value(local_2c, DAT_0047a328, local_38)       # 0x403277
    local_38.set_i32(lo=0x2673508, hi=0)
    read_list_value(local_2c, DAT_0047a328, local_38)       # 0x40329a
    local_38.set_i32(lo=0x26734E8, hi=0)
    read_list_value(local_2c, DAT_0047a328, local_38)       # 0x4032bd
    local_38.set_i32(lo=0x26734E0, hi=0)
    read_list_value(local_2c, DAT_0047a290, local_38)       # 0x4032e0
    local_38.set_i32(lo=0x26734E4, hi=0)
    read_list_value(local_2c, DAT_0047a288, local_38)       # 0x403303
    # 0x403327-0x403356: echo the just-read alpha (0x25)
    local_28[0] = 0                                      # 0x40333f
    local_38.f = mach_number.value                      # 0x403327 FLD/FSTP [EBP-0x38]
    formatted_write(local_2c, 0x25, _COOKIE, DAT_0047a2c4, local_38, DAT_0047e610)  # 0x403356
    # 0x40335e-0x4033c1: echo beta (0x2673540) and gamma (0x2673548), mach
    local_38.f = flow_alpha_rad.value                      # 0x403364
    write_record_value(local_2c, DAT_0047a2c4, local_38)       # 0x403379
    local_38.f = flow_skew_rad.value                      # 0x403387
    write_record_value(local_2c, DAT_0047a2c4, local_38)       # 0x40339c
    local_38.f = flow_second_angle.value                      # 0x4033aa
    write_record_value(local_2c, DAT_0047a280, local_38)       # 0x4033bc
    # 0x4033c1-0x4033f6: bVar2 = (_DAT_026734e8 < 0.0); if so ABS; area_sign_flag = bVar2
    # native: FST ST1; FCOMP [0x47a318]; AND AH,0x5; JZ skip — body runs iff
    # value < 0.0 (or unordered); equal takes the skip.
    bVar2 = reference_area.value < 0.0                     # 0x4033cf-0x4033e4
    if bVar2:
        reference_area.value = abs(reference_area.value)     # 0x4033e6 FLD ST0; FABS; FSTP ST1
    area_sign_flag.value = _i32(1 if bVar2 else 0)         # 0x4033d9 / 0x4033e8
    # 0x4033f6-0x403403: FLD _DAT_02673548; FCHS; FSTP ST2 — the negated
    # gamma lives ONLY in an x87 register (ST2); memory 0x2673548 keeps its
    # original value until the FST at 0x403463.
    gamma_neg = -flow_skew_rad.value                      # x87 stack value (ST2)
    if abs(DAT_02673508.value) < CONST_1E_4.value:     # 0x403405-0x403418 FABS; FCOMP 1e-4
        DAT_02673508.value = CONST_1_0.value          # 0x40341a
    # 0x403426-0x40343b: if (wake_coupling_flag == 0) _DAT_02673508 = 1.0
    if wake_coupling_flag.value == 0:                          # 0x403426 CMP dword; JNZ 0x40343b
        DAT_02673508.value = CONST_1_0.value          # 0x40342f
    # 0x40343b-0x4034c3: build the rotation matrix (FSINCOS block, 80-bit)
    reference_area.value = reference_area.value * CONST_1E6.value   # 0x40343d FMUL 1e6
    flow_alpha_rad.value = flow_alpha_rad.value / CONST_DEG_PER_RAD.value   # 0x403449 FDIV 57.3
    # 0x40345b-0x403469: FLD ST1(=gamma_neg); FDIV 57.3; FST [0x2673548]
    fVar23 = gamma_neg / CONST_DEG_PER_RAD.value              # 80-bit intermediates
    flow_skew_rad.value = fVar23                          # 0x403463 FST
    fVar28 = math.cos(fVar23)   # 0x403469 FSINCOS -> cos @ ST2 (80-bit note)
    fVar24 = math.sin(fVar23)   #                        sin @ ST3
    fVar23b = math.cos(flow_alpha_rad.value)  # 0x403473 FSINCOS on phi
    fVar25 = math.sin(flow_alpha_rad.value)
    rot_r11.value = fVar28 * fVar23b                # 0x403485-0x403489
    rot_r21.value = fVar25                          # 0x40348f-0x403491
    rot_r31.value = -(fVar23b * fVar24)             # 0x403497-0x40349d
    rot_r11_copy.value = rot_r11.value              # 0x4034a3-0x4034a9
    rot_r21_copy.value = rot_r21.value              # 0x4034af-0x4034b1
    rot_r31_copy.value = rot_r31.value              # 0x4034b7-0x4034bd

    # ==================================================================
    # LAB_004034c3 — outer iteration loop head (0x4034c3..0x403916)
    # ==================================================================
    # x87 register carry-in: ST5 (modelled as fVar27 below) survives from
    # the pre-loop rotation-matrix block; when the panel loop body never
    # runs (panel_count <= 0) the native register still holds a value, so
    # seed the model (the seed is unobservable — the 0x4042e6/0x4043e0/
    # 0x4044ee shuffles never store it when the body is skipped).
    fVar27 = 0.0
    while True:                                          # native: do-while via gotos
        # 0x4034c3-0x4034e9: arg = 1.0 - b0*b0; CALL 0x44c058 (FFREE ST7..ST1)
        _arg = CONST_1_0.value - mach_number.value * mach_number.value  # FSUBR
        fVar26 = x87_sqrt(_arg)                      # 0x4034e9 (ST0 arg/result)
        beta_compressibility.value = fVar26                      # 0x4034f0 FST
        inv_beta_compressibility.value = CONST_1_0.value / fVar26  # 0x403503 FDIV ST0,ST2
        # 0x403511-0x403549: local_3c = alpha*57.3 - ref_moment_x;
        #                    local_44 = -(beta*57.3) - ref_moment_y;
        #                    local_4c = mach_number (as formatted_write arg)
        # exact native expressions (listing 0x403511-0x403540):
        local_38.f = (flow_alpha_rad.value * CONST_DEG_PER_RAD.value
                      - ref_moment_x.value)              # FSUB [0x02673450]
        local_40.f = (-(flow_skew_rad.value * CONST_DEG_PER_RAD.value)
                      - ref_moment_y.value)              # FCHS; FSUB [0x02673448]
        local_48.f = mach_number.value                  # 0x403543-0x403549
        # 0x40354c-0x40355e: formatted_write(&local_2c, 0x42, cookie, 0x47a2c4,
        #                                 &local_4c, 0x47e324)
        local_28[0] = 0                                  # 0x403532
        formatted_write(local_2c, 0x42, _COOKIE, DAT_0047a2c4, local_48, DAT_0047e324)  # 0x40355e
        local_48.f = local_38.f                          # 0x403569-0x403575
        write_record_value(local_2c, DAT_0047a2c4, local_48)   # 0x403581
        local_48.f = local_40.f                          # 0x40358f-0x403595
        write_record_value(local_2c, DAT_0047a2c4, local_48)   # 0x4035a1
        local_48.f = flow_second_angle.value                  # 0x4035af-0x4035b8
        fVar26b = write_record_value(local_2c, DAT_0047a280, local_48)  # 0x4035c1
        # 0x4035c9-0x4035d8: local_4c = 10000.0 (literal [0x47a260])
        local_48.f = 10000.0                             # running minimum
        # ------------------------------------------------------------------
        # 0x4035d8-0x403707: loop 1 — min half-diagonal over wake/panel
        # corner array DAT_0267b5f0. Element offsets below are in DOUBLE
        # elements (listing byte displacement / 8). 80-bit x87 intermediates.
        # ------------------------------------------------------------------
        if panel_count.value > 0:                       # 0x4035e3 TEST EDX; JLE
            for _pi in range(panel_count.value):        # DEC EDX; JG loop
                d = lambda k: DAT_0267b5f0.get(_pi + k)  # noqa: E731
                fVar23 = (((d(1999) + d(0)) - d(-3998) - d(-1999)) * 0.5)
                # 0x403612-0x40362a: FLD [ECX+0x13858]; FADD [ECX+0xf9e0];
                #   FSUB [ECX+0x7cf0](+3998 elts); FSUB [ECX+0xbb68]
                fVar24 = (((d(9995) + d(7996)) - d(3998) - d(5997)) * 0.5)
                fVar27 = (((d(17991) + d(15992)) - d(11994) - d(14009)) * 0.5)
                fVar28 = (((d(1999) - d(0)) - d(-3998) + d(-1999)) * 0.5)
                # 0x40366e-0x403686: same as fVar24 but with minus/plus swapped
                fVar25 = (((d(9995) - d(7996)) - d(3998) + d(5997)) * 0.5)
                in_ST5 = (((d(17991) - d(15992)) - d(11994) + d(14009)) * 0.5)
                sum_plus = fVar27 * fVar27 + fVar23 * fVar23 + fVar24 * fVar24   # 0x4036ae-0x4036d4
                sum_minus = in_ST5 * in_ST5 + fVar28 * fVar28 + fVar25 * fVar25
                fVar24m = sum_minus                        # 0x4036d6 FCOMP ST3
                if sum_plus < sum_minus:                 # JP skips FLD ST1/FSTP ST4
                    fVar24m = sum_plus
                if fVar24m < local_48.f:                 # 0x4036e5 FCOMP [EBP-0x48]
                    local_48.f = fVar24m                 # 0x4036f6-0x4036f8
        # ------------------------------------------------------------------
        # 0x403707-0x4038fa: loop 2 — same min search over body/wake rows.
        # Listing-derived expressions (Ghidra's spacebase offsets for this
        # block were unreliable; offsets below are the listing's byte
        # displacements on EAX = 0x2664080 + group*0x960 + idx*8).
        # ------------------------------------------------------------------
        if wake_coupling_flag.value != 0 and DAT_026c5da0.value > 0:  # 0x403707/0x40371e
            _base_el = 0                                  # DAT_02664080 element base
            for _g in range(DAT_026c5da0.value):          # DEC EDI; JG 0x403733
                local_5x.f = 0.0                          # 0x403733-0x403744 (double 0.0)
                iVar17 = _i32(_iarr_get(DAT_0265382c, _g))          # *piVar9
                _n16 = _i32(_iarr_get(DAT_0265382c, _g + 3))        # piVar9[3] (dwords)
                while iVar17 > 0:                         # 0x403749 TEST EBX; JLE 0x4038e2
                    iVar16 = _n16
                    while iVar16 > 0:                     # 0x40375c TEST ECX; JLE 0x4038d9
                        # counter += 1.0; idx = trunc(counter) (FISTP chop)
                        local_5x.f = local_5x.f + 1.0     # 0x403764-0x40376d
                        iVar1 = _trunc_f2i(local_5x.f)    # 0x403770-0x403787 (CW 0xc00)
                        _el = _base_el + iVar1            # EAX = base + idx*8
                        m = lambda k: DAT_02664080.get(_el + k)  # noqa: E731
                        o = lambda k: m(k)                # byte-disp access helper
                        # listing displacements (bytes) -> element = disp/8
                        _p1 = o(-0x968 // 8)              # 0x403794
                        _p2 = o(0x4AF8 // 8)              # 0x40379c
                        _p3 = o(-0xB228 // 8)             # 0x4037a8
                        _p4 = o(-0x5DC8 // 8)             # 0x4037b2
                        # local_64 = ((_p2 + _p1) - _p3 - _p4) * 0.5   (0x40379c-0x4037c4)
                        local_60.f = ((_p2 + _p1) - _p3 - _p4) * 0.5
                        # local_6c = [EAX-0x9608]; local_74 = [EAX-0x41a8]
                        local_68.f = o(-0x9608 // 8)      # 0x4037db
                        local_70.f = o(-0x41A8 // 8)      # 0x4037e6
                        # local_7c = (([EAX+0x6718] + [EAX+0x12b8])
                        #             - local_6c - local_74) * 0.5   (0x4037c7-0x4037fa)
                        local_78.f = ((o(0x6718 // 8) + o(0x12B8 // 8))
                                      - local_68.f - local_70.f) * 0.5
                        # local_8c = [EAX+0x2ed8]; local_84 = [EAX+0x8338];
                        # local_94 = [EAX-0x79e8]; local_9c = [EAX-0x2588]
                        local_80.f = o(0x2ED8 // 8)       # 0x4037fd
                        local_88.f = o(0x8338 // 8)       # 0x403806
                        local_90.f = o(-0x79E8 // 8)      # 0x403817
                        local_98.f = o(-0x2588 // 8)      # 0x403825
                        # t2 = (([EAX-0x968] - ... ) see listing 0x403846-0x403854:
                        #   FLD ST3(_p2); FSUB ST3(_p1); FSUB ST6(_p3); FADD ST7(_p4)
                        t2 = (((_p2 - _p1) - _p3) + _p4) * 0.5
                        # s2 (0x403856-0x403866): FLD ST1(=o6); FSUB ST1(o5);
                        #   FSUB local_6c; FADD local_74
                        s2 = (((o(0x6718 // 8) - o(0x12B8 // 8)) - local_68.f)
                              + local_70.f) * 0.5
                        # t3 (0x403868-0x403883): local_84 - local_8c - local_94
                        #   + local_9c   [listing: FSUB local_8c — sign differs
                        #   from Ghidra's rendering; squared, identical]
                        t3 = ((local_88.f - local_80.f) - local_90.f + local_98.f) * 0.5
                        # s3 (0x4038ab-block term): local_84 + local_8c - local_94
                        #   - local_9c
                        s3 = ((local_88.f + local_80.f) - local_90.f - local_98.f) * 0.5
                        # sum-of-squares (0x403885-0x4038a9); the native code
                        # groups them as ST3 = local_7c^2+local_64^2+s3^2 and
                        # ST4 = s2^2+t2^2+t3^2 (validated by x87 simulation);
                        # Ghidra's pseudocode groups differently but the min
                        # over both sums is value-identical.
                        sumA = local_78.f * local_78.f + local_60.f * local_60.f + s3 * s3
                        sumB = s2 * s2 + t2 * t2 + t3 * t3
                        mm = sumA                                  # 0x4038ab FCOMP ST4
                        if sumB < sumA:                            # JP 0x4038ba
                            mm = sumB
                        if mm < local_48.f:                        # 0x4038ba FCOMP
                            local_48.f = mm                        # 0x4038cb-0x4038cd
                        iVar16 = _i32(iVar16 - 1)                  # 0x4038d0
                    iVar17 = _i32(iVar17 - 1)                      # 0x4038d9
                _base_el += 0x960 // 8                             # 0x4038eb ADD 0x960
        # ------------------------------------------------------------------
        # 0x4038fa-0x403916: _DAT_02653818 = x87_sqrt(min) * 0.4
        # ------------------------------------------------------------------
        fVar23c = x87_sqrt(local_48.f)               # 0x40390b (ST0 = min)
        min_half_diagonal.value = fVar23c * CONST_0_4.value  # 0x403910 FMUL 0.4

        # ------------------------------------------------------------------
        # 0x40391c-0x403985: apply_gunpack_transform; save/reset run flags
        # ------------------------------------------------------------------
        apply_gunpack_transform()                                   # 0x40391c
        DAT_02673500.value = CONST_1_0.value          # 0x403921-0x40392f (=1.0)
        DAT_02653800.value = DAT_026735e0.value          # 0x403927/0x403935
        DAT_02673508.value = CONST_1_0.value          # 0x40393d-0x403949 (=1.0)
        DAT_02653808.value = DAT_026735e8.value          # 0x403943/0x403955
        DAT_02653804.value = DAT_026735e4.value          # 0x403949?/0x40396d
        DAT_0265380c.value = DAT_026735ec.value          # 0x40395b/0x403973
        DAT_02653810.value = DAT_026735f0.value          # 0x403961/0x403979
        DAT_026735f0.value = 0                           # 0x40397f
        DAT_026735f4.value = 0                           # 0x403985
        # ------------------------------------------------------------------
        # 0x40398b-0x403ad5: zero DAT_02643e20[.,+1999,+3998,+5997] and
        # DAT_02634430[.]; unrolled by 4 (JG 3 loop) + remainder loop
        # ------------------------------------------------------------------
        _n = panel_count.value
        if _n > 0:                                        # 0x40398d JLE 0x403ad5
            _i = 0
            while _n > 3:                                 # 0x4039a2 JLE remainder
                for _k in (0, 1999, 3998, 5997):
                    DAT_02643e20.set(_i + _k, 0.0)
                for _k in (0, 1, 2, 3):
                    DAT_02634430.set(_i + _k, 0.0)
                _i += 4
                _n -= 4                                   # 0x4039ae SUB EDX,4
            while _n > 0:                                 # remainder do-while
                DAT_02643e20.set(_i, 0.0)
                DAT_02643e20.set(_i + 1999, 0.0)
                DAT_02643e20.set(_i + 3998, 0.0)
                DAT_02643e20.set(_i + 5997, 0.0)
                DAT_02634430.set(_i, 0.0)
                _i += 1
                _n -= 1
        DAT_02618ee0.value = CONST_1_0.value          # 0x403ad5-0x403adb (=1.0)
        combine_unit_flow_solutions()                                   # 0x403aef
        DAT_026735f0.value = DAT_02653810.value          # 0x403af4-0x403b01
        if wake_coupling_flag.value != 0:                      # 0x403b07 JZ 0x403b1c
            FUN_00406104()                               # 0x403b17
        # ------------------------------------------------------------------
        # 0x403b1e-0x403d17: refinement pass (only when both flags nonzero)
        # SETZ BL = (refine_enable_flag==0); SETZ AL = (iteration_continue_flag==0); OR; JNZ
        # ------------------------------------------------------------------
        if refine_enable_flag.value != 0 and iteration_continue_flag.value != 0:
            surface_geometry_relaxation()                               # 0x403b4a
            FUN_00408ab2(DAT_0047a24c)                   # 0x403b65
            FUN_00408ab2(DAT_0047a248)                   # 0x403b6b
            FUN_00408ab2(DAT_0047a244)                   # 0x403b71
            apply_gunpack_transform()                               # 0x403b79
            DAT_026735e0.value = DAT_02653800.value      # 0x403b7e-0x403b9c
            DAT_026735e4.value = DAT_02653804.value      # 0x403b84-0x403ba2
            DAT_026735e8.value = DAT_02653808.value      # 0x403b8a-0x403ba8
            DAT_026735ec.value = DAT_0265380c.value      # 0x403b90-0x403bae
            DAT_026735f0.value = DAT_02653810.value      # 0x403b96-0x403bb4
            combine_unit_flow_solutions()                               # 0x403bba
            # 0x403bbf-0x403c0e: alloca probes + trace pair (ids 0x403c13/0x403c21)
            edx_r = _i32(local_30 + 6)                   # 0x403bcb ADD [EBP-4]=6
            trace_hook_b(local_30, edx_r, None, input_file_name, None)  # 0x403c0e
            trace_hook_b(6, edx_r, None, DAT_0047a23c, None)         # 0x403c1c
            # 0x403c21-0x403c70: OPEN record + trace_hook_c (ret id 0x403c75)
            trace_hook_c(0, edx_r, None, DAT_0047a42c, DAT_0047a40c)  # 0x403c70
            # 0x403c75-0x403cae: alloca + trace; EAX=0x20; CALL 0x44a80d
            trace_hook_b(edx_r, edx_r, None, DAT_0047a42c, None)      # 0x403cae
            r8_44a80d = trace_hook_d(0x20)               # 0x403cb8
            # 0x403ccb-0x403d0a: INQUIRE record + inquire_unit (label 0x26)
            rec_60 = _Q(lo=edx_r, hi=0)                  # [EBP-0x60]=EBX [EBP-0x5c]=EDX
            rec_58 = _Q(lo=0x07, hi=DAT_0047a40c.addr)   # [EBP-0x58]=7 [EBP-0x54]=0x47a40c
            rec_50r = _Q(lo=0x09, hi=DAT_0047a42c.addr)  # [EBP-0x50]=9 [EBP-0x4c]=0x47a42c
            inquire_unit(local_2c, 0x26, _COOKIE, DAT_0047a418, rec_60, rec_58, rec_50r)  # 0x403d0a
            fVar23d = FUN_00426c35()                     # 0x403d12
        # ==================================================================
        # 0x403d17-0x4048a7: inner iteration do-while
        # ==================================================================
        while True:                                      # native do-while
            DAT_026735f4.value = 0                       # 0x403d27
            # 0x403d2d-0x403e75: same unrolled zero fill as above
            _n = panel_count.value
            if _n > 0:                                    # 0x403d2d TEST EDI; JLE 0x403e75
                _i = 0
                while _n > 3:                             # 0x403d42 JLE remainder
                    for _k in (0, 1999, 3998, 5997):
                        DAT_02643e20.set(_i + _k, 0.0)
                    for _k in (0, 1, 2, 3):
                        DAT_02634430.set(_i + _k, 0.0)
                    _i += 4
                    _n -= 4
                while _n > 0:
                    DAT_02643e20.set(_i, 0.0)
                    DAT_02643e20.set(_i + 1999, 0.0)
                    DAT_02643e20.set(_i + 3998, 0.0)
                    DAT_02643e20.set(_i + 5997, 0.0)
                    DAT_02634430.set(_i, 0.0)
                    _i += 1
                    _n -= 1
            local_8 = 1                                  # 0x403e7b [EBP-4]=1
            DAT_02618ee0.value = CONST_1_0.value      # 0x403e75-0x403e85 (=1.0)
            fVar23e = pressure_coefficient(_Ptr32(local_8))      # 0x403ea9 (PUSH ESI=&[EBP-4]; native passes &[EBP-4])
            FUN_00424732()                               # 0x403eb1
            local_time_seconds(time_now_seconds)                   # 0x403ebd
            local_28[0] = 0                              # 0x403eda
            local_48.set_i32(lo=0x0C, hi=DAT_0047a22c.addr)  # 0x403ed0-0x403ed7
            write_unit_string(local_2c, 0x42, _COOKIE, DAT_0047a440, local_48)  # 0x403eea
            local_48.set_i32(lo=_i32(time_now_seconds.value - time_start_seconds.value), hi=0)
            write_unit_int(local_2c, DAT_0047a2d8, local_48)                # 0x403f19
            local_48.set_i32(lo=9, hi=DAT_0047a220.addr)                  # 0x403f21-0x403f24
            write_unit_int(local_2c, DAT_0047a484, local_48)                # 0x403f3f
            # ------------------------------------------------------------------
            # 0x403f47-0x4042e6: iteration loop over iteration_passes passes
            # ------------------------------------------------------------------
            if iteration_passes.value != 0:                  # 0x403f4e JZ 0x4042e6
                iVar3 = 1
                for _it in range(iteration_passes.value):    # ESI countdown; EBX=iVar3
                    # 0x403f77-0x403fa9: clear per-pass flags; c5d84 = (iVar3==count)
                    DAT_026735e0.value = 0               # 0x403f85
                    DAT_026735f0.value = 0               # 0x403f8b
                    DAT_026735e8.value = 0               # 0x403f91
                    DAT_026735ec.value = 0               # 0x403f97
                    last_iteration_flag.value = _i32(1 if iVar3 == iteration_passes.value else 0)  # 0x403f9d
                    local_28[0] = 0                      # 0x403fa0
                    DAT_026735e4.value = 0               # 0x403fa3
                    DAT_026735f4.value = 1               # 0x403fc7
                    local_48.set_i32(lo=0x14, hi=DAT_0047a208.addr)      # 0x403fc4-0x403fd4
                    formatted_write(local_2c, 0x42, _COOKIE, DAT_0047a440, local_48, DAT_0047e2f0)  # 0x403fec
                    local_48.set_i32(lo=iVar3, hi=0)     # 0x403ff4
                    write_record_value(local_2c, DAT_0047a2d0, local_48)       # 0x404006
                    if side_output_flag.value == 1:          # 0x40400e CMP 1; JNZ 0x40407f
                        local_48.set_i32(lo=0x14, hi=DAT_0047a208.addr)  # 0x404039-0x404040
                        local_28[0] = 0                  # 0x404043
                        formatted_write(local_2c, 0x12, _COOKIE, DAT_0047a440, local_48, DAT_0047e2f0)  # 0x40405d
                        local_48.set_i32(lo=iVar3, hi=0)  # 0x404065
                        write_record_value(local_2c, DAT_0047a2d0, local_48)   # 0x404077
                    if last_iteration_flag.value == 1:          # 0x404082 CMP 1; JNZ 0x404133
                        local_48.f = mach_number.value  # 0x40408f-0x404097
                        local_28[0] = 0                  # 0x4040b1
                        formatted_write(local_2c, 0x12, _COOKIE, DAT_0047a2c4, local_48, DAT_0047e324)  # 0x4040c8
                        local_48.f = local_38.f          # 0x4040d3-0x4040df
                        write_record_value(local_2c, DAT_0047a2c4, local_48)   # 0x4040e8
                        local_48.f = local_40.f          # 0x4040f3-0x4040ff
                        write_record_value(local_2c, DAT_0047a2c4, local_48)   # 0x404108
                        local_48.f = flow_second_angle.value  # 0x404113-0x404122
                        write_record_value(local_2c, DAT_0047a280, local_48)   # 0x40412b
                    if last_iteration_flag.value == 1:          # 0x404133 CMP 1; JNZ 0x4041a4
                        local_28[0] = 0                  # 0x404168
                        local_48.set_i32(lo=0x14, hi=DAT_0047a208.addr)  # 0x40415e-0x404165
                        formatted_write(local_2c, 0x12, _COOKIE, DAT_0047a440, local_48, DAT_0047e2c0)  # 0x404182
                        local_48.set_i32(lo=iVar3, hi=0)  # 0x40418a
                        write_record_value(local_2c, DAT_0047a2d0, local_48)   # 0x40419c
                    local_c = iVar3                      # 0x4041a4 [EBP-8]=EBX
                    FUN_0041062a(local_c)                # 0x4041c8 (PUSH EDI=&[EBP-8])
                    iVar3 = local_c                      # 0x40425b reload
                    local_time_seconds(time_now_seconds)           # 0x4041ce
                    local_28[0] = 0                      # 0x4041e8
                    local_48.set_i32(lo=0x0C, hi=DAT_0047a22c.addr)      # 0x4041e1
                    write_unit_string(local_2c, 0x42, _COOKIE, DAT_0047a440, local_48)  # 0x4041fe
                    local_48.set_i32(lo=_i32(time_now_seconds.value - time_start_seconds.value), hi=0)
                    write_unit_int(local_2c, DAT_0047a2d8, local_48)       # 0x40422a
                    local_48.set_i32(lo=9, hi=DAT_0047a220.addr)         # 0x404232-0x404235
                    write_unit_int(local_2c, DAT_0047a484, local_48)       # 0x40424e
                    combine_unit_flow_solutions()                       # 0x404256
                    DAT_026735e0.value = DAT_02653800.value  # 0x40425e-0x40426c
                    local_8 = _i32(1 if iVar3 == iteration_passes.value else 0)  # 0x404260 SETZ; [EBP-4]
                    DAT_026735e4.value = DAT_02653804.value  # 0x404272-0x404290
                    DAT_026735e8.value = DAT_02653808.value  # 0x40427b-0x404296
                    DAT_026735ec.value = DAT_0265380c.value  # 0x40428a-0x40429c
                    DAT_026735f0.value = DAT_02653810.value  # 0x4042a2-0x4042a2
                    DAT_026735f4.value = 1               # 0x4042a8
                    fVar23f = pressure_coefficient(_Ptr32(local_8))  # 0x4042b9 (PUSH &[EBP-4])
                    if iVar3 == iteration_passes.value:      # 0x4042c1 CMP; JNZ 0x4042dc
                        FUN_00424732()                   # 0x4042d7
                    iVar3 = _i32(iVar3 + 1)              # 0x4042dc INC EBX
            # ------------------------------------------------------------------
            # 0x4042e6-0x4043e0: if (side_force_pass_flag != 0) wake/side-force pass
            # ------------------------------------------------------------------
            in_ST5 = fVar27                            # 0x4042e6 (FPU stack shuffle)
            if side_force_pass_flag.value != 0:                # 0x4042ed JZ 0x4043e0
                FUN_004267a4()                         # 0x404301
                local_28[0] = 0                        # 0x404320
                local_48.set_i32(lo=0x0A, hi=DAT_0047a1fc.addr)   # 0x40431d-0x404326
                formatted_write(local_2c, -1, _COOKIE, DAT_0047a484, local_48, DAT_0047e64c)  # 0x404341
                local_time_seconds(time_now_seconds)             # 0x404356
                local_48.set_i32(lo=0x0C, hi=DAT_0047a22c.addr)  # 0x404369
                local_28[0] = 0                        # 0x404373
                write_unit_string(local_2c, 0x42, _COOKIE, DAT_0047a440, local_48)  # 0x404383
                local_48.set_i32(lo=_i32(time_now_seconds.value - time_start_seconds.value), hi=0)
                write_unit_int(local_2c, DAT_0047a2d8, local_48)     # 0x4043b2
                local_48.set_i32(lo=9, hi=DAT_0047a220.addr)       # 0x4043ba-0x4043bd
                fVar23g = write_unit_int(local_2c, DAT_0047a484, local_48)  # 0x4043d8
                in_ST5 = fVar27                        # 0x4043e0 region shuffle
            # ------------------------------------------------------------------
            # 0x4043e0-0x4044da: if (second_side_pass_flag != 0) second side pass
            # ------------------------------------------------------------------
            if second_side_pass_flag.value != 0:                # 0x4043ea JZ 0x4044da
                local_28[0] = 0                        # 0x40441c
                local_48.set_i32(lo=0x0A, hi=DAT_0047a1f0.addr)   # 0x404412-0x404419
                formatted_write(local_2c, -1, _COOKIE, DAT_0047a484, local_48, DAT_0047e658)  # 0x404430
                FUN_0042558c()                         # 0x40443e
                local_time_seconds(time_now_seconds)             # 0x404450
                local_48.set_i32(lo=0x0C, hi=DAT_0047a22c.addr)  # 0x404463
                local_28[0] = 0                        # 0x40446d
                write_unit_string(local_2c, 0x42, _COOKIE, DAT_0047a440, local_48)  # 0x40447d
                local_48.set_i32(lo=_i32(time_now_seconds.value - time_start_seconds.value), hi=0)
                write_unit_int(local_2c, DAT_0047a2d8, local_48)     # 0x4044ac
                local_48.set_i32(lo=9, hi=DAT_0047a220.addr)       # 0x4043bd-shape
                fVar23h = write_unit_int(local_2c, DAT_0047a484, local_48)  # 0x4044d2
            DAT_026735f4.value = 0                     # 0x4044e8
            fVar27 = in_ST5                            # 0x4044ee region shuffle
            # ------------------------------------------------------------------
            # 0x4044dc-0x4044ee: stop test — goto final when iteration limit hit
            # ------------------------------------------------------------------
            stop_requested = False
            restart_outer = False
            if local_34 == iteration_target.value:         # 0x4044e2 CMP [EBP-0x30]
                stop_requested = True
                break                                    # 0x4044ee JZ 0x404bcf
            # ------------------------------------------------------------------
            # 0x4044f4-0x40473f: read next run's alpha/beta/mach inputs
            # ------------------------------------------------------------------
            local_28[0] = 0                            # 0x404513
            read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a3b8, 0, DAT_0047e258)  # 0x40452e
            local_28[0] = 0                            # 0x404554
            local_48.set_i32(lo=0x48B7E0, hi=0)        # [EBP-0x48] = &input_alpha_next
            read_list_item(local_2c, 0x21, _COOKIE, DAT_0047a328, local_48, DAT_0047e208)  # 0x40456b
            local_48.set_i32(lo=0x48B7D8, hi=0)
            read_list_value(local_2c, DAT_0047a328, local_48)     # 0x40458e
            local_48.set_i32(lo=0x48B7D0, hi=0)
            read_list_value(local_2c, DAT_0047a328, local_48)     # 0x4045b1
            local_48.set_i32(lo=0x48B7C8, hi=0)
            read_list_value(local_2c, DAT_0047a328, local_48)     # 0x4045d4
            local_48.set_i32(lo=0x2673510, hi=0)
            read_list_value(local_2c, DAT_0047a328, local_48)     # 0x4045f7
            local_48.set_i32(lo=0x2673518, hi=0)
            read_list_value(local_2c, DAT_0047a328, local_48)     # 0x40461a ([EBP-0x48]=&DAT_02673518 chain)
            local_48.set_i32(lo=0x2673508, hi=0)
            read_list_value(local_2c, DAT_0047a328, local_48)     # 0x40461a
            local_48.set_i32(lo=0x26734E8, hi=0)
            read_list_value(local_2c, DAT_0047a328, local_48)     # 0x40463d
            local_48.set_i32(lo=0x26734E0, hi=0)
            read_list_value(local_2c, DAT_0047a290, local_48)     # 0x404660
            local_48.set_i32(lo=0x26734E4, hi=0)
            read_list_value(local_2c, DAT_0047a288, local_48)     # 0x404683
            # 0x4046ab-0x4046e4: echo the new alpha (format 0x25)
            local_28[0] = 0                            # 0x4046c5
            local_48.f = input_alpha_next.value            # 0x4046ad FLD/FSTP
            formatted_write(local_2c, 0x25, _COOKIE, DAT_0047a2c4, local_48, DAT_0047e668)  # 0x4046df
            local_48.f = input_beta_next.value            # 0x4046ea
            write_record_value(local_2c, DAT_0047a2c4, local_48)     # 0x4046fc
            local_48.f = input_gamma_next.value            # 0x40470a
            write_record_value(local_2c, DAT_0047a2c4, local_48)     # 0x40471f
            local_48.f = input_mach_next.value            # 0x40472d
            write_record_value(local_2c, DAT_0047a280, local_48)     # 0x40473f
            # 0x404744-0x404775: bVar2/abs block (same as 0x4033c1)
            bVar2 = reference_area.value < 0.0           # 0x404752 FCOMP [0x47a318]
            if bVar2:
                reference_area.value = abs(reference_area.value)  # 0x404767 FABS
            area_sign_flag.value = _i32(1 if bVar2 else 0)      # 0x40475a/0x404769
            input_gamma_next.value = -input_gamma_next.value  # 0x404784 FCHS; FSTP [0x48b7d0]
            if abs(DAT_02673508.value) < CONST_1E_4.value:  # 0x404790 FABS; FCOMP 1e-4
                DAT_02673508.value = CONST_1_0.value       # 0x40479f
            if wake_coupling_flag.value == 0:                # 0x4047ab CMP; JNZ 0x4047c0
                DAT_02673508.value = CONST_1_0.value       # 0x4047b4
            local_34 = _i32(local_34 + 1)              # 0x4047ca-0x4047d1 INC [EBP-0x30]
            reference_area.value = reference_area.value * CONST_1E6.value  # 0x4047cb FMUL 1e6
            # ------------------------------------------------------------------
            # 0x4047da-0x404924: adopt new angles if changed; recompute matrix
            # ------------------------------------------------------------------
            changed = (input_mach_next.value != flow_second_angle.value
                       or input_alpha_next.value != mach_number.value)  # 0x4047e0/0x4047fc
            if changed:
                # 0x4048ac-0x40491e: adopt + recompute, then goto LAB_004034c3
                mach_number.value = input_alpha_next.value      # 0x4048b2
                flow_second_angle.value = input_mach_next.value      # 0x4048be
                flow_alpha_rad.value = input_beta_next.value / CONST_DEG_PER_RAD.value  # 0x4048ca
                fVar23 = input_gamma_next.value / CONST_DEG_PER_RAD.value              # 0x4048dc
                flow_skew_rad.value = fVar23                  # 0x4048e2
                fVar28 = math.cos(fVar23)                    # 0x4048ea FSINCOS (80-bit)
                fVar24 = math.sin(fVar23)
                fVar23 = math.cos(flow_alpha_rad.value)        # 0x4048fa
                fVar25 = math.sin(flow_alpha_rad.value)
                rot_r11.value = fVar28 * fVar23         # 0x404906-0x40490a
                rot_r21.value = fVar25                  # 0x404910-0x404912
                rot_r31.value = -(fVar23 * fVar24)      # 0x404918-0x40491e
                restart_outer = True
                break                                        # 0x404924 JMP 0x4034c3 (outer head)
            # 0x40480d-0x404870: unchanged angles — recompute without adopting
            flow_alpha_rad.value = input_beta_next.value / CONST_DEG_PER_RAD.value  # 0x404820
            fVar23 = input_gamma_next.value / CONST_DEG_PER_RAD.value              # 0x404832
            flow_skew_rad.value = fVar23                  # 0x404838
            fVar28 = math.cos(fVar23)                    # 0x40483a FSINCOS
            fVar24 = math.sin(fVar23)
            fVar23 = math.cos(flow_alpha_rad.value)        # 0x40484a
            fVar25 = math.sin(flow_alpha_rad.value)
            rot_r11.value = fVar28 * fVar23         # 0x404856-0x40485a
            rot_r21.value = fVar25                  # 0x404860-0x404862
            rot_r31.value = -(fVar23 * fVar24)      # 0x404868-0x40486e
            fVar26 = fVar23                              # 0x404874 region
            fVar27 = fVar25
            # 0x404874-0x4048a7: inner do-while tail (three-way native branch):
            #   CMP [0x26080c0],0; JZ 0x403d1d            (inner loop head)
            #   (de8!=0 AND 80c0!=0) JNZ 0x4034c3         (outer loop head)
            #   JMP 0x404bcf                             (stop block)
            if iteration_continue_flag.value == 0:                # 0x40487a JZ 0x403d1d
                continue                                 # -> 0x403d1d (inner head)
            if refine_enable_flag.value == 0:                # 0x404889-0x4048a1 AND
                stop_requested = True
                break                                    # 0x4048a7 JMP 0x404bcf
            restart_outer = True
            break                                        # 0x4048a1 JNZ 0x4034c3 (outer head)

        # ------------------------------------------------------------------
        # Inner-loop exit dispatch.  Both non-stop exits jump to the OUTER
        # loop head 0x4034c3 (LAB_004034c3); only the stop test (0x4044ee)
        # and the (80c0!=0 && de8==0) tail (0x4048a7) reach LAB_00404bcf.
        # ------------------------------------------------------------------
        if restart_outer:
            continue                                     # native JMP 0x4034c3

        # ==================================================================
        # 0x404bcf-0x404db4: LAB_00404bcf — close units, print timings, STOP
        # (reached via the stop test at 0x4044e8)
        # ==================================================================
        if stop_requested:
            local_28[0] = 0                              # 0x404bdf
            io_close_unit(local_2c, 0x24, _COOKIE, DAT_0047a2bc, 0)  # 0x404c05
            local_28[0] = 0                              # 0x404c0d
            local_34 = 6                                 # 0x404c10 [EBP-0x30]=6
            local_30 = DAT_0047a1e8                      # 0x404c17 [EBP-0x2c]=0x47a1e8
            iol_del = [local_34, local_30, 0]            # record {6, "DELETE"}
            io_close_unit(local_2c, 0x02, _COOKIE, DAT_0047a1dc, iol_del)  # 0x404c3c
            local_28[0] = 0                              # 0x404c44
            io_close_unit(local_2c, 0x12, _COOKIE, DAT_0047a2bc, 0)        # 0x404c64
            beep_tone(DAT_0047a1d8)                   # 0x404c7c
            local_time_seconds(time_now_seconds)                   # 0x404c82
            # 0x404c87-0x404ceb: " ** pansym 1.01 iterac34** time " + elapsed
            # Native passes the {len,ptr} _Q cell (&[EBP-0x30]/[EBP-0x2c])
            # like the working progress writes (capstone 0x404c89-0x404ce6);
            # the string literals live in .rdata at 0x47a1b4/0x47a1ac
            # (unit 66 banner) and 0x47a1a0/0x47a19c (unit -1 console).
            iol_stop = _Q()                              # native [EBP-0x30]/[EBP-0x2c]
            iol_stop.set_i32(lo=0x20, hi=0x47A1B4)   # 0x404c95 {32, " ** pansym 1.01 iterac34** time "}
            local_28[0] = 0                              # 0x404c9f
            write_unit_string(local_2c, 0x42, _COOKIE, DAT_0047a440, iol_stop)  # 0x404caf
            iVar3 = time_now_seconds.value                   # 0x404cb4
            iol_stop.set_i32(lo=_i32(time_now_seconds.value - time_start_seconds.value), hi=0)  # 0x404cc2-0x404cc8
            write_unit_int(local_2c, DAT_0047a2d8, iol_stop)              # 0x404ce0
            iol_stop.set_i32(lo=4, hi=0x47A1AC)      # 0x404cf1 {4, " sec"}
            write_unit_int(local_2c, DAT_0047a484, iol_stop)              # 0x404d0a
            iol_stop.set_i32(lo=9, hi=0x47A1A0)      # 0x404d14 {9, " time is "}
            local_28[0] = 0                              # 0x404d27
            write_unit_string(local_2c, -1, _COOKIE, DAT_0047a440, iol_stop)   # 0x404d46
            iol_stop.set_i32(lo=_i32(iVar3 - time_start_seconds.value), hi=0)  # 0x404d4e-0x404d57
            write_unit_int(local_2c, DAT_0047a2d8, iol_stop)              # 0x404d69
            iol_stop.set_i32(lo=2, hi=0x47A19C)      # 0x404d74 {2, " s"}
            write_unit_int(local_2c, DAT_0047a484, iol_stop)              # 0x404d90
            # native: hasNoReturn — control does not come back
            runtime_stop(DAT_0047a198, 3, _COOKIE, 0, 0)  # 0x404db0
            return                                       # runtime_stop does not return


# Native-name alias (registry keeps FUN_004018c8 canonical for address lookups).
FUN_004018c8 = panel_aero_calc_main
