"""surface_geometry_relaxation (FUN_00404db8) — literal Python translation of Pansym98.exe code at 0x404db8.

Native address range: 0x404db8 .. 0x40598e (exclusive end), 3031 bytes,
53 basic blocks (Ghidra 12.2, body range 0x404db8-0x40598e).
Native signature:  void FUN_00404db8(void)   [cdecl, plain RET]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xac; PUSH EBX,ESI,EDI;
                   ... POP EDI,ESI,EBX; MOV ESP,EBP; POP EBP; RET
Globals touched:   one contiguous float64 data block 0x2525358..0x25c1780
                   (Fortran COMMON-style) viewed through Ghidra symbol bases:
                   snapshot_base/0x2525360, scratch_block_b, scratch_block_c,
                   col_scale_base, store_a (scalar + 10000-elem array),
                   store_b, store_c, work_coords_m1/0x259a670/
                   0x259a678 (three views of one array, 10000x3 doubles with
                   wrap-around negative indices), src_b/0x25adef0,
                   src_c/0x25c1770; scalar float64 flow_alpha_rad,
                   flow_skew_rad, extension_length_factor; int32 row_count,
                   copy_row_count, int32 arrays row_type_codes/0x2608540/
                   0x2608928; scratch float64 qwords at 0x5f45c0..0x5f4608
                   (best_move_x/best_move_y/best_move_z,
                   o3z..o1x).
Calls:             influence_column_average (0x40598f, stdcall RET 0x1c),
                   FUN_00444ae2 (0x444ae2, stdcall 6 args — caller does NOT
                   clean the stack after CALL), formatted_write (0x444f80, cdecl —
                   ADD ESP,0x18 after CALL), write_record_value (0x4455e0, cdecl —
                   ADD ESP,0x10), x87_sqrt (0x44c058 — sole argument is
                   passed on the x87 stack, result returned in ST0)
Caller:            FUN_004018c8 (0x4018c8)

Translation notes:
- int32 arithmetic via _i32; floats are binary64, but all native
  arithmetic happens in x87 80-bit registers (float10). Products/sums of
  doubles below therefore may differ from native results in the last bit;
  operation ORDER is preserved verbatim.
- The big data region is ONE contiguous block (verified: snapshot_coords,
  scratch_block_b, scratch_block_c, store_a, store_b, store_c,
  work_coords, src_b, src_c are spaced exactly 10000*8 bytes
  apart, and the work_coords view uses negative element indices
  -30000..-1 that alias the store_a/store_b arrays). All Ghidra
  symbol bases are views over a single backing list; index 0 of each view
  is the symbol's native address. Byte offsets: element [10000] = +0x13880,
  [20000] = +0x27100, [-10000] = -0x13880, [-20000] = -0x27100 (0xfffd8f00
  as s32), [-30000] = -0x3a980 (0xfffc5680 as s32) — all verified against
  the listing.
- Aliased qword/dword globals (Ghidra WARNING "Globals starting with '_'
  overlap smaller symbols at the same address"): each 8-byte slot at
  0x5f45c0..0x5f4608 is modelled as ONE _F64 slot; the dword aliases are
  noted at the definitions (o2x = qword @0x5f45f0, its halves are
  DAT_005f45f0 (lo) and DAT_005f45f4 (hi); o1x is the qword
  @0x5f4608, etc.). Where the native code MOV-es the two dwords of a slot
  separately (0x4051d5-0x405211, 0x405770-0x4057c4), the pair round-trips
  the exact double bits (modelled via _f64_bits/_bits_f64).
- CONCAT44 pairs (local_84/local_8c/local_94/local_5c) are 8-byte stack
  slots used as two int32 halves (pointer+int or int+int); modelled as
  _Pair with .lo/.hi and EBP offsets noted at each use.
- FSINCOS block 0x404e9e-0x404ecc: FSINCOS leaves ST0=sin, ST1=cos; the
  FSTP ST4/FLD ST2/ST3 shuffle then fixes the trig products. Resulting
  assignments (0x404eac/0x404ec3/0x404ecc), per Ghidra's abstract x87
  tracking: local_14 = sin(a) @EBP-0x10; local_1c = cos(inc)*cos(a)
  @EBP-0x18; local_24 = -(cos(a)*sin(inc)) @EBP-0x20, with
  a = store_a/57.29999923706055 + flow_alpha_rad, inc = flow_skew_rad.
  Note: FLD STn also picks up notional "empty" (FFREE'd) registers whose
  80-bit contents persist on the physical FPU; the recorded products are
  the only self-consistent reading of the shuffle.
- bVar10 (0x4050bb-0x4050ce) = (current column index != first column):
  CMP [EBP-0x88],[EBP-0x7c]; SETNZ. False on the first column of a row.
- FCOMP+FNSTSW AH&0x41 at 0x405766-0x405778: AH bit0=C0, bit6=C3; JNZ
  0x4057ca skips the "new max" body when C3|C0 is set, i.e. when
  d <= local_64 (or unordered); body runs iff d > local_64.
- UNRESOLVED (pseudo vs assembly — assembly trusted): in the "new max" body
  (0x405770-0x4057c4) the pseudocode claims uStack_68/70/78 receive the HIGH
  dwords of the three diff doubles (local_84/8c/94._4_4_). The raw listing
  instead loads STALE FIRST-PASS stack slots: 0x40579a MOV ECX,[EBP-0x7c]
  (first-pass row start c0) -> uStack_68; 0x4057a3 MOV EAX,[EBP-0x84]
  (first-pass leftover column countdown) -> uStack_70; 0x4057a9 MOV EDX,
  [EBP-0x8c] (first-pass local_94.hi) -> uStack_78. The hi dword of each
  printed qword therefore is NOT part of the diff double; the qwords handed
  to write_record_value at 0x405830/0x405853/0x405873 are
  (lo=lo dword of diff, hi=stale first-pass slot). Modelled here with
  hoisted st_c0/st_cntdn/st_rfh. On a run where no first-pass row ever
  writes those slots, the native values would be uninitialized stack
  garbage; the Python hoists start at 0.
- x87_sqrt receives its sole argument (sum of squares) on the x87
  stack; modelled as an explicit Python argument. Its result (ST0) is the
  distance used for the "new max" test and the per-column scale fVar13.
- Last write_record_value call (0x405962) returns float10 in ST0 (Ghidra fVar11);
  the return value is dead — the call is kept verbatim.
- The do-while outer loop exits when local_28 drops below 1 (after the
  0x14 = 20 iterations started with); loop-back target is 0x404ecf.
- The 4x-unrolled loops (row copy 0x404f16-0x404fc7, row fill
  0x4053d5-0x405572) and their remainder loops touch identical addresses;
  collapsed into one Python loop whose body is exactly the native stores
  in native order.


Moved from the flat ``port_sync/FUN_00404db8.py`` to
``pansym/solver/surface_geometry_relaxation.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00404db8.py``
is now a module-alias transition shim resolving to this
module object."""

import math
import struct

from pansym.influence.influence_column_average import FUN_0040598f as influence_column_average  # native 0x40598f (exported separately)
from pansym.geometry.column_block_pack_dedup import FUN_00444ae2  # native 0x444ae2 (exported separately)
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80 (exported separately)
from pansym.runtime.forrtl.write_record_value import FUN_004455e0 as write_record_value  # native 0x4455e0 (exported separately)
from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _f64_bits(x):
    """Raw (lo, hi) int32 halves of a float64 bit pattern."""
    lo, hi = struct.unpack("<II", struct.pack("<d", float(x)))
    return _i32(lo), _i32(hi)


def _bits_f64(lo, hi):
    """float64 rebuilt from two raw int32 halves (CONCAT44 round-trip)."""
    return struct.unpack(
        "<d", struct.pack("<II", lo & 0xFFFFFFFF, hi & 0xFFFFFFFF))[0]


class _F64:
    """One float64 slot; models a `double` global or stack local."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)


class _I32:
    """One int32 slot; models a dword global or stack local."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)


class _Ptr:
    """Pointer to a slot; models LEA of a global or stack local."""
    __slots__ = ("slot",)

    def __init__(self, slot):
        self.slot = slot


class _Pair:
    """8-byte stack slot viewed as two int32 halves (Ghidra CONCAT44)."""
    __slots__ = ("lo", "hi")

    def __init__(self, lo=0, hi=0):
        self.lo = lo
        self.hi = hi


class _I32Arr:
    """Flat int32 array; index 0 is the native base address."""

    def __init__(self, n=0):
        self.a = [0] * n

    def __getitem__(self, i):
        return self.a[i]

    def __setitem__(self, i, v):
        self.a[i] = _i32(v)


class _View:
    """float64 view over the shared data block; index 0 = native base."""

    __slots__ = ("_b", "_o")

    def __init__(self, backing, off):
        self._b = backing
        self._o = off

    def __getitem__(self, i):
        return self._b[i + self._o]

    def __setitem__(self, i, v):
        self._b[i + self._o] = float(v)


class _Ref:
    """float64 l-value into the shared block; models a `double *` that
    callee influence_column_average/FUN_00444ae2 reads or writes through."""

    __slots__ = ("_v", "_i")

    def __init__(self, view, idx):
        self._v = view
        self._i = idx

    @property
    def value(self):
        return self._v[self._i]

    @value.setter
    def value(self, x):
        self._v[self._i] = float(x)


class _I32Ref:
    """int32 l-value into an int32 array; models an `int *`."""

    __slots__ = ("_a", "_i")

    def __init__(self, arr, idx):
        self._a = arr
        self._i = idx

    @property
    def value(self):
        return self._a[self._i]

    @value.setter
    def value(self, v):
        self._a[self._i] = _i32(v)


# ---------------------------------------------------------------------------
# Globals at their native addresses.
# ---------------------------------------------------------------------------

class _ArenaBlock:
    """float64 block over the SHARED image arena (same store the
    _SF64Arr/_View-backed modules use — FUN_00419564/FUN_00427bc1/
    FUN_00444ae2 alias these exact native addresses, so a private list
    here left the far-vertex/work_coords cells stale for the wake
    influence tail).  Element 0 = native base address; negative indices
    wrap as 32-bit native addresses (flat dope-vector convention)."""

    __slots__ = ("_base",)

    def __init__(self, base):
        self._base = base & 0xFFFFFFFF

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, i):
        a = self._arena()
        off = (self._base + _i32(i) * 8) & 0xFFFFFFFF
        b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
        return struct.unpack("<d", b)[0]

    def __setitem__(self, i, v):
        a = self._arena()
        off = (self._base + _i32(i) * 8) & 0xFFFFFFFF
        for k, bb in enumerate(struct.pack("<d", float(v))):
            a[(off + k) & 0xFFFFFFFF] = bb


# One contiguous float64 data block 0x2525358 .. 0x25c1780 (element 0 of
# the backing block is address 0x2525358). Every Ghidra symbol below is a
# view whose index 0 is the symbol's own native address.  VERIFY FIX:
# the backing is the shared image arena (was a private [0.0]*90004 list),
# so the wake-network/far-vertex aliases in FUN_00419564 observe the same
# values this function writes.
_BACK = _ArenaBlock(0x2525358)   # 0x2525358 + 8*90004 = 0x25c1780

snapshot_base = _View(_BACK, 0x0)        # @ 0x2525358 (max-scan base)
snapshot_coords = _View(_BACK, 0x1)        # @ 0x2525360 (copy dest / zeroing)
scratch_block_b = _View(_BACK, 0x2711)     # @ 0x2538be0 (zeroing)
scratch_block_c = _View(_BACK, 0x4e21)     # @ 0x254c460 (zeroing)
col_scale_base = _View(_BACK, 0x7531)    # @ 0x255fce0 (scalar)
store_a = _View(_BACK, 0x7533)     # @ 0x255fcf0 (scalar [0] and array)
store_b = _View(_BACK, 0x9c43)     # @ 0x2573570 (array)
store_c = _View(_BACK, 0xc353)     # @ 0x2586df0 (array)
work_coords_m1 = _View(_BACK, 0xea62)     # @ 0x259a668 (array, -8 vs 0x259a670)
work_coords = _View(_BACK, 0xea63)     # @ 0x259a670 (main working array)
work_coords_p1 = _View(_BACK, 0xea64)     # @ 0x259a678 (copy source, +8)
src_b = _View(_BACK, 0x11172)    # @ 0x25adee8 (array)
src_b_p1 = _View(_BACK, 0x11173)    # @ 0x25adef0 (array, +8)
src_c = _View(_BACK, 0x13882)    # @ 0x25c1768 (array)
src_c_p1 = _View(_BACK, 0x13883)    # @ 0x25c1770 (array, +8)

# Scalar float64 globals.
flow_alpha_rad = _SF64(0x2673540)                  # @ 0x2673540 (arena-backed: shared native cell)
flow_skew_rad = _SF64(0x2673548)                  # @ 0x2673548 (arena-backed: shared native cell)
extension_length_factor = _SF64(0x26C5D48)                  # @ 0x26c5d48 (arena-backed: shared 0x26c5d block)

# Scratch float64 qwords written/read by influence_column_average and this function.
# Aliasing (Ghidra WARNING): each qword is ONE slot here; the overlapping
# dword symbols are its two halves, noted per line.
best_move_x = _F64()                  # qword @ 0x5f45c0 (max-scan best x)
best_move_y = _F64()                  # qword @ 0x5f45b8 (best y)
best_move_z = _F64()                  # qword @ 0x5f45b0 (best z)
o3z = _F64()                  # qword @ 0x5f45c8 (halves DAT_005f45c8/DAT_005f45cc)
o3y = _F64()                  # qword @ 0x5f45d0 (halves DAT_005f45d0/DAT_005f45d4)
o3x = _F64()                  # qword @ 0x5f45d8 (halves DAT_005f45d8/DAT_005f45dc)
o2z = _F64()                  # qword @ 0x5f45e0 (halves DAT_005f45e0/DAT_005f45e4)
o2y = _F64()                  # qword @ 0x5f45e8 (halves DAT_005f45e8/DAT_005f45ec)
o2x = _F64()                  # qword @ 0x5f45f0 (halves DAT_005f45f0/DAT_005f45f4)
o1z = _F64()                  # qword @ 0x5f45f8 (halves DAT_005f45f8/DAT_005f45fc)
o1y = _F64()                  # qword @ 0x5f4600 (halves DAT_005f4600/DAT_005f4604)
o1x = _F64()                  # qword @ 0x5f4608 (halves DAT_005f4608/DAT_005f460c)

# int32 globals and int32 arrays (index 0 = native base).
row_count = _SI32(0x26080C0)                   # @ 0x26080c0 (row count) (arena-backed: shared native cell)
copy_row_count = _SI32(0x26090FC)                   # @ 0x26090fc (copy row count) (arena-backed: shared native cell)
row_type_codes = _SI32Arr(0x2608158)            # @ 0x2608158 (type codes) (arena-backed: shared native array)
row_start_indices = _SI32Arr(0x2608540)            # @ 0x2608540 (start indices) (arena-backed: shared native array)
row_end_indices = _SI32Arr(0x2608928)            # @ 0x2608928 (end indices) (arena-backed: shared native array)

# Opaque code/data addresses passed by pointer (format tokens etc.).
DAT_0047a68c = object()                 # @ 0x47a68c
DAT_0047a5b0 = object()                 # @ 0x47a5b0
DAT_0047a854 = object()                 # @ 0x47a854
DAT_0047a84c = object()                 # @ 0x47a84c
DAT_0047a868 = object()                 # @ 0x47a868
DAT_0047e6a8 = object()                 # @ 0x47e6a8
DAT_0047e740 = object()                 # @ 0x47e740
DAT_0047e750 = object()                 # @ 0x47e750

# double constants taken from the listing:
#   [0x47a730] = 0.0 (zeroing), [0x47a8c8] = 57.29999923706055 (deg->rad),
#   [0x47a714] float 6.0f, [0x47a758] = 0.5, [0x47a7c8] = 0.25,
#   [0x47a8c0] = 4.0, [0x47a8b8] = 1/6, [0x47a8b0] = 100.0.
_C_1_6 = 0.1666666716337204             # @ 0x47a8b8


def surface_geometry_relaxation() -> None:
    """Mirror of 0x404db8..0x40598d."""
    # ------------------------------------------------------------------
    # 0x404dc1-0x404dff: zero 10000 doubles of snapshot_coords (do-while,
    # counter 1,5,9.., 4 stores of the 0.0 constant per iteration).
    iVar1 = 1
    k = 0
    while True:
        iVar1 = _i32(iVar1 + 4)
        snapshot_coords[k] = 0.0
        snapshot_coords[k + 1] = 0.0
        snapshot_coords[k + 2] = 0.0
        snapshot_coords[k + 3] = 0.0
        k += 4
        if iVar1 > 0x2710:
            break
    # 0x404e01-0x404e3b: same for scratch_block_b.
    iVar1 = 1
    k = 0
    while True:
        iVar1 = _i32(iVar1 + 4)
        scratch_block_b[k] = 0.0
        scratch_block_b[k + 1] = 0.0
        scratch_block_b[k + 2] = 0.0
        scratch_block_b[k + 3] = 0.0
        k += 4
        if iVar1 > 0x2710:
            break
    # 0x404e3d-0x404e78: same for scratch_block_c.
    iVar1 = 1
    k = 0
    while True:
        iVar1 = _i32(iVar1 + 4)
        scratch_block_c[k] = 0.0
        scratch_block_c[k + 1] = 0.0
        scratch_block_c[k + 2] = 0.0
        scratch_block_c[k + 3] = 0.0
        k += 4
        if iVar1 > 0x2710:
            break

    # ------------------------------------------------------------------
    # 0x404e7a-0x404e98: a = store_a / 57.29999923706055 + flow_alpha_rad
    a = store_a[0] / 57.29999923706055 + flow_alpha_rad.value
    # 0x404e9e-0x404ecc: FFREE ST7; FSINCOS (ST0=sin, ST1=cos) then the
    # FSTP ST4 / FLD ST2 / FLD ST3 register shuffle. Resulting assignments
    # (see module docstring): local_14 = sin(a); with inc = flow_skew_rad:
    local_14 = math.sin(a)                       # @ EBP-0x10 (0x404eac)
    local_1c = math.cos(flow_skew_rad.value) * math.cos(a)   # @ EBP-0x18 (0x404ec1-0x404ec3)
    local_24 = -(math.cos(a) * math.sin(flow_skew_rad.value))  # @ EBP-0x20 (0x404ec6-0x404ecc)

    # 0x404e80/0x404e8d/0x404e94: outer-loop control locals.
    local_28 = 0x14       # @ EBP-0x24
    local_2c = 1          # @ EBP-0x28
    local_30 = 0x61       # @ EBP-0x2c  (char 'a', incremented per pass)

    # ==================================================================
    # Outer do-while; loop-back target 0x404ecf; exits when local_28 < 1.
    while True:

        # --------------------------------------------------------------
        # 0x404ecf-0x404ef3: local_5c = (double)local_2c / 6.0f; if
        # local_2c >= 6 the slot is overwritten with the 1.0 constant
        # from [0x47a6a8] (JL 0x404ef3 skips the overwrite).
        local_5c = _F64(local_2c / 6.0)     # @ EBP-0x58 (FILD+FDIV m32fp 6.0f)
        if local_2c >= 6:
            local_5c.value = 1.0            # 0x404ee1-0x404ef0

        # --------------------------------------------------------------
        # 0x404ef3-0x404fc7: copy copy_row_count rows of 3 columns
        # (elements +0/+10000/+20000) from work_coords_p1 to snapshot_coords.
        iVar1 = copy_row_count.value
        if iVar1 > 0:
            j = 0
            if iVar1 > 3:                        # 0x404f0d JLE 0x404fa2
                while True:                      # 4-row unrolled block
                    iVar1 = _i32(iVar1 - 4)
                    for d in range(4):
                        snapshot_coords[j + d] = work_coords_p1[j + d]
                        snapshot_coords[j + d + 10000] = work_coords_p1[j + d + 10000]
                        snapshot_coords[j + d + 20000] = work_coords_p1[j + d + 20000]
                    j += 4
                    if iVar1 <= 3:
                        break
            if iVar1 > 0:                        # remainder (0x404fa2)
                while True:
                    iVar1 = _i32(iVar1 - 1)
                    snapshot_coords[j] = work_coords_p1[j]
                    snapshot_coords[j + 10000] = work_coords_p1[j + 10000]
                    snapshot_coords[j + 20000] = work_coords_p1[j + 20000]
                    j += 1
                    if iVar1 <= 0:
                        break

        # --------------------------------------------------------------
        # 0x404fc9-0x40501a (LAB_00404fc9): zero the per-pass locals.
        local_64 = 0.0        # @ EBP-0x60 (double, from 0.0 constant)
        local_6c = 0          # @ EBP-0x68
        local_74 = 0          # @ EBP-0x70
        local_7c = 0          # @ EBP-0x78
        uStack_68 = 0         # @ EBP-0x64
        uStack_70 = 0         # @ EBP-0x6c
        uStack_78 = 0         # @ EBP-0x74
        local_c = _I32(1)     # @ EBP-0x8  (local_c[0])

        # --------------------------------------------------------------
        # 0x405021-0x40568a: first pass over row_count rows.
        # Stale stack slots read by the second pass "new max" body
        # (see UNRESOLVED note in docstring): [EBP-0x7c], [EBP-0x84],
        # [EBP-0x8c]. Hoisted here; native leaves them uninitialized
        # until the first qualifying row writes them.
        st_c0 = 0          # @ EBP-0x7c  (last first-pass row start)
        st_cntdn = 0       # @ EBP-0x84  (last first-pass countdown)
        st_rfh = 0         # @ EBP-0x8c  (last first-pass local_94.hi)
        n1 = row_count.value
        local_54 = n1         # @ EBP-0x50 (loop countdown)
        if n1 > 0:
            while True:
                idx = local_c.value
                # 0x40502c-0x40504e: t = row_type_codes[idx]
                t = row_type_codes[idx]
                do_lab = False
                if t == 3:
                    # 0x405036: JZ 0x405624 (straight to LAB_00405624)
                    do_lab = True
                elif t != 1 and t != 10:
                    # ---- else path (0x405054-0x405624) ----
                    # 0x405054-0x405065: c0 = row_start_indices[idx] (+1 if t==2)
                    c0 = row_start_indices[idx]
                    if t == 2:
                        c0 = _i32(c0 + 1)
                    top = row_end_indices[idx]            # @ EBP-0x80
                    cntdn = _i32(top - c0)             # @ EBP-0x84
                    col = c0                           # @ EBP-0x88
                    # 0x405068/0x40507a: the slots [EBP-0x7c]/[EBP-0x84] are
                    # written for EVERY row passing the type filter, before
                    # the countdown test — mirrored here for the second
                    # pass's stale reads (see UNRESOLVED docstring note).
                    st_c0 = c0
                    st_cntdn = cntdn
                    if cntdn > 0:                      # 0x405086 JLE 0x4055a1
                        iVar1 = _i32(top - c0)  # ESI: row-fill count for
                                                # the current column;
                                                # decremented per column
                                                # (0x405584 DEC ESI)
                        # local_94 = CONCAT44(c0+1, 1) @ EBP-0x90
                        # local_8c = CONCAT44(top-c0, c0) @ EBP-0x84-ish
                        # local_84 = CONCAT44(c0, top)  @ EBP-0x80-ish
                        local_94 = _Pair(1, _i32(c0 + 1))       # @ EBP-0x90
                        local_8c = _Pair(c0, cntdn)             # lo=col, hi=cntdn
                        local_84 = _Pair(top, c0)               # lo=top, hi=c0

                        # 0x4050ab..0x40559b: per-column do-while.
                        while True:
                            cur = col
                            # 0x4050bb-0x4050ce: bVar10 = (col != c0)
                            bVar10 = (col != c0)
                            # column averages (0x4050ab-0x405109):
                            local_9c = (work_coords[cur - 30000]
                                        + work_coords[cur]) * 0.5   # @ EBP-0x98
                            local_a4 = (work_coords[cur - 20000]
                                        + work_coords[cur + 10000]) * 0.5  # @ EBP-0xa0
                            local_ac = (work_coords[cur - 10000]
                                        + work_coords[cur + 20000]) * 0.5  # @ EBP-0xa8
                            # 0x40510f: if bVar10, first influence_column_average call
                            # (arg order per listing 0x405135-0x40514a:
                            #  -30000, -20000, -10000 planes)
                            if bVar10:
                                influence_column_average(
                                    _Ptr(_Ref(work_coords, cur - 30000)),
                                    _Ptr(_Ref(work_coords, cur - 20000)),
                                    _Ptr(_Ref(work_coords, cur - 10000)),
                                    _Ptr(o1x), _Ptr(o1y),
                                    _Ptr(o1z), _Ptr(local_94))
                            # 0x405153-0x405193: second call (column averages)
                            _l9c = _F64(local_9c)
                            _la4 = _F64(local_a4)
                            _lac = _F64(local_ac)
                            influence_column_average(
                                _Ptr(_l9c), _Ptr(_la4), _Ptr(_lac),
                                _Ptr(o2x), _Ptr(o2y),
                                _Ptr(o2z), _Ptr(local_94))
                            # 0x405198-0x4051c3: third call (this element)
                            influence_column_average(
                                _Ptr(_Ref(work_coords, cur)),
                                _Ptr(_Ref(work_coords, cur + 10000)),
                                _Ptr(_Ref(work_coords, cur + 20000)),
                                _Ptr(o3x), _Ptr(o3y),
                                _Ptr(o3z), _Ptr(local_94))
                            # 0x4051cb-0x40525b: rebuild local_9c/a4/ac.
                            if bVar10:
                                # 0x405219-0x40525b
                                local_9c = (o1x.value
                                            + o3x.value) * 0.5
                                local_a4 = (o1y.value
                                            + o3y.value) * 0.5
                                local_ac = (o1z.value
                                            + o3z.value) * 0.5
                            else:
                                # 0x4051d5-0x405211: raw dword-pair moves of
                                # the qwords 0x5f45f0 / 0x5f45e8 / 0x5f45e0
                                # (CONCAT44(DAT_005f45f4, DAT_005f45f0) etc.)
                                local_9c = o2x.value
                                local_a4 = o2y.value
                                local_ac = o2z.value
                            # 0x405261-0x40529c: ssq on the x87 stack, then
                            # fVar13 = x87_sqrt(ssq). Addition order per
                            # listing: (local_a4^2 + local_9c^2) + local_ac^2
                            ssq = ((local_a4 * local_a4 + local_9c * local_9c)
                                   + local_ac * local_ac)
                            fVar13 = x87_sqrt(ssq)
                            # 0x40529e-0x4052c4: fVar11 = col_scale_base,
                            # halved twice (x0.25) while col <= c0+3.
                            fVar11 = col_scale_base[0]
                            if col <= _i32(c0 + 3):   # 0x4052af ADD ECX,3
                                fVar11 = col_scale_base[0] * 0.25
                            # 0x4052c4-0x40534c: component scale factors.
                            if bVar10:
                                fVar11 = (fVar11 * _C_1_6) / fVar13
                                fVar12 = fVar11 * (
                                    o1x.value + o3x.value
                                    + o2x.value * 4.0)
                                fVar14 = (
                                    o1y.value + o3y.value
                                    + o2y.value * 4.0) * fVar11
                                fVar13 = (o1z.value
                                          + o3z.value
                                          + o2z.value * 4.0)
                            else:
                                fVar11 = fVar11 / fVar13
                                fVar12 = local_9c * fVar11
                                fVar14 = local_a4 * fVar11
                                fVar13 = local_ac
                            fVar13 = fVar13 * fVar11        # 0x405354-0x40535a
                            # 0x40535c-0x4053b9: delta updates of this
                            # element (x, then y, then z — native order).
                            fVar11 = local_5c.value * (
                                (-work_coords[cur] + work_coords[cur - 30000])
                                + fVar12)
                            work_coords[cur] = work_coords[cur] + fVar11
                            fVar12 = local_5c.value * (
                                (-work_coords[cur + 10000]
                                 + work_coords[cur - 20000]) + fVar14)
                            work_coords[cur + 10000] = (
                                work_coords[cur + 10000] + fVar12)
                            fVar15 = local_5c.value * (
                                (-work_coords[cur + 20000]
                                 + work_coords[cur - 10000]) + fVar13)
                            work_coords[cur + 20000] = (
                                work_coords[cur + 20000] + fVar15)
                            # 0x4053bf-0x405572: row fill — propagate the
                            # three deltas over the remaining columns of
                            # this row (start = local_94.hi, count = iVar1).
                            if iVar1 > 0:                  # 0x4053bf JLE end
                                iVar6 = iVar1
                                rf = local_94.hi
                                if iVar6 > 3:              # 0x4053cc
                                    while True:            # 4-col unrolled
                                        iVar6 = _i32(iVar6 - 4)
                                        for d in range(4):
                                            work_coords[rf + d] = (
                                                work_coords[rf + d] + fVar11)
                                            work_coords[rf + d + 10000] = (
                                                work_coords[rf + d + 10000] + fVar12)
                                            work_coords[rf + d + 20000] = (
                                                work_coords[rf + d + 20000] + fVar15)
                                            work_coords[rf + d - 30000] = (
                                                work_coords[rf + d - 30000] + fVar11)
                                            work_coords[rf + d - 20000] = (
                                                work_coords[rf + d - 20000] + fVar12)
                                            work_coords[rf + d - 10000] = (
                                                work_coords[rf + d - 10000] + fVar15)
                                        rf += 4
                                        if iVar6 <= 3:
                                            break
                                if iVar6 > 0:              # remainder
                                    while True:
                                        iVar6 = _i32(iVar6 - 1)
                                        work_coords[rf] = (
                                            work_coords[rf] + fVar11)
                                        work_coords[rf + 10000] = (
                                            work_coords[rf + 10000] + fVar12)
                                        work_coords[rf + 20000] = (
                                            work_coords[rf + 20000] + fVar15)
                                        work_coords[rf - 30000] = (
                                            work_coords[rf - 30000] + fVar11)
                                        work_coords[rf - 20000] = (
                                            work_coords[rf - 20000] + fVar12)
                                        work_coords[rf - 10000] = (
                                            work_coords[rf - 10000] + fVar15)
                                        rf += 1
                                        if iVar6 <= 0:
                                            break
                            # 0x405574-0x40559b: advance column state.
                            col = _i32(col + 1)
                            cntdn = _i32(cntdn - 1)
                            iVar1 = _i32(iVar1 - 1)     # 0x405584 DEC ESI
                            local_94.hi = _i32(local_94.hi + 1)
                            local_8c.lo = _i32(local_8c.lo + 1)
                            local_8c.hi = cntdn
                            if cntdn > 0:
                                continue
                            break

                        # 0x40558b-0x405593: last per-column updates of the
                        # stale slots [EBP-0x84] (countdown) and [EBP-0x8c]
                        # (local_94.hi) — mirrored for the second pass.
                        st_cntdn = cntdn
                        st_rfh = local_94.hi

                        # 0x4055a1-0x405621: move the "top" element of the
                        # row (index = top, i.e. (int)local_84 = its lo half).
                        tp = top
                        fVar11 = work_coords_m1[tp]
                        store_a[tp] = work_coords_m1[tp]     # FST (no pop)
                        fVar12 = src_b[tp]
                        store_b[tp] = src_b[tp]
                        fVar15 = src_c[tp]
                        store_c[tp] = src_c[tp]
                        fVar14 = extension_length_factor.value * 100.0    # 0x47a8b0
                        work_coords[tp] = local_1c * fVar14 + fVar11
                        src_b_p1[tp] = fVar14 * local_14 + fVar12
                        src_c_p1[tp] = local_24 * fVar14 + fVar15
                    # 0x405624 (LAB_00405624) is reached both from the
                    # t==3 jump and by falling through here.
                    do_lab = True

                # ---- LAB_00405624 (0x405624-0x405675) ----
                if do_lab and row_type_codes[idx] == 3:
                    # 0x405646-0x405675: FUN_00444ae2(stdcall, 6 args);
                    # iVar1 = row_start_indices[idx] (re-read).
                    iVar1 = row_start_indices[idx]
                    fVar11 = FUN_00444ae2(
                        _Ptr(_Ref(store_a, iVar1)),
                        _Ptr(_Ref(store_b, iVar1)),
                        _Ptr(_Ref(store_c, iVar1)),
                        _Ptr(DAT_0047a68c), _Ptr(local_c),
                        _Ptr(_I32Ref(row_start_indices, idx)))
                    # native also yields extraout_ST1_01 (ST1); the x87
                    # register file persists across iterations (see notes).

                # 0x40567a-0x40568a: idx++, countdown--, loop while > 0.
                local_c.value = _i32(local_c.value + 1)
                local_54 = _i32(local_54 - 1)
                if local_54 > 0:
                    continue
                break

        # --------------------------------------------------------------
        # 0x405690-0x4057eb: second pass — largest per-element movement.
        n2 = row_count.value
        local_54 = n2
        if n2 > 0:
            i2 = 0
            while True:
                # EBX walks 0x260815c + 4*i2; the [EBX+0x3e8]/[EBX+0x7d0]
                # loads are row_start_indices[1+i2] / row_end_indices[1+i2].
                t = row_type_codes[1 + i2]
                if t != 10 and t != 1 and t != 3:
                    c0 = row_start_indices[1 + i2]         # 0x4056d1 (ESI)
                    if t != 2:                          # 0x4056d7
                        top = row_end_indices[1 + i2]    # 0x4056e0 ([EBX+0x7d0])
                        cnt = _i32(top - c0)
                        if cnt > 0:                     # 0x4056ea
                            for k in range(cnt):
                                local_84 = abs(work_coords[c0 + k]
                                               - snapshot_base[c0 + k])  # @ EBP-0x80
                                local_8c = abs(work_coords[c0 + k + 10000]
                                               - snapshot_base[c0 + k + 10000])  # @ EBP-0x88
                                local_94 = abs(work_coords[c0 + k + 20000]
                                               - snapshot_base[c0 + k + 20000])  # @ EBP-0x90
                                # 0x405731-0x405753: ssq on x87 stack in
                                # order (local_8c^2 + local_84^2)+local_94^2
                                ssq = ((local_8c * local_8c
                                        + local_84 * local_84)
                                       + local_94 * local_94)
                                fVar11 = x87_sqrt(ssq)
                                # 0x405766-0x405778: FCOMP local_64;
                                # FNSTSW; AND AH,0x41; JNZ skips the body —
                                # body runs iff fVar11 > local_64.
                                if fVar11 > local_64:
                                    local_64 = fVar11
                                    best_move_x.value = work_coords[c0 + k]
                                    # 0x405770-0x405797: low dwords of the
                                    # three diff doubles.
                                    local_6c = _f64_bits(local_84)[0]
                                    local_74 = _f64_bits(local_8c)[0]
                                    local_7c = _f64_bits(local_94)[0]
                                    # 0x40579a-0x4057c1: STALE first-pass
                                    # slots, NOT the diff hi-dwords — see
                                    # UNRESOLVED note in the docstring.
                                    uStack_68 = st_c0     # [EBP-0x7c]
                                    uStack_70 = st_cntdn  # [EBP-0x84]
                                    uStack_78 = st_rfh    # [EBP-0x8c]
                                    best_move_y.value = work_coords[c0 + k + 10000]
                                    best_move_z.value = work_coords[c0 + k + 20000]
                i2 = _i32(i2 + 1)
                local_54 = _i32(local_54 - 1)
                if local_54 > 0:
                    continue
                break

        # --------------------------------------------------------------
        # 0x4057f1-0x405967: report block (Fortran I/O style callees).
        # local_50 @ EBP-0x4c.
        local_50 = _I32(0)

        # 0x4057ff-0x405828: slot {lo=local_2c, hi=0}; formatted_write cdecl.
        _l58a = _Pair(local_2c, 0)
        formatted_write(_Ptr(local_50), 0x42, 0x784FF00, _Ptr(DAT_0047a5b0),
                     _Ptr(_l58a), _Ptr(DAT_0047e6a8))

        # 0x405830-0x405850: write_record_value(local_50, &DAT_0047a854, &slot)
        # with slot = the qword FLD'd from EBP-0x68: lo dword = local_6c,
        # hi dword = uStack_68 (CONCAT44(uStack_68, local_6c)).
        _l58b = _F64(_bits_f64(local_6c, uStack_68))
        write_record_value(_Ptr(local_50), _Ptr(DAT_0047a854), _Ptr(_l58b))
        # 0x405853-0x405870
        _l58c = _F64(_bits_f64(local_74, uStack_70))
        write_record_value(_Ptr(local_50), _Ptr(DAT_0047a854), _Ptr(_l58c))
        # 0x405873-0x405890
        _l58d = _F64(_bits_f64(local_7c, uStack_78))
        write_record_value(_Ptr(local_50), _Ptr(DAT_0047a854), _Ptr(_l58d))
        # 0x405893-0x4058b0
        _l58e = _F64(local_64)
        write_record_value(_Ptr(local_50), _Ptr(DAT_0047a84c), _Ptr(_l58e))

        # 0x4058b3-0x4058e6: byte 0 of the local_64 slot overwritten with
        # local_30; pair {lo=1, hi=&local_64}; formatted_write cdecl.
        local_50.value = 0
        _l60 = bytearray(struct.pack("<d", local_64))   # @ EBP-0x60
        _l60[0] = local_30 & 0xFF                        # 0x4058c8
        _l58f = _Pair(1, _l60)                           # hi dword = &local_64
        formatted_write(_Ptr(local_50), 0xFFFFFFFF, 0x784FF00,
                     _Ptr(DAT_0047a868), _Ptr(_l58f), _Ptr(DAT_0047e740))

        # 0x4058eb-0x405967: best-movement coordinates (0x5f45c0/b8/b0).
        _l58g = _F64(best_move_x.value)
        local_50.value = 0
        formatted_write(_Ptr(local_50), 0x42, 0x784FF00, _Ptr(DAT_0047a854),
                     _Ptr(_l58g), _Ptr(DAT_0047e750))
        _l58h = _F64(best_move_y.value)
        write_record_value(_Ptr(local_50), _Ptr(DAT_0047a854), _Ptr(_l58h))
        _l58i = _F64(best_move_z.value)
        fVar11 = write_record_value(_Ptr(local_50), _Ptr(DAT_0047a84c),
                              _Ptr(_l58i))   # float10 return; value unused

        # --------------------------------------------------------------
        # 0x40596a-0x405982: advance and test the outer loop.
        local_2c = _i32(local_2c + 1)
        local_30 = (local_30 + 1) & 0xFF   # INC AL: 8-bit char register
        local_28 = _i32(local_28 - 1)
        if local_28 < 1:
            return
        # loop back to 0x404ecf

    # 0x405988-0x40598e: POP EDI,ESI,EBX; MOV ESP,EBP; POP EBP; RET


# Native-name alias (registry keeps FUN_00404db8 canonical for address lookups).
FUN_00404db8 = surface_geometry_relaxation
