"""panel_row_carry_build (FUN_004165c0) — readable translation of Pansym98.exe code at 0x4165c0.

Native address range: 0x4165c0 .. 0x416c05 (exclusive end), 1605 addresses,
36 basic blocks (Ghidra 12.2, body range 0x4165c0-0x416c05).
Native signature:  undefined FUN_004165c0(void)  [unknown; no args]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x4c; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET
                  dword locals: local_14 @ EBP-0x14, local_18 @ EBP-0x10,
                  local_1c @ EBP-0x18, local_24 @ EBP-0x24, iVar5 @ EBP-0x20
                  (and shadow copies); double local_44 @ EBP-0x40/-0x3c
                  (dword-pair), call results @ EBP-0x48/-0x50/-0x58.
Callers:          panel_surface_update_pass (0x4157a7), freestream_flow_setup
                  (0x4127d8)
Callees:          FUN_0044c058 (0x44c058)

Globals touched (native address; float64 unless noted):
  int32 array:
    element_records @ 0x265382c   per-panel records (walked +1 dword per
                   panel; fields [3], [9], [0x15], [0x18], [0x1b], [0x1e],
                   [0x21], [0x24] read).
  float64 arrays (sparse, index 0 = native base element):
    row_geometry @ 0x26537b0  per-row geometry (base idx local_14/8 = 38 per
                   panel; +1 per row; offsets 0x2ac, 0x31e, 0x72, 0x804,
                   0x558, 0x8e8, 0x63c, 0x876, 0x5ca)
    row_source @ 0xd81040     per-row source (base idx local_18/8 = 300 per
                   panel; +iVar7 per row)
    row_carry_array @ 0xd7f860  per-row carry (base idx 38 per panel; -0x72
                   and +0x786 biased accesses; +1 per row)
    element_geometry @ 0x26584f8  element block (base idx 300 + local_1c)
    element_work_a @ 0xd84c68   element block (same indexing; -0x3c28-family
                   reads, +8/+0x1c28-family writes)
    element_work_b @ 0xd86888   second element block (idx 300 + iVar9)
  constants (UNRESOLVED values; zero-initialised placeholders):
    inv_beta_compressibility @ 0x26735c0   geom_scale_constant @ 0x47a758

Calls:
  FUN_0044c058(x) — sole float10 argument in ST0.

Translation notes:
- All integer arithmetic is signed 32-bit; _i32 wraps. Array indices are
  native ELEMENT indices (byte offset / 8), index 0 = native base.
- x87: float10 modelled as Python float (binary64); global rounding note.
- The 4x-unrolled element loops and their remainder loops perform the same
  operation per element on both arrays (verified offsets against the
  listing); collapsed into single loops, one iteration per element.
- UNRESOLVED (FUN_0044c058 arguments): every call site uses the compiler
  idiom  FLD d1; FSUB d2; [FMUL C]; FSTP ST1 / FLD d3; FSUB d4; FSTP ST2 /
  FLD d5; FSUB d6; FSTP ST3 / FLD ST1; FMULP ST2 / FLD ST0; FMUL ST1; FADD
  ST0,ST2 / FSTP ST1 / FLD ST2; FMUL ST3; FADD ST0,ST1  (e.g. asm lines
  66-83). Simulating it with an initial two-value stack [A, B] yields an
  argument A^2 + A*(d3-d4) + (d5-d6)^2 whose head value A is a carried x87
  register value that could not be determined without a full-function stack
  simulation; Ghidra's own rendering (fVar12*fVar12 + fVar13, i.e.
  ((d1-d2)*C)^2 + (d3-d4)^2, dropping the (d5-d6) slot) is kept verbatim and
  flagged. The same caveat applies to all six call sites.
- The two row-tail mean-subtraction loops (0x4169f0-0x416ae2 and
  0x416b0e-0x416bc9) subtract one scalar from every element of two ranges;
  the 4-way unroll + remainder is collapsed per element (order preserved).


Moved from the flat ``port_sync/FUN_004165c0.py`` to
``pansym/solver/panel_row_carry_build.py`` (deep-refactor step 27,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004165c0.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import sqrt_wait_stub as x87_sqrt  # native 0x44c058
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _fe(byteoff):
    """Byte offset -> native element index (element = 8 bytes)."""
    return byteoff // 8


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
class _F64:
    """One float64 cell; models a qword global or constant."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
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


class _F64Arr:
    """Sparse float64 array; index 0 is the native base element."""

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = float(v)


# --- int32 scalars -------------------------------------------------------------
group_count = _SI32(0x26C5DA0)     # @ 0x26c5da0 panel/row count (arena-backed: shared 0x26c5d block)

# --- int32 array ---------------------------------------------------------------
element_records = _SI32Arr(0x265382C)   # @ 0x265382c (arena-backed: shared native array)

# --- float64 arrays ------------------------------------------------------------
row_geometry = _SF64Arr(0x26537B0)         # @ 0x26537b0 (arena-backed: shared native array)
row_source = _SF64Arr(0xD81040)             # @ 0xd81040 (arena-backed: shared native array)
row_carry_array = _SF64Arr(0xD7F860)   # @ 0xd7f860 (arena-backed: shared native array)
element_geometry = _SF64Arr(0x26584F8) # @ 0x26584f8 (arena-backed: shared native array)
element_work_a = _SF64Arr(0xD84C68)     # @ 0xd84c68 (arena-backed: shared native array)
element_work_b = _SF64Arr(0xD86888)     # @ 0xd86888 (arena-backed: shared native array)

# --- constants (zero-initialised placeholders; UNRESOLVED values) ----------------
inv_beta_compressibility = _SF64(0x26735C0)   # @ 0x26735c0 (arena-backed: shared native cell)
geom_scale_constant = _F64()        # @ 0x47a758

# Per-panel strides: local_14 += 0x130 bytes (38 elements); local_18 +=
# 0x960 bytes (300 elements).
_E14 = 0x130 // 8    # 38
_E18 = 0x960 // 8    # 300

# Element-pair table for the per-element FUN_0044c058 argument and the
# surrounding loads, for each of the 4 unrolled lanes (byte offsets from
# puVar10 / puVar8). Lane j uses base + j.
# (cross1_off, cross2_off) read from element_geometry;  (w1, w2) written to
# element_work_a; back_off read from element_work_a.
_LANES = [
    (0xa8c8, 0x8, 0xc4e8, 0x1c28, 0xe108, 0x3848, 0x8, 0x1c28, -0x3c28),
    (0xa8d0, 0x10, 0xc4f0, 0x1c30, 0xe110, 0x3850, 0x10, 0x1c30, -0x3c20),
    (0xa8d8, 0x18, 0xc4f8, 0x1c38, 0xe118, 0x3858, 0x18, 0x1c38, -0x3c18),
    (0xa8e0, 0x20, 0xc500, 0x1c40, 0xe120, 0x3860, 0x20, 0x1c40, -0x3c10),
]
_LANE0 = _LANES[0]


def panel_row_carry_build() -> None:
    """Mirror of 0x4165c0..0x416c03. No arguments; no return value."""
    local_c = group_count.value
    if 0 < local_c:
        p10 = 0                        # local_10 dword index (&0x265382c)
        b14 = _E14                     # local_14 element offset (0x130 bytes)
        b18 = _E18                     # local_18 element offset (0x960 bytes)
        while True:
            local_1c = 0               # element counter within panel
            iVar2 = element_records.get(p10)
            if 0 < iVar2:
                iVar7 = element_records.get(p10 + 3)
                i2c = b14              # local_2c element index
                i30 = b18              # local_30 element index
                i34 = b14              # local_34 element index
                local_24 = iVar2
                while True:  # row do (0x4166dc+)
                    local_44 = row_carry_array.get(i34)
                    if element_records.get(p10 + 9) != 0:
                        # 0x4166e0-0x41674a: two norms into the carry.
                        # UNRESOLVED argument (see docstring).
                        fVar12 = ((row_geometry.get(i2c + 0x2ac)
                                   - row_geometry.get(i2c))
                                  * inv_beta_compressibility.value)
                        fVar13 = ((row_geometry.get(i2c + 0x31e)
                                   - row_geometry.get(i2c + 0x72)) ** 2)
                        fVar12 = x87_sqrt(fVar12 * fVar12 + fVar13)
                        fVar13 = ((row_geometry.get(i2c + 0x804)
                                   - row_geometry.get(i2c + 0x558))
                                  * inv_beta_compressibility.value)
                        fVar14 = ((row_geometry.get(i2c + 0x876)
                                   - row_geometry.get(i2c + 0x5ca)) ** 2)
                        fVar13 = x87_sqrt(fVar13 * fVar13 + fVar14)
                        in_ST1 = row_source.get(i30) * geom_scale_constant.value
                        in_ST0 = (fVar13 + fVar12) * in_ST1
                        local_44 = (local_44
                                    + row_carry_array.get(i34 - 0x72)
                                    + in_ST0)
                    if 0 < iVar7:
                        pp10 = b18 + local_1c    # puVar10 element index
                        pp8 = b18 + local_1c     # puVar8 element index
                        iVar5 = iVar7
                        if 3 < iVar7:
                            # 4x-unrolled element pass (0x4167ab-0x41691a).
                            while True:
                                for lane in _LANES:
                                    (c1, c2, c3, c4, c5, c6,
                                     w1, w2, back) = lane
                                    fVar12 = ((element_geometry.get(pp10 + _fe(c1))
                                               - element_geometry.get(pp10 + _fe(c2)))
                                              * inv_beta_compressibility.value)
                                    fVar13 = ((element_geometry.get(pp10 + _fe(c3))
                                               - element_geometry.get(pp10 + _fe(c4)))
                                              ** 2)
                                    # UNRESOLVED argument (see docstring).
                                    fVar12 = x87_sqrt(
                                        fVar12 * fVar12 + fVar13)
                                    element_work_a.set(pp8 + _fe(w1), local_44)
                                    element_work_a.set(pp8 + _fe(w2), local_44)
                                    local_44 = (fVar12
                                                * element_work_a.get(pp8 + _fe(back))
                                                + local_44)
                                pp10 = pp10 + 4
                                pp8 = pp8 + 4
                                local_1c = local_1c + 4
                                iVar5 = iVar5 + -4
                                if not (3 < iVar5):
                                    break
                            # if (iVar5 < 1) goto LAB_004169a5 (skip remainder)
                        # Remainder do-loop (0x416922+); reached with
                        # iVar5 > 0 (either iVar7 <= 3 directly, or the
                        # 1..3 leftover of the unrolled pass).
                        if 0 < iVar5:
                            (c1, c2, c3, c4, c5, c6,
                             w1, w2, back) = _LANE0
                            while True:
                                local_1c = local_1c + 1
                                fVar12 = ((element_geometry.get(pp10 + _fe(c1))
                                           - element_geometry.get(pp10 + _fe(c2)))
                                          * inv_beta_compressibility.value)
                                fVar13 = ((element_geometry.get(pp10 + _fe(c3))
                                           - element_geometry.get(pp10 + _fe(c4)))
                                          ** 2)
                                fVar12 = x87_sqrt(
                                    fVar12 * fVar12 + fVar13)
                                element_work_a.set(pp8 + _fe(w1), local_44)
                                element_work_a.set(pp8 + _fe(w2), local_44)
                                dVar1 = (fVar12 * element_work_a.get(pp8 + _fe(back))
                                         + local_44)
                                pp10 = pp10 + 1
                                pp8 = pp8 + 1
                                iVar5 = iVar5 + -1
                                local_44 = dVar1
                                if not (0 < iVar5):
                                    break
                    # LAB_004169a5: row tail.
                    i30 = i30 + iVar7
                    i2c = i2c + 1
                    row_carry_array.set(i34 + 0x786, local_44)
                    local_24 = local_24 + -1
                    i34 = i34 + 1
                    if not (0 < local_24):
                        break
            # 0x416958+: per-panel mean subtraction (two ranges).
            iVar7 = element_records.get(p10 + 0x15)
            if iVar7 != 0:
                iVar5 = element_records.get(p10 + 3)
                iVar6 = ((element_records.get(p10 + 0x21) - 1) * iVar5
                         + element_records.get(p10 + 0x18))
                iVar9 = element_records.get(p10 + 0x18)
                if element_records.get(p10 + 0x21) != iVar2:
                    iVar9 = iVar5 + iVar6
                iVar4 = element_records.get(p10 + 0x1e) - element_records.get(p10 + 0x18)
                dVar1 = ((element_work_a.get(b18 + iVar6)
                          + element_work_b.get(b18 + iVar9))
                         * geom_scale_constant.value)
                if 0 < iVar4:
                    # collapsed unroll: every element of both ranges -= dVar1
                    for k in range(iVar4):
                        element_work_a.set(b18 + iVar6 + k,
                                           element_work_a.get(b18 + iVar6 + k) - dVar1)
                        element_work_b.set(b18 + iVar9 + k,
                                           element_work_b.get(b18 + iVar9 + k) - dVar1)
                iVar6 = ((element_records.get(p10 + 0x24) - 1) * iVar5
                         + iVar7)
                iVar9 = iVar7
                if element_records.get(p10 + 0x24) != iVar2:
                    iVar9 = iVar5 + iVar6
                iVar7 = element_records.get(p10 + 0x1b) - iVar7
                in_ST0 = ((element_work_a.get(b18 + iVar6)
                           + element_work_b.get(b18 + iVar9))
                          * geom_scale_constant.value)
                if 0 < iVar7:
                    for k in range(iVar7):
                        element_work_a.set(b18 + iVar6 + k,
                                           element_work_a.get(b18 + iVar6 + k) - in_ST0)
                        element_work_b.set(b18 + iVar9 + k,
                                           element_work_b.get(b18 + iVar9 + k) - in_ST0)
            b14 = b14 + _E14
            b18 = b18 + _E18
            p10 = p10 + 1
            local_c = local_c + -1
            if not (0 < local_c):
                break
    return


# Native-name alias (registry keeps FUN_004165c0 canonical for address lookups).
FUN_004165c0 = panel_row_carry_build
