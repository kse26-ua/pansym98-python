"""build_viscous_profile_factors (FUN_0041062a) — literal Python translation of Pansym98.exe code at 0x41062a.

Native address range: 0x41062a .. 0x412156 (exclusive end), 6956 bytes,
141 basic blocks (Ghidra 12.2, body range 0x41062a-0x412156).
Native signature:  void FUN_0041062a(int *param_1)   [stdcall, RET 0x4:
                   callee cleans the one 4-byte argument]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x9c; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET 0x4
Callers:          FUN_004018c8 (0x4018c8)
Callees:          FUN_00444f80 (0x444f80), FUN_004504ff (0x4504ff),
                  FUN_00419a85 (0x419a85), FUN_0044c058 (0x44c058),
                  FUN_0040b8dd (0x40b8dd)

Globals touched (native address in comment):
  int32 scalars:
    DAT_026c58e0 @ 0x26c58e0   row count (outer loop bound, 3-row blocks)
    DAT_026c58e8 @ 0x26c58e8   segment count ([0]; also int32 array)
    DAT_01dc39cc @ 0x1dc39cc   *param_1 - 1 (phase selector)
    DAT_01dc3a40 @ 0x1dc3a40   copy of DAT_0047a840
    DAT_00d71f40 @ 0xd71f40    operation counter (inc per active element)
    DAT_026c5d84 @ 0x26c5d84   flag (FUN_00444f80 message gate)
    DAT_026c5d80 @ 0x26c5d80   flag (FUN_00444f80 message gate)
    DAT_004b39ac @ 0x4b39ac    matched-segment count (phase-1b)
    DAT_004b39a8 @ 0x4b39a8    matched-block column count (phase 2)
    DAT_01dc3a08 @ 0x1dc3a08   element-count scratch
  float32 scalars:
    DAT_01dc3a4c @ 0x1dc3a4c   (float)_DAT_026735b0
    _DAT_00d8cbe0 @ 0xd8cbe0   chord/scale scratch (float cell)
    DAT_01dc3994 @ 0x1dc3994   written per active element
    _DAT_01dc3988 @ 0x1dc3988  written per active element
    DAT_01dc3990 @ 0x1dc3990   multiplier (float)
    DAT_01dc3434 @ 0x1dc3434   additive constant (float)
    _DAT_00d8cbe8 @ 0xd8cbe8   multiplier (float)
  float64 scalars:
    _DAT_00d730e0 @ 0xd730e0   accumulator
    _DAT_00d739a8 @ 0xd739a8   accumulator
    _DAT_02618ee0 @ 0x2618ee0  = _DAT_0047a6a8 at exit
    _DAT_004b39a0/_DAT_004b3998/_DAT_004b3990 @ 0x4b39a0/0x4b3998/0x4b3990
                               matched-segment coordinate triple
    DAT_00d6a928 / DAT_00d6a920 @ 0xd6a928 / 0xd6a920 boundary copies
  int32 arrays (index 0 = native base):
    I32_024e2e00 @ 0x24e2e00   [0]=element count; [1..]=per-element sizes;
                               flag word at byte +0x5a0 of each element slot
    I32_026c58e8 @ 0x26c58e8   [0]=count; [k]=segment sizes
    I32_026c5b4c @ 0x26c5b4c   per-segment base indices
    I32_026c5b48 @ 0x26c5b48   per-segment base indices
    I32_00d69c00 @ 0xd69c00    per-segment active flags
    I32_00d699a0 @ 0xd699a0    matched-segment indices (1-based values)
    I32_00d69a14 @ 0xd69a14    built column index list (written from [1])
  float32 arrays (index 0 = native base):
    F32_004b39b0 @ 0x4b39b0    scratch float row (arg 8 of FUN_0040b8dd;
                               native writes start at 0x4b39b0 = base+4 of
                               0x4b39ac)
    F32_01dc329c @ 0x1dc329c   per-element value row (writes start at [1])
    F32_01dc32a0 @ 0x1dc32a0   two rows: [j], [j+101]
    F32_01dc3430 @ 0x1dc3430
    F32_01dc35c8 @ 0x1dc35c8
    F32_00d6a044 @ 0xd6a044
  float64 arrays (index 0 = native base):
    F64_02643e20 @ 0x2643e20   3-row block (row stride 1999)
    F64_02609500 @ 0x2609500   3-row block (row stride 1999)
    F64_02643e18 @ 0x2643e18   3-row block (row stride 1999)
    F64_02647c90 @ 0x2647c90   3-row block (row stride 1999)
    F64_0264bb08 @ 0x264bb08   3-row block (row stride 1999)
    F64_026ae200 @ 0x26ae200   3-row block (row stride 1999)
    F64_026b2078 @ 0x26b2078   3-row block (row stride 1999)
    F64_026b5ef0 @ 0x26b5ef0   3-row block (row stride 1999)
    F64_026a2698 @ 0x26a2698   3-row block (row stride 1999)
    F64_026a6510 @ 0x26a6510
    F64_026aa388 @ 0x26aa388
    F64_026b9d68 @ 0x26b9d68
    F64_0264f980 @ 0x264f980
    F64_00d6d1b8 @ 0xd6d1b8
    F64_00d6a2d8 @ 0xd6a2d8    (writes start at [1])
    F64_00d6a2e0 @ 0xd6a2e0
    F64_00d6a600 @ 0xd6a600    chord row ([i+101] written)
    F64_00d6a918 @ 0xd6a918    factor row
    F64_00d6a910 @ 0xd6a910
    F64_00d72500 @ 0xd72500    per-column results ([i+0x118] written)
    F64_00d719a0 @ 0xd719a0
    F64_00d71f60 @ 0xd71f60    ([i+0x118], [i+0x231] written)
    coordinate arrays (all float64, element index k native [k*8]):
      F64_026738f8 F64_02677770 F64_0267b5e8 F64_0267f460 F64_026832d8
      F64_02687150 F64_0268afc8 F64_0268ee40 F64_02692cb8 F64_02696b30
      F64_0269a9a8 F64_0269e820 F64_026738f0 F64_026832d0 F64_02692cb0
  .data constants (float64 unless noted; initial values NOT captured by the
  deterministic export — modelled as zero-initialised cells. UNRESOLVED:
  exact constant values at 0x47a730, 0x47a758, 0x47a838, 0x47a778, 0x47a690,
  0x47a830, 0x47a6a8, 0x47a7e0, 0x47a810, 0x47a818, 0x47a828, 0x47a820,
  0x47a840(int32), 0x26734e8, 0x26c5d48, 0x26c5d40, 0x26735b0;
  float32 constants at 0x47a52c, 0x47a530, 0x47a538):
    _DAT_0047a730 _DAT_0047a758 _DAT_0047a838 _DAT_0047a778 _DAT_0047a690
    _DAT_0047a830 _DAT_0047a6a8 _DAT_0047a7e0 _DAT_0047a810 _DAT_0047a818
    _DAT_0047a828 _DAT_0047a820 _DAT_026734e8 _DAT_026c5d48 _DAT_026c5d40
    _DAT_026735b0
    _DAT_0047a52c(F32) DAT_0047a530(F32) DAT_0047a538(F32) DAT_0047a840(I32)
  address-only objects (never dereferenced here):
    DAT_0047a720 @ 0x47a720, DAT_0047ee9c @ 0x47ee9c (FUN_00444f80 args)

Calls:
  FUN_00444f80(&local_40, 0x12, 0x784ff00, &DAT_0047a720, &local_54,
                &DAT_0047ee9c)  — cdecl, caller cleans 0x18; message/IO
                routine, not yet translated (UNRESOLVED: callee semantics).
  FUN_0044c058(x) — one float10 argument on the x87 stack (the Ghidra
                pseudocode shows it as `ffree(<expr>)` immediately before the
                call); returns float10. Call/return kept verbatim.
  FUN_004504ff(x) — same convention (0x111f5: FLD double [0x47a828]; CALL).
  FUN_00419a85(&local_44) — one stack arg; return taken as float10.
                UNRESOLVED: net stack effect at both call sites is -4
                (SUB ESP,4; PUSH reg; CALL; ADD ESP,4) — callee apparently
                cleans 8 bytes; callee not yet translated.
  FUN_0040b8dd(&counter, &local_5c, &local_64, &local_6c, &local_74,
                &local_7c, &local_84, &DAT_004b39b0) — cdecl 8 args.

Translation notes:
- x87: all arithmetic is float10 (80-bit). Python floats are binary64, so
  last-bit differences are possible in the norm sums and long products;
  noted per site. float32 cells are rounded with _f32 on every store that
  the binary performs through FSTP float / dword moves.
- The 4x-unrolled copy loops and their remainder loops were verified to
  perform identical operations per element (offsets checked against the
  listing, e.g. 0x10ad9-0x10c97 vs 0x10c9f-0x10d30) and are collapsed into
  single loops with an inner m = 0..3 step; the per-element write ORDER is
  preserved (dest index j+1+m / j+102+m / j+203+m and k-m / k+m patterns).
- local_54 is an 8-byte stack slot Ghidra renders as CONCAT44 halves: the low
  dword is never used as a value; the high dword (local_54._4_4_) is the
  running element counter. Modelled as a plain int `counter`.
- DISCREPANCY (kept verbatim from the assembly, marked UNRESOLVED in-body):
  the Ghidra pseudocode drops one squared term from the two 3-D norm
  arguments fed to FUN_0044c058 (pseudo lines rendering only
  local_3c^2+local_4c^2 and local_6c^2+local_74^2) while the listing
  clearly accumulates THREE squares (0x11a47-0x11a5b:
  FADDP for l4c^2+l3c^2 then FADD ST0,ST1 of l54^2; and
  0x11b43-0x11b55 for l74^2+l6c^2+l7c^2). The assembly version is used.
- DISCREPANCY (kept verbatim from the assembly, marked UNRESOLVED in-body):
  the Ghidra pseudocode renders no `else` for the outer
  `_DAT_0047a690 <= local_64` test at 0x111a9-0x111c6, but the listing has
  a third path (0x111c8-0x111cc) computing
  in_ST1 = C6a8 - ((C6a8 - f32(F32_01dc35c8[j])) / C820 / local_64).
  The assembly version is used.
- The float10 compare `fVar26 < fVar27 == (fVar26 == fVar27)` decodes
  (FCOMP; AND AH,0x41; JP) to "NaN or fVar26 > fVar27"; implemented as such.
- DAT_004b39ac serves as an int32 count at [0] while floats are written from
  0x4b39b0 onward — the byte ranges do not overlap; modelled as one _I32
  scalar plus the F32_004b39b0 array.


Moved from the flat ``port_sync/FUN_0041062a.py`` to
``pansym/viscous/build_viscous_profile_factors.py`` (deep-refactor step 28,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0041062a.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

from pansym.viscous.float_array_work_transform import FUN_0040b8dd as float_array_work_transform  # native 0x40b8dd (exported separately)
from pansym.viscous.viscous_closure_step import FUN_00419a85 as viscous_closure_step  # native 0x419a85 (pending export)
from pansym.runtime.forrtl.formatted_write import FUN_00444f80 as formatted_write  # native 0x444f80 (pending export)
from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058 (pending export)
from pansym.native.math_wait_stub_op24 import FUN_004504ff as math_wait_stub_op24  # native 0x4504ff (pending export)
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
class _F32:
    """One float32 cell; models a dword-wide float global/stack local."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = _f32(value)

    def set(self, v):
        self.value = _f32(v)


class _F64:
    """One float64 cell; models a qword global or a stack local passed by
    address (float_array_work_transform params 2..7)."""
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
    """Sparse int32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(idx, 0)

    def set(self, idx, v):
        self.cells[idx] = _i32(v)


class _F32Arr:
    """Sparse float32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(idx, 0.0)

    def set(self, idx, v):
        self.cells[idx] = _f32(v)


class _F32List(list):
    """Dense float32 list (auto-extending); index 0 is the native base.

    Used for F32_004b39b0 because it is handed to float_array_work_transform as a bare
    float32 buffer (that translation indexes it as a Python list).
    """

    def __setitem__(self, idx, v):
        while len(self) <= idx:
            self.append(0.0)
        super().__setitem__(idx, _f32(v))


class _F64Arr:
    """Sparse float64 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(idx, 0.0)

    def set(self, idx, v):
        self.cells[idx] = float(v)


class _Ptr32:
    """Pointer to one int32 slot; models the native `int *param_1`."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)


# --- int32 scalars -----------------------------------------------------------
panel_count = _SI32(0x26C58E0)    # @ 0x26c58e0 (arena-backed: shared native cell)
DAT_026c58e8 = _SI32(0x26C58E8)    # @ 0x26c58e8 (arena-backed: shared native cell)
phase_selector = _SI32(0x1DC39CC)    # @ 0x1dc39cc (arena-backed: shared native cell)
DAT_01dc3a40 = _SI32(0x1DC3A40)    # @ 0x1dc3a40 (arena-backed: shared native cell)
operation_counter = _SI32(0xD71F40)    # @ 0xd71f40 (arena-backed: shared native cell)
DAT_026c5d84 = _SI32(0x26C5D84)    # @ 0x26c5d84 (arena-backed: shared 0x26c5d block)
DAT_026c5d80 = _SI32(0x26C5D80)    # @ 0x26c5d80 (arena-backed: shared 0x26c5d block)
DAT_004b39ac = _SI32(0x4B39AC)    # @ 0x4b39ac (arena-backed: shared native cell)
DAT_004b39a8 = _SI32(0x4B39A8)    # @ 0x4b39a8 (arena-backed: shared native cell)
closure_element_count = _SI32(0x1DC3A08)    # @ 0x1dc3a08 (arena-backed: shared native cell)
DAT_0047a840 = _I32()    # @ 0x47a840  (constant; initial value not in export)

# --- float32 scalars ---------------------------------------------------------
DAT_01dc3a4c = _F32()    # @ 0x1dc3a4c
_DAT_00d8cbe0 = _F32()   # @ 0xd8cbe0
DAT_01dc3994 = _F32()    # @ 0x1dc3994
_DAT_01dc3988 = _F32()   # @ 0x1dc3988
DAT_01dc3990 = _F32()    # @ 0x1dc3990
DAT_01dc3434 = _F32()    # @ 0x1dc3434
_DAT_00d8cbe8 = _F32()   # @ 0xd8cbe8

# --- float64 scalars ---------------------------------------------------------
_DAT_00d730e0 = _SF64(0xD730E0)   # @ 0xd730e0 (arena-backed: shared native cell)
_DAT_00d739a8 = _SF64(0xD739A8)   # @ 0xd739a8 (arena-backed: shared native cell)
_DAT_02618ee0 = _SF64(0x2618EE0)   # @ 0x2618ee0 (arena-backed: shared native cell)
_DAT_004b39a0 = _SF64(0x4B39A0)   # @ 0x4b39a0 (arena-backed: shared native cell)
_DAT_004b3998 = _SF64(0x4B3998)   # @ 0x4b3998 (arena-backed: shared native cell)
_DAT_004b3990 = _SF64(0x4B3990)   # @ 0x4b3990 (arena-backed: shared native cell)
DAT_00d6a928 = _SF64(0xD6A928)    # @ 0xd6a928 (arena-backed: shared native cell)
DAT_00d6a920 = _SF64(0xD6A920)    # @ 0xd6a920 (arena-backed: shared native cell)

# --- int32 arrays ------------------------------------------------------------
I32_024e2e00 = _SI32Arr(0x24E2E00)   # @ 0x24e2e00 (arena-backed: shared native array)
I32_026c58e8 = _SI32Arr(0x26C58E8)   # @ 0x26c58e8 (arena-backed: shared native array)
I32_026c5b4c = _SI32Arr(0x26C5B4C)   # @ 0x26c5b4c (arena-backed: shared native array)
I32_026c5b48 = _SI32Arr(0x26C5B48)   # @ 0x26c5b48 (arena-backed: shared native array)
I32_00d69c00 = _SI32Arr(0xD69C00)   # @ 0xd69c00 (arena-backed: shared native array)
I32_00d699a0 = _SI32Arr(0xD699A0)   # @ 0xd699a0 (arena-backed: shared native array)
I32_00d69a14 = _SI32Arr(0xD69A14)   # @ 0xd69a14 (arena-backed: shared native array)

# --- float32 arrays ----------------------------------------------------------
F32_004b39b0 = _F32List()                # @ 0x4b39b0
F32_01dc329c = _SF32Arr(0x1DC329C)   # @ 0x1dc329c (arena-backed: shared native array)
F32_01dc32a0 = _SF32Arr(0x1DC32A0)   # @ 0x1dc32a0 (arena-backed: shared native array)
F32_01dc3430 = _SF32Arr(0x1DC3430)   # @ 0x1dc3430 (arena-backed: shared native array)
F32_01dc35c8 = _SF32Arr(0x1DC35C8)   # @ 0x1dc35c8 (arena-backed: shared native array)
F32_00d6a044 = _SF32Arr(0xD6A044)   # @ 0xd6a044 (arena-backed: shared native array)

# --- float64 arrays ----------------------------------------------------------
F64_02643e20 = _SF64Arr(0x2643E20)   # @ 0x2643e20 (arena-backed: shared native array)
F64_02609500 = _SF64Arr(0x2609500)   # @ 0x2609500 (arena-backed: shared native array)
F64_02643e18 = _SF64Arr(0x2643E18)   # @ 0x2643e18 (arena-backed: shared native array)
F64_02647c90 = _SF64Arr(0x2647C90)   # @ 0x2647c90 (arena-backed: shared native array)
F64_0264bb08 = _SF64Arr(0x264BB08)   # @ 0x264bb08 (arena-backed: shared native array)
F64_026ae200 = _SF64Arr(0x26AE200)   # @ 0x26ae200 (arena-backed: shared native array)
F64_026b2078 = _SF64Arr(0x26B2078)   # @ 0x26b2078 (arena-backed: shared native array)
F64_026b5ef0 = _SF64Arr(0x26B5EF0)   # @ 0x26b5ef0 (arena-backed: shared native array)
F64_026a2698 = _SF64Arr(0x26A2698)   # @ 0x26a2698 (arena-backed: shared native array)
F64_026a6510 = _SF64Arr(0x26A6510)   # @ 0x26a6510 (arena-backed: shared native array)
F64_026aa388 = _SF64Arr(0x26AA388)   # @ 0x26aa388 (arena-backed: shared native array)
F64_026b9d68 = _SF64Arr(0x26B9D68)   # @ 0x26b9d68 (arena-backed: shared native array)
F64_0264f980 = _SF64Arr(0x264F980)   # @ 0x264f980 (arena-backed: shared native array)
F64_00d6d1b8 = _SF64Arr(0xD6D1B8)   # @ 0xd6d1b8 (arena-backed: shared native array)
F64_00d6a2d8 = _SF64Arr(0xD6A2D8)   # @ 0xd6a2d8 (arena-backed: shared native array)
F64_00d6a2e0 = _SF64Arr(0xD6A2E0)   # @ 0xd6a2e0 (arena-backed: shared native array)
F64_00d6a600 = _SF64Arr(0xD6A600)   # @ 0xd6a600 (arena-backed: shared native array)
F64_00d6a918 = _SF64Arr(0xD6A918)   # @ 0xd6a918 (arena-backed: shared native array)
F64_00d6a910 = _SF64Arr(0xD6A910)   # @ 0xd6a910 (arena-backed: shared native array)
F64_00d72500 = _SF64Arr(0xD72500)   # @ 0xd72500 (arena-backed: shared native array)
F64_00d719a0 = _SF64Arr(0xD719A0)   # @ 0xd719a0 (arena-backed: shared native array)
F64_00d71f60 = _SF64Arr(0xD71F60)   # @ 0xd71f60 (arena-backed: shared native array)
F64_026738f8 = _SF64Arr(0x26738F8)   # @ 0x26738f8 (arena-backed: shared native array)
F64_02677770 = _SF64Arr(0x2677770)   # @ 0x2677770 (arena-backed: shared native array)
F64_0267b5e8 = _SF64Arr(0x267B5E8)   # @ 0x267b5e8 (arena-backed: shared native array)
F64_0267f460 = _SF64Arr(0x267F460)   # @ 0x267f460 (arena-backed: shared native array)
F64_026832d8 = _SF64Arr(0x26832D8)   # @ 0x26832d8 (arena-backed: shared native array)
F64_02687150 = _SF64Arr(0x2687150)   # @ 0x2687150 (arena-backed: shared native array)
F64_0268afc8 = _SF64Arr(0x268AFC8)   # @ 0x268afc8 (arena-backed: shared native array)
F64_0268ee40 = _SF64Arr(0x268EE40)   # @ 0x268ee40 (arena-backed: shared native array)
F64_02692cb8 = _SF64Arr(0x2692CB8)   # @ 0x2692cb8 (arena-backed: shared native array)
F64_02696b30 = _SF64Arr(0x2696B30)   # @ 0x2696b30 (arena-backed: shared native array)
F64_0269a9a8 = _SF64Arr(0x269A9A8)   # @ 0x269a9a8 (arena-backed: shared native array)
F64_0269e820 = _SF64Arr(0x269E820)   # @ 0x269e820 (arena-backed: shared native array)
F64_026738f0 = _SF64Arr(0x26738F0)   # @ 0x26738f0 (arena-backed: shared native array)
F64_026832d0 = _SF64Arr(0x26832D0)   # @ 0x26832d0 (arena-backed: shared native array)
F64_02692cb0 = _SF64Arr(0x2692CB0)   # @ 0x2692cb0 (arena-backed: shared native array)

# --- .data constants (float64; zero-initialised placeholders) ----------------
_DAT_0047a730 = _F64()   # @ 0x47a730
_DAT_0047a758 = _F64()   # @ 0x47a758
_DAT_0047a838 = _F64()   # @ 0x47a838
_DAT_0047a778 = _F64()   # @ 0x47a778
_DAT_0047a690 = _F64()   # @ 0x47a690
_DAT_0047a830 = _F64()   # @ 0x47a830
_DAT_0047a6a8 = _F64()   # @ 0x47a6a8
_DAT_0047a7e0 = _F64()   # @ 0x47a7e0
_DAT_0047a810 = _F64()   # @ 0x47a810
_DAT_0047a818 = _F64()   # @ 0x47a818
_DAT_0047a828 = _F64()   # @ 0x47a828
_DAT_0047a820 = _F64()   # @ 0x47a820
_DAT_026734e8 = _SF64(0x26734E8)   # @ 0x26734e8 (arena-backed: shared native cell)
_DAT_026c5d48 = _SF64(0x26C5D48)   # @ 0x26c5d48 (arena-backed: shared 0x26c5d block)
_DAT_026c5d40 = _SF64(0x26C5D40)   # @ 0x26c5d40 (arena-backed: shared 0x26c5d block)
_DAT_026735b0 = _SF64(0x26735B0)   # @ 0x26735b0 (arena-backed: shared native cell)
_DAT_0047a52c = _F32()   # @ 0x47a52c
DAT_0047a530 = _F32()    # @ 0x47a530
DAT_0047a538 = _F32()    # @ 0x47a538

# --- address-only objects ----------------------------------------------------
DAT_0047a720 = object()  # @ 0x47a720
DAT_0047ee9c = object()  # @ 0x47ee9c


def build_viscous_profile_factors(param_1) -> None:
    """Mirror of 0x41062a..0x412152.

    param_1: _Ptr32 — native `int *param_1` (phase selector; *param_1 - 1
             is stored to phase_selector).
    """
    # --- 0x410637-0x410670: prologue copies ------------------------------- #
    iVar23 = panel_count.value                    # MOV EDX,[0x26c58e0]
    _DAT_00d730e0.value = _DAT_0047a730.value      # FLD/FSTP double
    phase_selector.value = _i32(param_1.value + -1)  # DEC ECX
    DAT_01dc3a40.value = DAT_0047a840.value        # MOV dword
    _DAT_00d739a8.value = _DAT_0047a730.value      # FLD/FSTP double
    local_8 = _f32(_DAT_026735b0.value)            # FLD double; FSTP float
    DAT_01dc3a4c.set(local_8)                      # dword copy of the f32

    # --- 0x410671-0x410766: if (phase_selector == 0 && rows > 0) fill -------
    # F64_02643e20[j] = F64_02643e20[j+1999] = F64_02643e20[j+3998] =
    # _DAT_0047a730 for j = 0..rows-1 (3-row block, stride 1999).
    if phase_selector.value == 0 and 0 < panel_count.value:
        for j in range(panel_count.value):
            F64_02643e20.set(j, _DAT_0047a730.value)
            F64_02643e20.set(j + 1999, _DAT_0047a730.value)
            F64_02643e20.set(j + 3998, _DAT_0047a730.value)

    # --- 0x410766-0x410838: copy block to F64_02609500 (same 3 rows) ------ #
    if 0 < iVar23:
        for j in range(iVar23):
            F64_02609500.set(j, F64_02643e20.get(j))
            F64_02609500.set(j + 1999, F64_02643e20.get(j + 1999))
            F64_02609500.set(j + 3998, F64_02643e20.get(j + 3998))

    # --- 0x410838-0x4117a2: main loop over group_size_table[1..count] --------- #
    local_c = 0                        # [EBP-8]  running element index sum
    local_10 = group_size_table.get(0)     # [EBP-0xc] element count
    local_14 = 1                       # [EBP-0x10] 1-based element number
    operation_counter.set(0)
    if 0 < local_10:
        for elem in range(local_10):
            # 0x41087a-0x4108be: index arithmetic.
            iVar23 = I32_024e2e00.get(elem + 1)            # *local_18
            local_44 = (iVar23 + (1 if iVar23 < 0 else 0)) >> 1  # SAR EAX,1
            iVar8 = _i32(local_c + 1)                      # INC EDI
            lc_4c_lo = _i32(local_44 + iVar8)              # local_4c._0_4_
            lc_4c_hi = _i32(lc_4c_lo + -1)                 # local_4c._4_4_
            local_c = _i32(iVar23 + iVar8 + -1)            # new local_c
            # flag word at byte offset +0x5a0 of this element slot
            # (0x4108b3: CMP dword [ECX+0x5a0],1).
            if I32_024e2e00.get(elem + 1 + 0x168) == 1:
                # 0x4108c5-0x41090f: message gate.
                if DAT_026c5d84.value == 1 or DAT_026c5d80.value == 1:
                    local_40 = _F32(0.0)                   # [EBP-0x3c] = 0.0f
                    arg5 = _I32(local_14)                  # local_54 low dword
                    # cdecl, 6 pushes, caller cleans 0x18 (0x4108f6-0x410908)
                    formatted_write(local_40, 0x12, 0x784ff00,
                                 DAT_0047a720, arg5, DAT_0047ee9c)

                # 0x41090f-0x4109fc: six (sum) * _DAT_0047a758 products and
                # the coordinate copies (CONCAT44 dword loads = plain f64
                # loads of the coordinate arrays at element iVar8 / lc_4c_hi).
                # x87 order kept: each product is (a+b)*C in float10.
                fVar26 = ((F64_026738f8.get(iVar8) +
                           F64_02677770.get(iVar8)) * _DAT_0047a758.value)
                local_6c = F64_02692cb8.get(iVar8)         # dword pair load
                local_84 = F64_02696b30.get(iVar8)         # dword pair load
                fVar27 = ((F64_026832d8.get(iVar8) +
                           F64_02687150.get(iVar8)) * _DAT_0047a758.value)
                fVar28 = ((F64_02692cb8.get(iVar8) +
                           F64_02696b30.get(iVar8)) * _DAT_0047a758.value)
                in_ST3 = ((F64_0267b5e8.get(lc_4c_hi) +
                           F64_0267f460.get(lc_4c_hi)) * _DAT_0047a758.value)
                fVar29 = ((F64_0268afc8.get(lc_4c_hi) +
                           F64_0268ee40.get(lc_4c_hi)) * _DAT_0047a758.value)
                local_5c = F64_026738f8.get(iVar8)         # dword pair load
                in_ST5 = ((F64_0269a9a8.get(lc_4c_hi) +
                           F64_0269e820.get(lc_4c_hi)) * _DAT_0047a758.value)
                local_64 = F64_026832d8.get(iVar8)         # dword pair load
                local_74 = F64_02677770.get(iVar8)         # dword pair load
                in_ST6 = fVar29 - fVar27
                local_7c = F64_02687150.get(iVar8)         # dword pair load
                in_ST4 = in_ST3 - fVar26
                fVar30 = in_ST5 - fVar28
                # 0x4109c2-0x4109fa: 2-D cross norm; expression taken
                # verbatim from the pseudocode rendering of the FPU dance.
                _norm2d = ((in_ST3 - fVar26) * in_ST4 +
                           (fVar29 - fVar27) * in_ST6)
                # 0x4109fc: CALL 0x44c058 with that expression on ST0.
                fVar26 = x87_sqrt(_norm2d)
                local_8 = _f32(fVar26)                     # FSTP float
                DAT_00d8cbe0.set(local_8)                  # dword store

                # 0x410a0a-0x410a2f: backward/forward split counts.
                local_88 = _i32(1 - (iVar8 - lc_4c_hi))    # SUB EDI,[EBP-0x44]
                local_8c = 1 if local_88 < 1 else 0          # SETLE AL
                counter = 0            # local_54._4_4_ running element count

                # 0x410a39-0x410d38: BACKWARD fill (only if local_8c == 0).
                # Native pointers start at lc_4c_hi and DECREMENT.
                # Per element j (k = lc_4c_hi - j), ONE write set:
                #   F32_01dc329c[j+1]   = f32(F64_026a2698[k])
                #   F32_01dc329c[j+102] = f32(F64_026a2698[k+1999])
                #   F32_004b39b0[j]     = f32(F64_026a2698[k+3998])
                #   F32_01dc329c[j+203] = f32(F64_00d6d1b8[k])
                #   F64_00d6a2d8[j+1]   = F64_0264f980[k]
                # (offsets verified against 0x410ad9-0x410c97 (4x unroll,
                #  four elements per iteration) and 0x410c9f-0x410d30
                #  (remainder); identical per element.)
                if local_8c == 0:
                    for j in range(local_88):
                        k = lc_4c_hi - j
                        F32_01dc329c.set(j + 1, F64_026a2698.get(k))
                        F32_01dc329c.set(j + 102, F64_026a2698.get(k + 1999))
                        F32_004b39b0[j] = _f32(F64_026a2698.get(k + 3998))
                        F32_01dc329c.set(j + 203, F64_00d6d1b8.get(k))
                        F64_00d6a2d8.set(j + 1, F64_0264f980.get(k))
                    counter = local_88

                # 0x410d38-0x41100e: FORWARD fill (only if count > 0).
                # Native pointers start at lc_4c_lo and ASCEND.
                # Per element j (k = lc_4c_lo + j, dest base = counter),
                # ONE write set:
                #   F32_01dc329c[counter+j+1]   = f32(F64_026a2698[k])
                #   F32_01dc329c[counter+j+102] = f32(F64_026a2698[k+1999])
                #   F32_004b39b0[counter+j]     = f32(F64_026a2698[k+3998])
                #   F32_01dc329c[counter+j+203] = f32(F64_00d6d1b8[k])
                #   F64_00d6a2d8[counter+j+1]   = F64_0264f980[k]
                fw_count = _i32(local_c - lc_4c_lo + 1)
                bVar7 = 0 < fw_count
                if bVar7:
                    for j in range(fw_count):
                        k = lc_4c_lo + j
                        F32_01dc329c.set(counter + j + 1,
                                         F64_026a2698.get(k))
                        F32_01dc329c.set(counter + j + 102,
                                         F64_026a2698.get(k + 1999))
                        F32_004b39b0[counter + j] = _f32(
                            F64_026a2698.get(k + 3998))
                        F32_01dc329c.set(counter + j + 203,
                                         F64_00d6d1b8.get(k))
                        F64_00d6a2d8.set(counter + j + 1,
                                         F64_0264f980.get(k))
                    counter = _i32(counter + fw_count)

                # 0x41100e-0x411017: element count to closure_element_count, then
                # float_array_work_transform(&counter, &local_5c, &local_64, &local_6c,
                #              &local_74, &local_7c, &local_84, &DAT_004b39b0)
                closure_element_count.set(counter)
                counter_cell = _I32(counter)
                c_5c = _F64(local_5c)
                c_64 = _F64(local_64)
                c_6c = _F64(local_6c)
                c_74 = _F64(local_74)
                c_7c = _F64(local_7c)
                c_84 = _F64(local_84)
                float_array_work_transform(counter_cell, c_5c, c_64, c_6c, c_74, c_7c,
                             c_84, F32_004b39b0)
                local_5c = c_5c.value
                local_64 = c_64.value
                local_6c = c_6c.value
                local_74 = c_74.value
                local_7c = c_7c.value
                local_84 = c_84.value

                # 0x411019-0x4110d7: midpoint adjust + min clamp.
                fVar3 = _DAT_00d8cbe0.value                  # FLD float
                fVar26 = float(_DAT_00d8cbe0.value)          # FLD float (f10)
                # if |F32_01dc329c[local_44] - F32_01dc32a0[local_44]| <
                #    _DAT_0047a838: subtract _DAT_0047a778 (all f32 loads,
                #    compare against the f64 constant in float10).
                if abs(F32_01dc329c.get(local_44) -
                       F32_01dc32a0.get(local_44)) < _DAT_0047a838.value:
                    F32_01dc329c.set(local_44,
                                     F32_01dc329c.get(local_44) -
                                     _f32(_DAT_0047a778.value))
                fVar27 = float(F32_01dc329c.get(local_44))   # FLD float
                if float(F32_01dc32a0.get(local_44)) < fVar27:
                    fVar27 = float(F32_01dc32a0.get(local_44))

                # 0x4110d7-0x4110ff: in_ST2 scale factor (f32 loads).
                in_ST2 = ((float(DAT_01dc3434.value) +
                           float(F32_01dc3430.get(closure_element_count.value))) *
                          float(_DAT_0047a52c.value))

                # 0x4110ff-0x411112: normalise the two rows.
                if 0 < closure_element_count.value:
                    for j in range(closure_element_count.value):
                        F32_01dc32a0.set(
                            j, _f32((float(F32_01dc32a0.get(j)) - fVar27) /
                                    fVar26))
                        F32_01dc32a0.set(
                            j + 0x65,
                            _f32((float(F32_01dc32a0.get(j + 0x65)) - in_ST2) /
                                 fVar26))

                # 0x411112-0x411196: per-element global stores.
                local_5c = float(_DAT_00d8cbe0.value)        # FLD/FSTP double
                operation_counter.set(_i32(operation_counter.value + 1))
                _DAT_00d8cbe0.set(DAT_0047a530.value)        # dword copy
                # DAT_01dc3994 = f32(fVar3 * f64 * f64) (0x411135-0x411146)
                DAT_01dc3994.set(_f32(fVar3 * _DAT_026734e8.value /
                                      _DAT_026c5d48.value))
                _DAT_01dc3988.set(_f32(F64_00d719a0.get(elem)))  # FLD/FSTP
                local_44 = 0
                # 0x411196-0x4111a4: fVar26 = viscous_closure_step(&local_44)
                local_44_cell = _I32(local_44)
                fVar26 = viscous_closure_step(local_44_cell)
                local_44 = local_44_cell.value
                # local_64 = (double)(f32 * f32) in float10 (0x4111a4-0x4111b4)
                local_64 = float(DAT_01dc3a4c.value) * float(
                    DAT_01dc3a4c.value)

                # 0x4111a9-0x41223f: fill F64_00d6a2e0[0..n-1] where
                # n = closure_element_count.
                # UNRESOLVED (assembly kept): the Ghidra pseudocode renders
                # no `else` for `_DAT_0047a690 <= local_64`, but the listing
                # has a third path at 0x111c8-0x111cc. Full decode of
                # 0x111a9-0x11247:
                #   if local_64 >= _DAT_0047a690 (or unordered):
                #       fVar26 = local_64*_DAT_0047a830*f32(F32_01dc35c8[j])
                #                + _DAT_0047a6a8
                #       if NaN(fVar26) or fVar26 > _DAT_0047a730:
                #           in_ST1 = _DAT_0047a6a8 -
                #             ((math_wait_stub_op24(_DAT_0047a828)-_DAT_0047a6a8)
                #              / _DAT_0047a820 / local_64)
                #       else:
                #           in_ST1 = _DAT_0047a7e0
                #   else:
                #       in_ST1 = _DAT_0047a6a8 -
                #         ((_DAT_0047a6a8 - f32(F32_01dc35c8[j]))
                #          / _DAT_0047a820 / local_64)
                #   F64_00d6a2e0[j] = x87_sqrt(in_ST1)
                if 0 < closure_element_count.value:
                    for j in range(closure_element_count.value):
                        _f35 = float(F32_01dc35c8.get(j))  # FLD float
                        if (not (local_64 < _DAT_0047a690.value)) or \
                           (local_64 != local_64):
                            fVar26 = (local_64 * _DAT_0047a830.value * _f35 +
                                      _DAT_0047a6a8.value)
                            if fVar26 != fVar26 or \
                               fVar26 > _DAT_0047a730.value:
                                _r = math_wait_stub_op24(_DAT_0047a828.value)
                                in_ST1 = (_DAT_0047a6a8.value -
                                          ((_r - _DAT_0047a6a8.value) /
                                           _DAT_0047a820.value / local_64))
                            else:
                                in_ST1 = _DAT_0047a7e0.value
                        else:
                            in_ST1 = (_DAT_0047a6a8.value -
                                      ((_DAT_0047a6a8.value - _f35) /
                                       _DAT_0047a820.value / local_64))
                        F64_00d6a2e0.set(j, x87_sqrt(in_ST1))

                # 0x412244-0x4122c3: scale by F32_00d6a044 and local_5c.
                closure_element_count.set(counter)
                if 0 < counter:
                    for j in range(counter):
                        F64_00d6a2e0.set(
                            j, float(F32_00d6a044.get(j)) *
                            F64_00d6a2e0.get(j) * local_5c)

                # --- 0x4122c3-0x41142d: build chord row F64_00d6a600 ----- #
                F64_00d6a600.set(0, _DAT_0047a730.value)
                iVar23 = _i32(counter + -1)
                if 0 < iVar23:
                    for j in range(iVar23):
                        # x87: FLD f32[..]; FSUB f32[..] in float10.
                        d1 = (float(F32_01dc32a0.get(j + 1)) -
                              float(F32_01dc32a0.get(j)))
                        d2 = (float(F32_01dc32a0.get(j + 0x66)) -
                              float(F32_01dc32a0.get(j + 0x65)))
                        # 0x4130b0-ish: CALL 0x44c058 with d1*d1+d2*d2 on ST0.
                        r = x87_sqrt(d1 * d1 + d2 * d2)
                        F64_00d6a600.set(j + 1,
                                         r * local_5c +
                                         F64_00d6a600.get(j))

                # --- 0x41142d-0x41149a: second-difference row -------------- #
                # UNRESOLVED: register-level x87 trace of 0x41143f-0x411499
                # could not be reconciled by hand with the Ghidra rendering;
                # the pseudocode expression is kept verbatim (the twin loop
                # 0x411ea0-0x411efb has the same shape).
                iVar23 = _i32(counter + -2)
                if 0 < iVar23:
                    for i in range(1, iVar23 + 1):
                        fVar26 = float(F64_00d6a600.get(i))
                        fVar27 = float(F64_00d6a600.get(i + 1))
                        in_ST2 = float(F64_00d6a600.get(i + 2))
                        in_ST4 = (((float(F64_00d6a600.get(i - 99)) -
                                    float(F64_00d6a600.get(i - 98))) *
                                   (fVar26 - fVar27)) /
                                  (fVar27 - in_ST2))
                        in_ST5 = fVar27 - in_ST2
                        in_ST3 = ((float(F64_00d6a600.get(i - 100)) -
                                   float(F64_00d6a600.get(i - 99))) * in_ST5)
                        in_ST1 = in_ST3 / (fVar26 - fVar27) + in_ST4
                        F64_00d6a600.set(i + 0x65,
                                         in_ST1 / (fVar26 - in_ST2))

                # --- 0x41149a-0x4117a2: scatter into F64_02643e18 --------- #
                DAT_00d6a920.value = DAT_00d6a928.value      # FLD/FSTP
                F64_00d6a918.set(counter, F64_00d6a910.get(counter))
                iVar23 = 0                     # EDI running factor index
                # backward half (only if local_8c == 0): bound = backward
                # count, k = lc_4c_hi - j, factor index 1+j, NO negation.
                if local_8c == 0:
                    for j in range(local_88):
                        k = lc_4c_hi - j
                        fac = F64_00d6a918.get(1 + j)
                        F64_02643e18.set(k, fac * F64_026ae200.get(k))
                        F64_02643e18.set(k + 1999,
                                         fac * F64_026ae200.get(k + 1999))
                        F64_02643e18.set(k + 3998,
                                         fac * F64_026ae200.get(k + 3998))
                    iVar23 = local_88
                # forward half (only if bVar7): factor index iVar23+1+j,
                # negated products, k = lc_4c_lo + j.
                if bVar7:
                    for j in range(fw_count):
                        k = lc_4c_lo + j
                        fac = -F64_00d6a918.get(iVar23 + 1 + j)
                        F64_02643e18.set(k, fac * F64_026ae200.get(k))
                        F64_02643e18.set(k + 1999,
                                         fac * F64_026ae200.get(k + 1999))
                        F64_02643e18.set(k + 3998,
                                         fac * F64_026ae200.get(k + 3998))

                # --- 0x41171b-0x41179d: per-element result accumulation --- #
                # fVar3 = f32( f32(DAT_01dc3990) * f64(*ptr) / f64 ) with
                # f64 multiplicand (0x41171b-0x411732).
                fVar3 = _f32(float(DAT_01dc3990.value) *
                             F64_00d71f60.get(elem) / _DAT_026c5d40.value)
                F64_00d71f60.set(elem + 0x118, float(fVar3))
                _DAT_00d730e0.value += float(fVar3)
                # in_ST0 = f32(_DAT_00d8cbe8) * f64(*ptr) / f64 (0x41173e).
                in_ST0 = (float(_DAT_00d8cbe8.value) *
                          F64_00d71f60.get(elem) / _DAT_026c5d40.value)
                F64_00d71f60.set(elem + 0x231, in_ST0)
                _DAT_00d739a8.value += in_ST0
            # 0x41179d-0x4117a2: loop tail (local_14++, pointers advanced).
            local_14 = _i32(local_14 + 1)


    # --- 0x4117a2-0x411932: phase 1b — matched-segment search ------------- #
    # Runs only when phase_selector == 0.
    if phase_selector.value == 0:
        DAT_004b39ac.set(0)
        iVar23 = 1                             # 1-based segment number (ECX)
        if 0 < DAT_026c58e8.value:
            for j in range(DAT_026c58e8.value):
                # piVar21 = &I32_026c5b4c[j]; flag = I32_00d69c00[j]
                if I32_00d69c00.get(j) == 1:
                    if DAT_004b39ac.value == 0:
                        # 0x411813-0x41184b: first match — seed the triple.
                        DAT_004b39ac.set(1)
                        DAT_004b39a8.set(I32_024e2e00.get(I32_026c5b4c.get(j)))
                        I32_00d699a0.set(0, iVar23)          # DAT_00d699a0
                        _DAT_004b39a0.value = F64_0267b5e8.get(
                            I32_026c5b4c.get(j - 0x72))
                        _DAT_004b3998.value = F64_0268afc8.get(
                            I32_026c5b4c.get(j - 0x72))
                        _DAT_004b3990.value = F64_0269a9a8.get(
                            I32_026c5b4c.get(j - 0x72))
                    else:
                        # 0x41184b-0x4118d8: subsequent match — tolerance
                        # test on all three coordinates.
                        iVar19 = _i32(I32_024e2e00.get(I32_026c5b4c.get(j)) +
                                      I32_026c5b4c.get(j - 0x98))
                        in_ST0 = float(F64_026738f0.get(iVar19))
                        in_ST1 = float(F64_026832d0.get(iVar19))
                        if (abs(_DAT_004b3990.value -
                                F64_02692cb0.get(iVar19)) < _DAT_0047a818.value
                            and abs(float(_DAT_004b39a0.value) - in_ST0) <
                                _DAT_0047a818.value
                            and abs(float(_DAT_004b3998.value) - in_ST1) <
                                _DAT_0047a818.value):
                            iVar19 = I32_026c5b4c.get(j - 0x72)
                            DAT_004b39ac.set(_i32(DAT_004b39ac.value + 1))
                            _DAT_004b39a0.value = F64_0267b5e8.get(iVar19)
                            I32_00d699a0.set(DAT_004b39ac.value - 1, iVar23)
                            _DAT_004b3998.value = F64_0268afc8.get(iVar19)
                            _DAT_004b3990.value = F64_0269a9a8.get(iVar19)
                iVar23 = _i32(iVar23 + 1)

    # --- 0x411932-0x4120b6: phase 2 — per-column matched processing ------- #
    if DAT_004b39ac.value != 0:
        local_c = DAT_004b39a8.value           # per-column element count
        local_10 = DAT_004b39a8.value          # column loop counter
        local_14 = 1                           # 1-based column number
        if 0 < DAT_004b39a8.value:
            for col in range(local_10):
                # 0x411981-0x411a0f: build the column index list.
                # I32_00d69a14[local_1c+1+j] = iVar22 + j*local_c
                # (native writes start at [base+4], i.e. index 1).
                local_1c = 0
                if 0 < DAT_004b39ac.value:
                    for e in range(DAT_004b39ac.value):
                        iVar8 = I32_00d699a0.get(e)
                        iVar22 = _i32(local_14 +
                                      I32_026c58e8.get(iVar8) - 1)
                        iVar19 = group_size_table.get(0)
                        if iVar8 < DAT_026c58e8.value:
                            iVar19 = _i32(I32_026c5b4c.get(iVar8) - 1)
                        iVar8 = _i32(iVar19 - I32_026c5b48.get(iVar8) + 1)
                        if 0 < iVar8:
                            for j in range(iVar8):
                                I32_00d69a14.set(local_1c + 1 + j,
                                                 _i32(iVar22 + j * local_c))
                            local_1c = _i32(local_1c + iVar8)

                # 0x411a21-0x411a8e: reference coordinates and distance.
                idx = I32_00d69a14.get(1)      # DAT_00d69a18
                closure_element_count.set(local_1c)
                iVar23 = I32_00d69a14.get(local_1c)   # last built index
                local_24 = F64_026738f8.get(idx)      # dword pair load
                local_2c = F64_026832d8.get(idx)      # dword pair load
                local_34 = F64_02692cb8.get(idx)      # CONCAT44(uStack_30,
                                                      #  local_34) as f64
                fVar26 = float(F64_0269a9a8.get(iVar23))      # FLD (f10)
                local_3c = F64_0267b5e8.get(iVar23) - local_24
                local_4c = F64_0268afc8.get(iVar23) - local_2c
                local_54 = fVar26 - float(local_34)
                # UNRESOLVED (assembly kept): Ghidra renders only two square
                # terms here; the listing at 0x11a47-0x11a5b accumulates
                # THREE (l4c^2 + l3c^2, then + l54^2). Assembly version used.
                _norm = (local_4c * local_4c + local_3c * local_3c +
                         local_54 * local_54)
                fVar27 = x87_sqrt(_norm)   # CALL 0x44c058
                local_40 = _f32(fVar27)        # FSTP float
                bVar7 = local_1c < 1
                F64_00d72500.set(col, _DAT_0047a730.value)  # *local_18

                # 0x411a9e-0x411c4d: per-element fill of F32_01dc32a0 /
                # F64_00d6a2e0 / F64_00d72500 (skipped when local_1c < 1).
                if not bVar7:
                    for j in range(local_1c):
                        iVar23 = I32_00d69a14.get(1 + j)
                        f32_a2698 = _f32(F64_026a2698.get(iVar23))
                        # *local_18 += F64_026b9d68[iVar23]
                        F64_00d72500.set(col, F64_00d72500.get(col) +
                                         F64_026b9d68.get(iVar23))
                        F64_00d6a2e0.set(j, F64_0264f980.get(iVar23))
                        F32_01dc32a0.set(j + 0xca,
                                         _f32(F64_00d6d1b8.get(iVar23)))
                        local_6c = F64_026a2698.get(iVar23) - local_24
                        local_74 = F64_026a6510.get(iVar23) - local_2c
                        local_7c = F64_026aa388.get(iVar23) - local_34
                        # UNRESOLVED (assembly kept): same three-square
                        # discrepancy as above; listing 0x11b43-0x11b55
                        # accumulates l74^2 + l6c^2 + l7c^2.
                        _n2 = (local_74 * local_74 + local_6c * local_6c +
                               local_7c * local_7c)
                        local_84 = x87_sqrt(_n2)   # FST double
                        # 0x11bd0: branch taken when local_84 >= _DAT_0047a810
                        # or unordered (FST; FCOMP; AND AH,0x5; JP decode).
                        if (not (local_84 < _DAT_0047a810.value)) or \
                           (local_84 != local_84):
                            _t = ((local_54 * local_7c +
                                   local_3c * local_6c +
                                   local_4c * local_74) / local_40) / local_84
                            fVar27 = x87_sqrt(_t)
                            F32_01dc32a0.set(
                                j + 0x65, _f32(fVar27 * local_84))
                        else:
                            F32_01dc32a0.set(j + 0x65, DAT_0047a538.value)
                        # fVar3 = f32( (f32_a2698 - local_24) / local_40 )
                        # (FLD float; FSUB double; FDIV float; FSTP float).
                        fVar3 = _f32((f32_a2698 - local_24) / local_40)
                        F32_01dc32a0.set(j, fVar3)
                        F32_01dc32a0.set(
                            j + 0x65, _f32(F32_01dc32a0.get(j + 0x65) /
                                           local_40))

                # 0x411c4d-0x411c8c: per-column global stores.
                local_24d = float(local_40)    # local_24 = (double)local_40
                operation_counter.set(_i32(operation_counter.value + 1))
                local_44 = 1
                _DAT_00d8cbe0.set(DAT_0047a530.value)      # dword copy
                _DAT_01dc3988.set(DAT_0047a538.value)      # dword copy
                DAT_01dc3994.set(_f32(local_40 * _DAT_026734e8.value /
                                      _DAT_026c5d48.value))
                local_44_cell = _I32(local_44)
                viscous_closure_step(local_44_cell)    # return value unused
                local_44 = local_44_cell.value
                closure_element_count.set(local_1c)

                # 0x411cc2-0x411d35: scale by F32_00d6a044 and local_24d
                # (gate: local_5c._4_4_ == 0, i.e. NOT bVar7).
                if not bVar7:
                    for j in range(local_1c):
                        F64_00d6a2e0.set(
                            j, float(F32_00d6a044.get(j)) *
                            F64_00d6a2e0.get(j) * local_24d)

                # --- 0x411d35-0x411e8e: chord row F64_00d6a600 ----------- #
                F64_00d6a600.set(0, _DAT_0047a730.value)
                iVar23 = _i32(local_1c + -1)
                if 0 < iVar23:
                    for j in range(iVar23):
                        d1 = (float(F32_01dc32a0.get(j + 1)) -
                              float(F32_01dc32a0.get(j)))
                        d2 = (float(F32_01dc32a0.get(j + 0x66)) -
                              float(F32_01dc32a0.get(j + 0x65)))
                        r = x87_sqrt(d1 * d1 + d2 * d2)
                        F64_00d6a600.set(j + 1,
                                         r * local_24d +
                                         F64_00d6a600.get(j))

                # --- 0x411e8e-0x411efb: second-difference row ------------ #
                # Same UNRESOLVED x87-trace note as phase 1 (0x411ea0 twin of
                # 0x41143f); pseudocode expression kept verbatim.
                iVar23 = _i32(local_1c + -2)
                if 0 < iVar23:
                    for i in range(1, iVar23 + 1):
                        fVar26 = float(F64_00d6a600.get(i))
                        fVar27 = float(F64_00d6a600.get(i + 1))
                        in_ST2 = float(F64_00d6a600.get(i + 2))
                        in_ST4 = (((float(F64_00d6a600.get(i - 99)) -
                                    float(F64_00d6a600.get(i - 98))) *
                                   (fVar26 - fVar27)) /
                                  (fVar27 - in_ST2))
                        in_ST5 = fVar27 - in_ST2
                        in_ST3 = ((float(F64_00d6a600.get(i - 100)) -
                                   float(F64_00d6a600.get(i - 99))) * in_ST5)
                        in_ST1 = in_ST3 / (fVar26 - fVar27) + in_ST4
                        F64_00d6a600.set(i + 0x65,
                                         in_ST1 / (fVar26 - in_ST2))

                # --- 0x411efb-0x41206d: scatter via the index list -------- #
                DAT_00d6a920.value = DAT_00d6a928.value    # FLD/FSTP
                F64_00d6a918.set(local_1c, F64_00d6a910.get(local_1c))
                if 0 < local_1c:
                    for j in range(local_1c):
                        iVar23 = I32_00d69a14.get(1 + j)
                        factor = F64_00d6a918.get(local_1c - j)
                        F64_02643e18.set(iVar23,
                                         factor * F64_026ae200.get(iVar23))
                        F64_02647c90.set(iVar23,
                                         factor * F64_026b2078.get(iVar23))
                        F64_0264bb08.set(iVar23,
                                         factor * F64_026b5ef0.get(iVar23))

                # --- 0x41206d-0x4120b6: column result accumulation -------- #
                # in_ST0 = f32(DAT_01dc3990) * f64(col result) / f64.
                in_ST0 = (float(DAT_01dc3990.value) *
                          F64_00d72500.get(col) / _DAT_026c5d40.value)
                F64_00d72500.set(col + 0x118, in_ST0)
                _DAT_00d730e0.value += in_ST0
                local_14 = _i32(local_14 + 1)

    # --- 0x4120b6-0x41213f: final blend of the 3-row block ----------------- #
    _DAT_02618ee0.value = _DAT_0047a6a8.value
    if 0 < panel_count.value:
        for j in range(panel_count.value):
            F64_02643e20.set(
                j, F64_02609500.get(j) * _DAT_0047a730.value +
                F64_02643e20.get(j) * _DAT_0047a6a8.value)
            F64_02643e20.set(
                j + 1999, F64_02609500.get(j + 1999) * _DAT_0047a730.value +
                F64_02643e20.get(j + 1999) * _DAT_0047a6a8.value)
            # x87: third row computed as f10(a)*C + f10(b)*C with the
            # products in 80-bit before the add (0x412102-0x41212b).
            in_ST0 = float(F64_02643e20.get(j + 3998)) * _DAT_0047a6a8.value
            F64_02643e20.set(
                j + 3998,
                float(F64_02609500.get(j + 3998)) * _DAT_0047a730.value +
                in_ST0)
    # 0x41213f-0x412152: FFREEs; POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP;
    # RET 0x4.
    return

# Native-name alias (registry keeps FUN_0041062a canonical for address lookups).
FUN_0041062a = build_viscous_profile_factors
