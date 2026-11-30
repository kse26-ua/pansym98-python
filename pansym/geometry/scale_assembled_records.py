"""scale_assembled_records (FUN_00433c84) — readable translation of
Pansym98.exe code at 0x433c84.

Native address range: 0x433c84 .. 0x433e96 (exclusive end), 530 addresses,
14 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00433c84(int *param_1)  [cdecl, RET 0x4]
Callers:           0x42f99e, 0x42b357, 0x432360.
Callees:           read_list_item (0x449050, forrtl READ entry, pending —
                   this stream idx 125); read_list_value (0x4495b0,
                   pending — this stream idx 126).
Constants:         double@0x47ab10 = 1e-5 (clamp threshold),
                   double@0x47ab40 = 1.0 (clamp replacement).
Globals:           double@0x602800 (x scale), double@0x6027f8 (y scale),
                   double@0x6027f0 (z scale); record array at 0x24ea9e0
                   (12 scaled fields per record).

Translation notes (carried from the raw):
- The three clamps (native 0x433d3e/0x433d62/0x433d86: FCOMP 1e-5,
  AND AH,0x5, JP skip) replace the global with 1.0 iff the global is
  < 1e-5 (or unordered) — Ghidra's `<` rendering is the established
  encoding of this idiom (verified pattern, see FUN_00427bc1 notes).
- The scale loop multiplies 12 fields of each record at 0x24ea9e0 by the
  three globals; field element offsets verified against the listing
  (the native advances EDX by 8 mid-iteration, so the printed
  displacements 0x12b8/... are +8 relative to the record base:
  0x12c0/8 = 600, 0x2580/8 = 0x4b0, ... all match Ghidra's pdVar2[...]
  indices).
- The record array is looked up through the LEGACY module attribute
  F24EA9E0 at call time: FUN_0042b357 / FUN_0042f99e inject the shared
  array via `module.F24EA9E0 = assembled_records` before calling.
- All arithmetic is x87 80-bit FMUL natively; modelled in binary64
  (single rounding at each store — the established float10 convention).
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_00433c84.py`` to
``pansym/geometry/scale_assembled_records.py`` (deep-refactor step 21,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00433c84.py``
is now a module-alias transition shim resolving to this
module object."""
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

try:
    from pansym.runtime.forrtl.open_unit_setup import FUN_00449050  # native 0x449050 (pending, this slice)
except ImportError:
    def FUN_00449050(*args):
        raise NotImplementedError(
            "FUN_00449050 (0x449050) is a pending export")
try:
    from pansym.runtime.forrtl.sequential_transfer_machine import FUN_004495b0  # native 0x4495b0 (pending, this slice)
except ImportError:
    def FUN_004495b0(*args):
        raise NotImplementedError(
            "FUN_004495b0 (0x4495b0) is a pending export")

# Env-gated binary64 capture of the record-scale stage (cycle 17
# investigation). Native-validated: FUN_00433c84 is NEVER called for
# example_naca0015_m0p35_a5p0 (cdb session 2026-11-26, zero hits with
# software bps armed from exe entry). Inert unless set.
from pansym import trace as _trace
import json as _json
import struct as _struct

_TRACE_SCALE = _trace.path("PANSYM_TRACE_SCALE")


def _bitss(x):
    return _struct.unpack("<Q", _struct.pack("<d", float(x)))[0]


_SCALE_INV = [0]


def _ts(ev, **kw):
    if _TRACE_SCALE:
        print(_json.dumps({"ev": ev, "inv": _SCALE_INV[0], **kw}), flush=True)


class _F64:
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        self.cells[idx] = float(v)


C_CLAMP_EPSILON = 1e-5    # double at 0x47ab10
C_CLAMP_ONE = 1.0         # double at 0x47ab40

record_scale_x = _SF64(0x602800)   # @ 0x602800 (x scale) (arena-backed: shared native cell)
record_scale_y = _SF64(0x6027F8)   # @ 0x6027f8 (y scale) (arena-backed: shared native cell)
record_scale_z = _SF64(0x6027F0)   # @ 0x6027f0 (z scale) (arena-backed: shared native cell)

assembled_records = _SF64Arr(0x24EA9E0)   # @ 0x24ea9e0 (record base) (arena-backed: shared native array)

# LEGACY attribute name, kept deliberately: FUN_0042b357 / FUN_0042f99e
# inject the shared record array via `module.F24EA9E0 = <array>` before
# calling scale_assembled_records; the function reads this global by name
# so the injection is picked up.
F24EA9E0 = assembled_records

# Format-descriptor globals: address-only opaque cells (raw addresses are
# passed straight to the forrtl READ runtime, as in FUN_00432360).
#   0x47ab60 / 0x47abf8 / 0x47abf0: format descriptors
#   0x483144 / 0x483130: iolist records


def scale_assembled_records(record_count: list) -> None:
    """Scale the 12 geometry fields of every assembled record by the
    x/y/z scale globals (native 0x433c84..0x433e96)."""
    # 0x433c97-0x433cb9: read_list_item(local_24, 0x21, 0x784ff00,
    #                                 &fmt_47ab60, 0, &iolist_483144)
    local_24 = [0]
    FUN_00449050(local_24, 0x21, 0x784FF00, 0x47AB60, 0, 0x483144)
    # 0x433cbb-0x433ce1: read_list_item(local_24, 0x21, 0x784ff00,
    #                                 &fmt_47abf8, local_2c, &iolist_483130)
    local_2c = [0x602800]
    local_24[0] = 0
    FUN_00449050(local_24, 0x21, 0x784FF00, 0x47ABF8, local_2c,
                 0x483130)
    # 0x433ce4-0x433cf3 / 0x433cfc-0x433d0b: two read_list_value reads.
    local_2c[0] = 0x6027F8
    FUN_004495b0(local_24, 0x47ABF8, local_2c)
    local_2c[0] = 0x6027F0
    FUN_004495b0(local_24, 0x47ABF0, local_2c)
    # 0x433d3e-0x433d99: clamp each scale to >= 1.0 (replace iff < 1e-5).
    if record_scale_x.value < C_CLAMP_EPSILON:
        record_scale_x.value = C_CLAMP_ONE
    if record_scale_y.value < C_CLAMP_EPSILON:
        record_scale_y.value = C_CLAMP_ONE
    if record_scale_z.value < C_CLAMP_EPSILON:
        record_scale_z.value = C_CLAMP_ONE
    # 0x433da0-0x433e90: scale the 12 fields of each record.
    _SCALE_INV[0] += 1
    _ts("entry", n=record_count[0],
        sx=_bitss(record_scale_x.value), sy=_bitss(record_scale_y.value),
        sz=_bitss(record_scale_z.value))
    records = F24EA9E0       # legacy global; callers may inject a replacement
    remaining = record_count[0]
    if 0 < remaining:
        element = 0          # element index into the record array
        while True:  # do { ... } while (0 < remaining)
            remaining = remaining + -1
            scale_x = record_scale_x.value     # 80-bit FMUL in native
            scale_y = record_scale_y.value
            scale_z = record_scale_z.value
            pre3000 = records[element + 3000]
            records[element] = scale_x * records[element]
            records[element + 600] = scale_x * records[element + 600]
            records[element + 0x4b0] = scale_x * records[element + 0x4b0]
            records[element + 0x708] = scale_x * records[element + 0x708]
            records[element + 0x960] = scale_y * records[element + 0x960]
            records[element + 3000] = scale_y * records[element + 3000]
            records[element + 0xe10] = scale_y * records[element + 0xe10]
            records[element + 0x1068] = scale_y * records[element + 0x1068]
            records[element + 0x12c0] = scale_z * records[element + 0x12c0]
            records[element + 0x1518] = scale_z * records[element + 0x1518]
            records[element + 6000] = scale_z * records[element + 6000]
            records[element + 0x19c8] = scale_z * records[element + 0x19c8]
            _ts("ymul1", element=element, pre=_bitss(pre3000),
                post=_bitss(records[element + 3000]))
            element = element + 1
            if not (0 < remaining):
                break
    return


FUN_00433c84 = scale_assembled_records  # legacy alias used by FUN_0042b357,
                                          # FUN_0042f99e and FUN_00432360
