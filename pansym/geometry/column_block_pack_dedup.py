"""column_block_pack_dedup (FUN_00444ae2) — column-block pack with
point dedup: translates a group point into the diagonal block, scans
prior points for an epsilon match, and copies the matched column block.

Native: 0x444ae2 .. 0x444ead (range header in export is inconsistent —
the body is ~971 instructions), 22 basic blocks (Ghidra 12.2).
Native signature: void FUN_00444ae2(double *param_1, double *param_2,
double *param_3, int *param_4, int *param_5, int *param_6)
[stdcall, 6 args — caller does NOT clean the stack].
Callers: 0x427bc1, 0x404db8 (polished: free_wake_nonlinear_driver,
passes _Ptr-wrapped _Ref slots).  Callees: formatted_write (FUN_00444f80,
this batch), write_record_value (FUN_004455e0, this batch).

Translation notes (facts preserved from the literal translation):
- Argument slots are caller-owned l-values; callers hand them in as
  _Ptr wrappers around .value-bearing refs (or plain lists), so every
  param read goes through `_slot`.  Native writes flow only into the
  module-global arrays below, never back through the params (local_44
  is a private copy of *param_4).
- Accumulate loop (param_4[0] != 0): dst G259A670 element iVar3, fields
  {0,10000,20000,-29999,-19999,-9999}; src G65C9B8 element group with
  0xb4 (180) row stride, fields {0, 2700, 5400}.  Iterates
  count = T24E41B0[group] - 1 times, then G26090FC[scan_len] = count.
  The translated point (*param_1..*param_3) is banked first into the
  G255FCF0/G2573570/G2586DF0 element iVar3 = *param_6.
- Epsilon scan: three ABS(diff) <= C_47AB28 gates (0x47ab28 UNRESOLVED
  runtime double).  Native gates: FCOMP/FNSTSW/AND AH,0x41 + JZ (first
  two) / JNZ (third); body iff ABS <= eps ordered, NaN treated as match
  by the native (Ghidra-form differs on NaN, documented edge — Python's
  NaN-false comparison does NOT match the native on NaN inputs).
- Match copy: dst G255FCE8 element (*param_6 + prior_count - 1) + k with
  fields {0,10001,20001,30001,40001,50001} <- src G255FCF0 element
  T2608540[match] + k with fields {0,10000,...,50000}, k over
  T2608928[match] - T2608540[match] + 1.  G255FCE8 = 0x255fce8 =
  G255FCF0 element -1 (view class below).
- Scan exhaustion reports through the Fortran runtime
  (formatted_write unit 0x42 + write_record_value) and continues with
  local_44[0] = scan_len, i.e. match against the last point.
- DAT_00675538 receives prior_count (the matched point's column count).
- float10 modelled as binary64.  0x255fcf0-family holds raw qwords
  (written from *param_1..*param_3); modelled as doubles.


Moved from the flat ``port_sync/FUN_00444ae2.py`` to
``pansym/geometry/column_block_pack_dedup.py`` (deep-refactor step 29b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00444ae2.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.runtime.forrtl.formatted_write import formatted_write  # native 0x444f80 (this batch)
from pansym.runtime.forrtl.write_record_value import write_record_value  # native 0x4455e0 (this batch)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _slot(p):
    """Dereference a caller argument slot.

    Accepts the _Ptr wrapper used by the 0x404db8 caller (`.slot`),
    a `.value`-bearing ref, a 1-element list/tuple cell, or a raw value.
    """
    p = getattr(p, "slot", p)
    if hasattr(p, "value"):
        return p.value
    if isinstance(p, (list, tuple)):
        return p[0]
    return p


C_47AB28 = 1e-06              # double @ 0x47ab28 (image bytes
                              # 8dedb5a0f7c6b03e = 1e-06, read via
                              # pe_image.read_va; read-only .rdata in
                              # native — both scan gates at 0x444c22 /
                              # 0x444c42 / 0x444c62 FCOMP this cell)

# Opaque .rdata markers passed verbatim to the Fortran-I/O error path.
S_0047AB20 = None            # @ 0x47ab20 (native string address)
S_0047AB18 = None            # @ 0x47ab18 (native string address)
S_004838F4 = None            # @ 0x4838f4 (native string address)


class _F64Arr:
    """Sparse float64 cell block; missing elements read as 0.0
    (zero-initialized .data storage)."""

    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        self.cells[idx] = float(v)


class _IArr:
    """Sparse int32 cell block; missing elements read as 0."""

    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0)

    def __setitem__(self, idx, v):
        self.cells[idx] = _i32(v)


G255FCF0 = _SF64Arr(0x255FCF0)   # @ 0x255fcf0  point scratch (6 rows of 10000) (arena-backed: shared native array)
G2573570 = _SF64Arr(0x2573570)   # @ 0x2573570  point scratch, y row (arena-backed: shared native array)
G2586DF0 = _SF64Arr(0x2586DF0)   # @ 0x2586df0  point scratch, z row (arena-backed: shared native array)
G259A670 = _SF64Arr(0x259A670)   # @ 0x259a670  diagonal block destination (arena-backed: shared native array)
G65C9B8 = _SF64Arr(0x65C9B8)     # @ 0x65c9b8  per-group translation rows (arena-backed: shared native array)
T24E41B0 = _SI32Arr(0x24E41B0)     # @ 0x24e41b0  per-group counts (+1) (arena-backed: shared native array)
G26090FC = _SI32Arr(0x26090FC)     # @ 0x26090fc  per-scan-length prior counts (arena-backed: shared native array)
G2608544 = _SI32Arr(0x2608544)     # @ 0x2608544  scan point index table (arena-backed: shared native array)
T2608540 = _SI32Arr(0x2608540)     # @ 0x2608540  match column start table (arena-backed: shared native array)
T2608928 = _SI32Arr(0x2608928)     # @ 0x2608928  match column end table (arena-backed: shared native array)
DAT_00675538 = _SI32Arr(0x675538)  # @ 0x675538  count out-cell (arena-backed:
                                   # native 0x444e9e is MOV dword ptr
                                   # [0x675538], ECX; FUN_00427bc1 reads the
                                   # same dword as record_increment)


def column_block_pack_dedup(param_1, param_2, param_3, param_4, param_5,
                            param_6) -> None:
    """Mirror of 0x444ae2..0x444eac (stdcall, 6 args; callee cleans).

    param_1/2/3: point coordinate slots (x, y, z), read only.
    param_4:     group index slot; 0 skips the accumulate phase.
    param_5:     scan-length slot (count of prior points).
    param_6:     output column base slot.
    """
    group = _slot(param_4)
    scan_len = _slot(param_5)
    if group != 0:
        out_col = _slot(param_6)
        G255FCF0[out_col] = _slot(param_1)
        G2573570[out_col] = _slot(param_2)
        count = T24E41B0[group] - 1
        G2586DF0[out_col] = _slot(param_3)
        if 0 < count:
            src = group                    # elem cursor into G65C9B8
            dst = out_col                  # elem cursor into G259A670
            for _ in range(count):
                in_ST0 = G255FCF0[out_col] + G65C9B8[src]
                G259A670[dst] = in_ST0
                in_ST1 = G2573570[out_col] + G65C9B8[src + 2700]
                G259A670[dst + 10000] = in_ST1
                in_ST2 = G2586DF0[out_col] + G65C9B8[src + 5400]
                G259A670[dst + 20000] = in_ST2
                G259A670[dst - 29999] = in_ST0
                G259A670[dst - 19999] = in_ST1
                G259A670[dst - 9999] = in_ST2
                src = src + 0xb4
                dst = dst + 1
        G26090FC[scan_len] = count
    iVar3 = 1
    prior_count = G26090FC[scan_len]
    match = 0
    matched = False
    if 0 < scan_len:
        piVar8 = 1                       # cursor into G2608544
        probe = _slot(param_6) + prior_count
        in_ST0 = G255FCF0[probe]
        iVar4 = scan_len
        while True:
            if abs(G255FCF0[G2608544[piVar8]] - in_ST0) <= C_47AB28                     and abs(G2573570[G2608544[piVar8]] - G2573570[probe]) <= C_47AB28                     and abs(G2586DF0[G2608544[piVar8]] - G2586DF0[probe]) <= C_47AB28:
                match = iVar3
                matched = True           # goto LAB_00444cd8
                break
            iVar3 = iVar3 + 1
            piVar8 = piVar8 + 1
            iVar4 = iVar4 - 1
            if iVar4 <= 0:
                break
    if not matched:
        # scan exhausted: report path (0x444c7f), then falls through
        local_38 = [0]
        formatted_write(local_38, 0x42, 0x784FF00, S_0047AB20, [group],
                        S_004838F4, 0)
        group = scan_len
        write_record_value(local_38, S_0047AB18, [group])
    # LAB_00444cd8
    n_cols = (T2608928[match] - T2608540[match]) + 1
    if 0 < n_cols:
        src = T2608540[match]            # elem cursor into G255FCF0
        dst = _slot(param_6) + prior_count - 1   # elem cursor into G255FCE8
        for k in range(n_cols):
            G255FCE8[dst + k + 1] = G255FCF0[src + k]
            G255FCE8[dst + k + 10001] = G255FCF0[src + k + 10000]
            G255FCE8[dst + k + 20001] = G255FCF0[src + k + 20000]
            G255FCE8[dst + k + 30001] = G255FCF0[src + k + 30000]
            G255FCE8[dst + k + 40001] = G255FCF0[src + k + 40000]
            G255FCE8[dst + k + 50001] = G255FCF0[src + k + 50000]
    DAT_00675538[0] = prior_count
    return


class _G255FCE8View:
    """G255FCE8 = 0x255fce8 = G255FCF0 element -1 (alias view)."""

    def __getitem__(self, idx):
        return G255FCF0[idx - 1]

    def __setitem__(self, idx, v):
        G255FCF0[idx - 1] = v


G255FCE8 = _G255FCE8View()


# Backward-compatible native alias (FUN_00404db8 imports FUN_00444ae2).
FUN_00444ae2 = column_block_pack_dedup
