"""record_descent_link_report (FUN_00426c35) — readable translation of
Pansym98.exe code at 0x426c35.

Native address range: 0x426c35 .. 0x42706b (exclusive end), 1078 addresses,
37 basic blocks (Ghidra 12.2).
Native signature:  void FUN_00426c35()  [cdecl]
Callers:           0x4018c8.
Callees:           formatted_write (0x444f80, forrtl WRITE entry, pending
                   export); write_record_value (0x4455e0, forrtl format
                   engine, pending export); write_unit_string (0x44c790,
                   forrtl READ entry, pending export — other stream);
                   write_unit_int (0x44cde0, forrtl reader helper, pending
                   export — other stream).
Constants:         double@0x47a8d0 = 0.009999999776482582 (0.01f upcast),
                   token (0x11, 0x47a8f8) (Ghidra renders it as the tiny
                   double 2.6322661772304834e-307; bit pattern verified).
Semantics:         descent-link report over the packed record array at
                   0x255fcf8 (wake_link_records; parallel component rows at
                   +10000/+20000 elements): first scan counts the
                   non-descents (BASE[k-1] <= BASE[k] ordered) into
                   non_descent_count; pair reports per record; then a
                   descent-link report naming the five link fields of each
                   strict-descent record (indices 3,5,7,...); trailing
                   count write of the link total.
Globals:           link_record_count @ 0x26090fc (count);
                   flow_alpha_rad @ 0x2673540 (reported angle);
                   wake_link_records @ 0x255fcf8 with parallel rows at
                   +0x13880 bytes ([10000]) and +0x27100 bytes ([20000]);
                   the first scan walks BASE[1..] via the 0x255fd00 alias.
Translation notes (preserved verbatim from the raw translation):
- Branch polarities verified: first scan (AND AH,0x41; JNP at 0x426c66:
  keep-count iff dVar1 <= dVar2 or unordered -> Ghidra's
  `x < y == (x == y)` rendering is exact); second scan (AND AH,0x41; JP at
  0x26f62: report body iff dVar1 <= dVar2 ordered, skipped on greater or
  NaN -> Ghidra's `(!NAN) && (x < y != (x == y))` is exact).
- iVar3 walks 3, 5, 7, ... (ADD EBX,0x2 per record) and names the five
  reported link fields.
- The local_34 value/token cell: low-dword writes keep the stale high
  dword (0x47a8f8 after the header token); modelled as a _Pair8.
- UNRESOLVED: none.


Moved from the flat ``port_sync/FUN_00426c35.py`` to
``pansym/report/record_descent_link_report.py`` (deep-refactor step 29,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00426c35.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

import struct
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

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
    from pansym.runtime.forrtl.wseq_lis_acquire import FUN_0044c790  # native 0x44c790 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0044c790(*args):
        raise NotImplementedError("FUN_0044c790 (0x44c790) is a pending export")
try:
    from pansym.runtime.forrtl.wseq_lis_write_engine import FUN_0044cde0  # native 0x44cde0 (pending export)
except ImportError:  # pending export; real module shadows this once polished
    def FUN_0044cde0(*args):
        raise NotImplementedError("FUN_0044cde0 (0x44cde0) is a pending export")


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
    """One 8-byte cell viewed as two dwords (lo, hi)."""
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


C_001 = 0.009999999776482582    # double at 0x47a8d0

# ------------------------------------------------------------- scalar globals
link_record_count = _SI32(0x26090FC)    # @ 0x26090fc (record count) (arena-backed: shared native cell)
flow_alpha_rad = _SF64(0x2673540)       # @ 0x2673540 (reported angle; registry) (arena-backed: shared native cell)

# Packed record array: [k], [k+10000], [k+20000] component rows.
wake_link_records = _SF64Arr(0x255FCF8)  # @ 0x255fcf8 (BASE; the (arena-backed: shared native array)
                                                  # 0x255fd00 alias is
                                                  # element 1)

# Format-descriptor / string globals: address-only opaque cells.
DAT_0047a90c = object()   # @ 0x47a90c
DAT_0047a8f0 = object()   # @ 0x47a8f0
DAT_0047a8e8 = object()   # @ 0x47a8e8
DAT_0047a8e0 = object()   # @ 0x47a8e0
DAT_0047a8d8 = object()   # @ 0x47a8d8
DAT_0048277c = object()   # @ 0x48277c
DAT_00482794 = object()   # @ 0x482794
DAT_004827b0 = object()   # @ 0x4827b0
DAT_004827cc = object()   # @ 0x4827cc
DAT_004827e4 = object()   # @ 0x4827e4


def record_descent_link_report() -> None:
    """Mirror of 0x426c35..0x427060."""
    non_descent_count = 0              # local_8
    # ---- 0x426c47-0x426c83: first scan (non-descent count) ------------
    iVar5 = 1
    if 0 < link_record_count.value:
        cursor = 1                       # element cursor at 0x255fd00
        iVar3 = link_record_count.value
        while 0 < iVar3:
            if iVar5 < link_record_count.value:
                dVar1 = wake_link_records[cursor - 1]
                dVar2 = wake_link_records[cursor]
                iVar4 = non_descent_count + 1
                # 0x426c60-0x426c6c: reset iff dVar1 > dVar2 or unordered.
                if (dVar1 != dVar1) or (dVar2 != dVar2) \
                        or ((dVar1 < dVar2) == (dVar1 == dVar2)):
                    iVar4 = non_descent_count
                non_descent_count = iVar4
            iVar5 += 1
            cursor += 1
            iVar3 -= 1
    # ---- 0x426c86-0x426d63: header + per-record pair reports ----------
    local_34 = _F64(flow_alpha_rad.value)  # local_34 = (double)angle
    local_28_0 = 0
    FUN_00444f80([0], 0x26, 0x784FF00, DAT_0047a90c,
                 local_34, DAT_0048277c)
    local_34 = _Pair8(0x11, 0x47A8F8)     # (17, 0x47a8f8) token
    FUN_004455e0([0], DAT_0047a8f0, local_34)
    local_28_0 = 0
    local_34 = _Pair8(link_record_count.value * 2, 0x47A8F8)
    FUN_0044c790([0], 0x26, 0x784FF00, DAT_0047a8e8, local_34)
    local_34 = _Pair8(non_descent_count, local_34.hi)
    FUN_0044cde0([0], DAT_0047a8e8, local_34)
    local_34 = _Pair8(1, local_34.hi)
    FUN_0044cde0([0], DAT_0047a8e0, local_34)
    if 0 < link_record_count.value:
        k = 0                            # element cursor into the records
        iVar5 = link_record_count.value
        while 0 < iVar5:
            local_34 = _F64(wake_link_records[k])
            local_28_0 = 0
            FUN_00444f80([0], 0x26, 0x784FF00, DAT_0047a90c,
                         local_34, DAT_00482794)
            local_34 = _F64(wake_link_records[k + 10000])
            FUN_004455e0([0], DAT_0047a90c, local_34)
            local_34 = _F64(wake_link_records[k + 20000])
            FUN_004455e0([0], DAT_0047a8d8, local_34)
            local_34 = _F64(wake_link_records[k])
            local_28_0 = 0
            FUN_00444f80([0], 0x26, 0x784FF00, DAT_0047a90c,
                         local_34, DAT_004827b0)
            local_34 = _F64(wake_link_records[k + 10000])
            FUN_004455e0([0], DAT_0047a90c, local_34)
            local_34 = _F64(wake_link_records[k + 20000] + C_001)
            FUN_004455e0([0], DAT_0047a8d8, local_34)
            k += 1
            iVar5 -= 1
    # ---- 0x426e73-0x427011: descent-link report -----------------------
    local_34 = _F64(flow_alpha_rad.value)
    link_total = 0                     # local_2c
    local_28_0 = 0
    FUN_00444f80([0], 0x26, 0x784FF00, DAT_0047a90c,
                 local_34, DAT_004827cc)
    local_34 = _Pair8(0x11, 0x47A8F8)     # hi refreshed to 0x47a8f8
    FUN_004455e0([0], DAT_0047a8f0, local_34)
    local_34 = _Pair8(non_descent_count, local_34.hi)
    local_28_0 = 0
    FUN_0044c790([0], 0x26, 0x784FF00, DAT_0047a8e0, local_34)
    local_8 = 1
    if 0 < link_record_count.value:
        iVar3 = 3
        cursor = 1                       # 0x255fd00 alias again
        iVar5 = link_record_count.value
        while 0 < iVar5:
            if local_8 < link_record_count.value:
                dVar1 = wake_link_records[cursor - 1]
                dVar2 = wake_link_records[cursor]
                # 0x26f5b-0x26f67: body iff dVar1 <= dVar2 (ordered).
                if (dVar1 == dVar1) and (dVar2 == dVar2) \
                        and ((dVar1 < dVar2) != (dVar1 == dVar2)):
                    local_3c = [4]               # int value-record cell
                    local_28_0 = 0
                    FUN_00444f80([0], 0x26, 0x784FF00, DAT_0047a8e8,
                                 local_3c, DAT_004827e4)
                    local_3c[0] = iVar3 - 2
                    FUN_004455e0([0], DAT_0047a8e8, local_3c)
                    local_3c[0] = iVar3 - 1
                    FUN_004455e0([0], DAT_0047a8e8, local_3c)
                    local_3c[0] = iVar3 + 1
                    FUN_004455e0([0], DAT_0047a8e8, local_3c)
                    local_3c[0] = iVar3
                    FUN_004455e0([0], DAT_0047a8e0, local_3c)
                    link_total += 1
            local_8 += 1
            cursor += 1
            iVar3 += 2
            iVar5 -= 1
    # 0x42701e-0x427035: trailing count write.
    local_34 = _Pair8(link_total, local_34.hi)
    local_28_0 = 0
    FUN_0044c790([0], 0x26, 0x784FF00, DAT_0047a8e0, local_34)
    return


FUN_00426c35 = record_descent_link_report  # legacy alias for callers
