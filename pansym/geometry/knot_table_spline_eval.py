"""knot_table_spline_eval (FUN_0044178f) — epsilon-scan + bisection lookup
in the G659760 knot table with a cubic (Horner) segment evaluation.

Native address range: 0x44178f .. 0x44191b (exclusive end), 396 addresses,
19 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_0044178f(int *param_1)  [cdecl, RET 0x4]
Callers:           0x44191b (spline_knot_table_build), 0x42acaa.
Callees:           -.
Constants:         double@0x47ab68 = epsilon (image value 2e-05, banked in
                   VERIFY iteration 7 from the PE image).

Semantics (preserved from the raw translation):
- VERIFIED DIVERGENCE (equality-edge): epsilon-scan gate (0x4417c6..):
  FLD query; FSUB cand; FABS; FCOMP 0x47ab68; AND AH,0x41; JNP found --
  JNP is taken iff EXACTLY ONE of C3,C0 is set, i.e. iff |query-cand|
  <= eps ORDERED (equality included; greater/unordered fall through).
  Ghidra renders the strict `<` idiom.  Translated per ASSEMBLY.
- VERIFIED MATCH: bisection updates (0x4418a0..): AND AH,0x5; JP ->
  hi = mid iff query < elem ordered; AND AH,0x5; JNZ ->
  lo = mid iff query <= elem OR unordered (Ghidra renders the
  ordered `elem <= query`; differs only on NaN inputs).
- Table model: ONE array knot_table G659760 @ 0x659760; the scan walks
  [1+k] (&DAT_00659768), the found value reads [1+k+120] (pdVar5[0x78]),
  the coefficient tables are views 0x65a660=[480+k] (c3; VERIFY iter 7:
  (0x65a660-0x659760)/8 = 480, the earlier 510 was an arithmetic error),
  0x65a2a0=[360+k] (c2), 0x659ee0=[240+k] (c1), 0x659b20=[120+k] (c0).
- The 4x-unrolled epsilon scan is translated as the equivalent scalar
  scan (identical trip count and predicate).
- The query value is G659760[0] (_DAT_00659760), written by the caller
  (FUN_0044191b) before each call.
- float10 modelled as binary64.


Moved from the flat ``port_sync/FUN_0044178f.py`` to
``pansym/geometry/knot_table_spline_eval.py`` (deep-refactor step 20,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044178f.py``
is now a module-alias transition shim resolving to this
module object."""

import math  # noqa: F401  (kept: abs() maps the native FABS idiom)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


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
    """Sparse float64 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*8 in the image
    arena (this table is written by FUN_0044191b at the same native
    addresses, so both modules must share one backing)."""
    __slots__ = ("name", "cells", "_base")

    def __init__(self, name, base=None):
        self.name = name
        self.cells = {}
        self._base = base

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    def __getitem__(self, idx):
        if self._base is not None:
            import struct as _st
            a = self._arena()
            off = (self._base + idx * 8) & 0xFFFFFFFF
            b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
            return _st.unpack("<d", b)[0]
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        if self._base is not None:
            import struct as _st
            a = self._arena()
            off = (self._base + idx * 8) & 0xFFFFFFFF
            for k, bb in enumerate(_st.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb
            return
        self.cells[idx] = float(v)


C_47AB68 = 2e-05            # double @ 0x47ab68 (image value, was UNRESOLVED)

knot_table = _F64Arr("G659760", base=0x659760)  # @ 0x659760 (knot table; views:
                                 # 0x659768=[1+k], 0x659b20=[120+k],
                                 # 0x659ee0=[240+k], 0x65a2a0=[360+k],
                                 # 0x65a660=[510+k])
epsilon_mirror = _SF64(0x65AA30)      # @ 0x65aa30 (epsilon mirror) (arena-backed: shared native cell)
d_scratch = _SF64(0x65AA28)           # @ 0x65aa28 (d scratch) (arena-backed: shared native cell)


def knot_table_spline_eval(count_cell):
    """Mirror of 0x44178f..0x44191a (cdecl, RET 0x4; float10 -> binary64).

    Scans the knot table for a knot within epsilon of the query value
    G659760[0]; on a hit returns the associated table value [hit+120].
    Otherwise bisects and evaluates the cubic segment
    ((c3*d + c2)*d + c1)*d + c0 with d = query - knot[lo] and the
    coefficient views [480+lo], [360+lo], [240+lo], [120+lo].
    """
    epsilon_mirror.value = C_47AB68
    count = count_cell[0]
    query = knot_table[0]                      # fVar6 (_DAT_00659760)
    hit_idx = None                             # pdVar5
    if 0 < count:
        remaining = count                      # iVar2
        k = 1                                  # pdVar3 = &DAT_00659768
        while 0 < remaining:
            if abs(query - knot_table[k]) <= C_47AB68:   # JNP: <= ordered
                hit_idx = k
                break
            k += 1
            remaining = remaining + -1
    if hit_idx is not None:
        # LAB_00441913: exact-knot hit
        return knot_table[hit_idx + 120]       # pdVar5[0x78]
    # LAB_0044187a: bisection on the knot table
    lo = 1                                     # iVar2
    hi = count + 1                             # iVar1
    while True:
        mid = (hi + lo) >> 1                   # SAR (verified asm)
        if query < knot_table[mid]:
            hi = mid                           # JP: ordered <
        if knot_table[mid] <= query:
            lo = mid                           # JNZ: <= or unordered
        if not (lo + 1 < hi):
            break
    d_scratch.value = query - knot_table[lo]
    d = d_scratch.value
    return (((query - knot_table[lo]) * knot_table[480 + lo] +
             knot_table[360 + lo]) * d +
            knot_table[240 + lo]) * d + knot_table[120 + lo]


FUN_0044178f = knot_table_spline_eval  # legacy alias
G659760 = knot_table                   # legacy table name (shared-cell convention)
