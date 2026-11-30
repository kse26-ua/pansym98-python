"""spline_knot_table_build (FUN_0044191b) — builds the G659760 spline knot
table from the G65AA48 source rows, runs the tridiagonal second-derivative
setup, evaluates transformed rows into G65B448, and copies the result back.

Native address range: 0x44191b .. 0x441cf9 (exclusive end), 990 addresses,
43 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044191b(int *param_1, int *param_2,
                   int *param_3, int *param_4)  [cdecl]
Callers:           0x42f99e, 0x42b357.
Callees:           FUN_0043fa51 (0x43fa51, spline_second_derivative_setup,
                   polished); FUN_0044ee30 (0x44ee30,
                   for_stop_message_builder, polished, noreturn);
                   FUN_0044178f (0x44178f, knot_table_spline_eval, polished
                   this batch); FUN_0044c0ac (0x44c0ac, math_wait_stub_op1b,
                   polished, x87 ST0 arg); FUN_0044c790 (0x44c790,
                   wseq_lis_acquire/write_unit_string, polished).
Constants:         double@0x47ab50/54 = 0.0, double@0x47ab40 = 1.0,
                   double@0x47ab10 = 1e-5 (prior bank), double@0x47ab78 /
                   0x47aba0 / 0x47ab98 = UNRESOLVED runtime values.

Semantics (preserved from the raw translation):
- Sign-normalisation idiom (all three fill loops): s = x*0x47ab78 - 1.0;
  m = 1.0 if 0.0 <= s else 0x47aba0; arg = m if 1.0 < |s| else s.
  The x87 stack holds fVar7/fVar8 as the last ffree'd value, i.e. the
  ST0 argument of FUN_0044c0ac -- passed positionally per the
  iteration-6 convention.
- Table model: separate sparse arrays per named base (all accesses stay
  within one base): G65AA48 @ 0x65aa48, G65AA40 @ 0x65aa40 (warning
  path), G65AE00 @ 0x65ae00, G65AE08 @ 0x65ae08, G65B1C0 @ 0x65b1c0,
  G65B448 @ 0x65b448, knot_table G659760 @ 0x659760 (the
  knot_table_spline_eval knot table, written here at [1+r] / [121+r]).
- First fill loop writes the knot table through the pdVar2[-0x25c] view
  (0x65aa48 - 0x12e0 bytes = 0x659768 = knot_table[1+r]) and the
  [121+r] slot through pdVar2[-0x1e4]; the monotonicity clamp stores
  0x47ab98 - in_ST0 when in_ST0 < previous stored value.
- Second/third fill loops walk G65B1C0 DOWNWARD from index *param_1 and
  store into G65B448 ascending, calling knot_table_spline_eval(param_2)
  per row (its knot_table[0] input set from the FUN_0044c0ac result, or
  0x47ab98 minus it in the third loop).
- Final copy loop (2*n-1 records, 4x unrolled): G65AA48[k] = G65B448[k],
  G65AE08[k] = G65B448[k+120]; translated as the equivalent scalar loop.
- The *param_3 != 0 warning path ends in the noreturn pair
  (write_unit_string + for_stop_message_builder); translated as calls
  followed by return.
- float10 modelled as binary64.


Moved from the flat ``port_sync/FUN_0044191b.py`` to
``pansym/geometry/spline_knot_table_build.py`` (deep-refactor step 20,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044191b.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.cells import SharedF64Arr as _SF64Arr  # VERIFY-stage shared native-cell store
from pansym.geometry.spline_second_derivative_setup import spline_second_derivative_setup  # native 0x43fa51
try:
    from pansym.geometry.knot_table_spline_eval import knot_table_spline_eval  # native 0x44178f
except ImportError:  # pragma: no cover - legacy module fallback
    from pansym.geometry.knot_table_spline_eval import FUN_0044178f as knot_table_spline_eval
try:
    from pansym.native.math_wait_stub_op1b import math_wait_stub_op1b  # native 0x44c0ac
    from pansym.native.math_wait_stub_op1b import math_wait_stub_op1b_st0  # ST0 double-double view
    from pansym.native.math_wait_stub_op1b import _rn53_dec             # PC=53 Decimal rounding
except ImportError:  # pragma: no cover
    from pansym.native.math_wait_stub_op1b import FUN_0044c0ac as math_wait_stub_op1b
    from pansym.native.math_wait_stub_op1b import math_wait_stub_op1b_st0
    from pansym.native.math_wait_stub_op1b import _rn53_dec

import decimal as _decimal

_decimal.getcontext().prec = 130


def _dec(v):
    return _decimal.Decimal(float(v))
from pansym.runtime.forrtl.wseq_lis_acquire import wseq_lis_acquire as write_unit_string  # 0x44c790
from pansym.runtime.forrtl.for_stop_message_builder import for_stop_message_builder  # native 0x44ee30
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

C_ZERO = 0.0             # double @ 0x47ab50 (hi dword 0x47ab54)
C_ONE = 1.0              # double @ 0x47ab40
C_1EM5 = 1e-05           # double @ 0x47ab10 (banked in FUN_0042f99e)
C_47AB78 = 2.0           # double @ 0x47ab78 (image value, was UNRESOLVED)
C_47ABA0 = -1.0          # double @ 0x47aba0 (image value, was UNRESOLVED)
C_47AB98 = 6.2831853000000004  # double @ 0x47ab98 (2*pi image value, was UNRESOLVED)

T_0047AB80 = object()    # @ 0x47ab80
T_0047AB64 = object()    # @ 0x47ab64

# Env-gated binary64 capture of the spline chain (cycle 39: the two 1-ulp
# corner-y values descend from build_rows[160] of this worker).  Dumps the
# entry rows, the post-setup knot/coefficient workspace, every eval
# query/result, and the final copied-back rows.  Inert unless set.
from pansym import trace as _trace
import json as _json
import struct as _struct

_TRACE_4191B = _trace.path("PANSYM_TRACE_4191B")


def _b64(x):
    return _struct.unpack("<Q", _struct.pack("<d", float(x)))[0]


def _tSP(ev, **kw):
    if _TRACE_4191B:
        print(_json.dumps({"ev": ev, **kw}), flush=True)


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
    arena, so the tables alias the same native addresses the callers use
    (G65AA48 == FUN_0042b357's rotated_point_scratch @ 0x65aa48, and
    knot_table @ 0x659760 is shared with FUN_0044178f / FUN_0043fa51)."""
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


def _as_dword_cell(v):
    """Normalise a caller cell to the list-cell shape this module's raw
    translation uses (callers pass _Cell32/_Pair8/int/list per their own
    convention; all four params are read-only here)."""
    if isinstance(v, list):
        return v
    if hasattr(v, "value"):
        return [int(v.value)]
    if hasattr(v, "lo"):
        return [int(v.lo)]
    if isinstance(v, int):
        return [v]
    return [0]


src_rows = _F64Arr("G65AA48", base=0x65AA48)  # @ 0x65aa48
src_rows_alt = _F64Arr("G65AA40", base=0x65AA40)  # @ 0x65aa40 (warning path)
warn_num = _F64Arr("G65AE00", base=0x65AE00)  # @ 0x65ae00
warn_den = _SF64Arr(0x65AE08)  # arena-backed (VERIFY aliasing fix: shared with other modules at this native address)  # @ 0x65ae08
downward_src = _F64Arr("G65B1C0", base=0x65B1C0)  # @ 0x65b1c0
build_rows = _F64Arr("G65B448", base=0x65B448)  # @ 0x65b448
knot_table = _F64Arr("G659760", base=0x659760)  # @ 0x659760 (shared with
                                   # knot_table_spline_eval; callers/tests
                                   # may inject the shared object into this
                                   # module's namespace)
slope_scratch = _SF64(0x65AA38)             # @ 0x65aa38 (arena-backed: shared native cell)
epsilon_unused = _SF64(0x65AA30)            # @ 0x65aa30 (unused here) (arena-backed: shared native cell)
zero_scratch = _SF64(0x65AA40)              # @ 0x65aa40 (arena-backed: shared native cell)


class _KnotScalar:
    """Live scalar view of knot_table[0] (same native address 0x659760;
    knot_table_spline_eval/spline_second_derivative_setup hold their own
    references and callers/tests may inject one shared knot_table into all
    module namespaces)."""
    __slots__ = ()

    @property
    def value(self):
        return knot_table[0]

    @value.setter
    def value(self, v):
        knot_table[0] = float(v)


knot_query = _KnotScalar()         # @ 0x659760 scalar view (_DAT_00659760)


def _sign_arg(x):
    # shared sign-normalisation idiom (see header); returns the ST0 arg.
    # Native FCOMP is against 1.0 on s itself (no FABS): arg = m iff s > 1.
    s = x * C_47AB78 - C_ONE
    m = 1.0 if C_ZERO <= s else C_47ABA0
    return m if C_ONE < s else s


def spline_knot_table_build(n_cell, count_cell, warn_flag, warn_index) -> None:
    """Mirror of 0x44191b..0x441cf8 (cdecl).

    Builds the spline knot table from src_rows via the sign-normalised
    WAIT-op transform with a monotonicity clamp, runs the tridiagonal
    second-derivative setup, evaluates the transformed downward/upward
    source rows into build_rows, and copies 2*n-1 records back into
    src_rows / warn_den.
    """
    # callers pass their own cell conventions (_Cell32 / _Pair8 / int /
    # list); all four params are read-only dword cells here.
    n_cell = _as_dword_cell(n_cell)
    count_cell = _as_dword_cell(count_cell)
    warn_flag = _as_dword_cell(warn_flag)
    warn_index = _as_dword_cell(warn_index)
    n = n_cell[0]
    total_records = n * 2 + -1             # local_10
    if _TRACE_4191B:
        _tSP("entry", n=n, count=count_cell[0],
             xrow=[_b64(src_rows[k]) for k in range(max(0, count_cell[0]))],
             yrow=[_b64(src_rows[k + 120]) for k in range(max(0, count_cell[0]))],
             dsrc=[_b64(downward_src[k]) for k in range(max(0, n) + 2)])
    if warn_flag[0] != 0:        # 0x441946: warning path (terminates via the noreturn pair)
        idx = warn_index[0]
        delta = src_rows[idx] - src_rows_alt[idx]            # fVar5
        slope_scratch.value = C_ZERO
        if C_1EM5 < abs(delta):
            slope_scratch.value = (warn_den[idx] - warn_num[idx]) / delta
        unit = [0]
        message = "warning spint !"
        msg_len = 0xf
        write_unit_string(unit, 0x42, 0x784ff00, T_0047AB80, [msg_len])
        for_stop_message_builder(T_0047AB64, 0, 0x784ff00, 0, 0)
        return    # for_stop_message_builder does not return (noreturn)

    slope_scratch.value = C_ZERO
    count = count_cell[0]                  # iVar4
    zero_scratch.value = C_ZERO
    prev_stored = C_ZERO                   # local_1c (monotonicity clamp)
    # ---- first fill loop over src_rows (0x4419a6..0x441a26)
    if 0 < count:
        for r in range(count):
            knot_query.value = src_rows[r]
            s = knot_query.value * C_47AB78 - C_ONE
            branch_val = 1.0 if C_ZERO <= s else C_47ABA0
            st0_arg = branch_val if C_ONE < s else s    # fVar7 (FCOMP vs 1.0 on s)
            # cycle 22: the op-0x1b worker's FPATAN delivers a
            # 64-bit-significand ST0 (NOT PC=53-rounded; Intel SDM).  The
            # FSTL store to knot_table[1+r] rounds it to binary64 (hi);
            # the monotonicity-clamp FCOMP compares the UN-ROUNDED ST0
            # against prev_stored, and its FSUB (0x441a1a) consumes the
            # un-rounded value, rounding once to binary64 on the FSTPL
            # (evidence: validation/debug/ycorner_20261126/, 236/236
            # native pairs bit-exact).
            t_hi, t_lo = math_wait_stub_op1b_st0(st0_arg)  # in_ST0 (64-bit)
            knot_table[1 + r] = t_hi                # pdVar2[-0x25c] view (FSTL)
            knot_table[121 + r] = src_rows[r + 120]  # pdVar2[-0x1e4]
            t64 = _dec(t_hi) + _dec(t_lo)
            if t64 < _dec(prev_stored):             # FCOMP ST0 vs [ebp-0x18]
                knot_table[1 + r] = _rn53_dec(_dec(C_47AB98) - t64)
            prev_stored = knot_table[1 + r]
    # 0x441a2c: spline_second_derivative_setup(count_cell)
    spline_second_derivative_setup(count_cell)
    if _TRACE_4191B:
        # full knot/coefficient workspace after the tridiagonal setup:
        # knots [1+k], values [120+k], c1 [240+k], c2 [360+k], c3 [480+k]
        _tSP("setup", count=count_cell[0],
             ws=[_b64(knot_table[k]) for k in range(0, 480 + count_cell[0] + 2)])
    # ---- second fill loop: downward_src downward -> build_rows (0x441a45..)
    if 0 < n:
        for r in range(n):
            row_val = downward_src[n - r]            # local_1c
            st0_arg = _sign_arg(row_val)             # fVar8
            transformed = math_wait_stub_op1b(st0_arg)   # fVar7
            knot_query.value = transformed
            build_rows[r] = row_val
            interp = knot_table_spline_eval(count_cell)  # fVar7
            build_rows[r + 120] = interp
            if _TRACE_4191B:
                _tSP("eval2", r=r, row=_b64(row_val),
                     query=_b64(knot_query.value), interp=_b64(interp))
    # ---- third fill loop: downward_src[2..] upward -> build_rows[n..]
    count_m1 = n + -1                        # iVar4
    if 0 < count_m1:
        for r in range(count_m1):
            row_val = downward_src[2 + r]            # local_1c (native LEA ESI,[0x65b1d0] = element 2)
            st0_arg = _sign_arg(row_val)             # fVar8
            # cycle 39: 0x441b6f FSUBR consumes the UN-ROUNDED 64-bit
            # FPATAN ST0 (same semantics as the first-loop clamp, cycle
            # 22); the FSTPL to 0x659760 rounds the DIFFERENCE once to
            # binary64.  Using the RN53-rounded hi here double-rounds and
            # lands 1 ulp off (native cdb: validation/debug/
            # rot_norm_20261128/, queries[39]/[40]; replay of the fixed
            # formula is bit-exact for all 4 calls x 29 eval3 rows).
            t_hi, t_lo = math_wait_stub_op1b_st0(st0_arg)  # fVar7 (64-bit)
            knot_query.value = _rn53_dec(_dec(C_47AB98) - (_dec(t_hi) + _dec(t_lo)))
            build_rows[n + r] = row_val
            interp = knot_table_spline_eval(count_cell)  # fVar7
            build_rows[n + r + 120] = interp
            if _TRACE_4191B:
                _tSP("eval3", r=r, row=_b64(row_val),
                     query=_b64(knot_query.value), interp=_b64(interp))
    # ---- final copy loop (total_records = 2*n-1 records; 4x unrolled)
    if 0 < total_records:
        for k in range(total_records):
            src_rows[k] = build_rows[k]
            warn_den[k] = build_rows[k + 120]
    if _TRACE_4191B:
        _tSP("final", n=n, count=count_cell[0],
             xout=[_b64(src_rows[k]) for k in range(max(0, total_records))],
             yout=[_b64(warn_den[k]) for k in range(max(0, total_records))])
    return


FUN_0044191b = spline_knot_table_build  # legacy alias
G659760 = knot_table                   # legacy table name (shared-cell convention)
