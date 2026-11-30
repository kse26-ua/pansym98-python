"""spline_second_derivative_setup (FUN_0043fa51) — readable translation of
Pansym98.exe code at 0x43fa51.

Native address range: 0x43fa51 .. 0x43fd18 (exclusive end), 711 addresses,
19 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0043fa51(int *param_1)  [cdecl]
Callers:           0x44191b, 0x42acaa.
Callees:           -.

Semantics:
  Cubic-spline second-derivative setup (tridiagonal reduction), literal
  per Ghidra.  param_1[0] = n (point count).  The n>=3 branch forward-
  eliminates the interior rows (h, l, mu, lambda-style coefficients with
  the C_47AB78 / C_47AB70 runtime weights), then back-substitutes; the
  n==2 branch writes the closed-form two-point end conditions.

Constants:         double@0x47ab50 = 0.0 (prior bank); _DAT_0047ab78 and
                   _DAT_0047ab70 = UNRESOLVED runtime doubles (not in the
                   prior constant bank; left as named globals).
Translation notes (preserved verbatim from the raw translation):
- CRITICAL: the tables 0x659768..0x65a668 overlap PHYSICALLY
  (T659EE8[k+0xf0] == T5A668[k], T659EE8[k+0x79] == T5A2A8[k+1],
  T659EE8[k+0x78] == T5A2A8[k], T5A2A8[k-0x78] == T659EE8[k],
  T5A2A8[k-0xef] == T659B30[k], T5A2A8[k-0xf0] == T659B28[k],
  T5A2A0[k+0x77] == T5A658[k]), so the whole region is modelled as ONE
  array spline_workspace @ 0x659768 with named element offsets:
      T659768 -> A[0x0]      T659770 -> A[0x1]      T659B18 -> A[0x76]
      T659B20 -> A[0x77]     T659B28 -> A[0x78]     T659B30 -> A[0x79]
      T659EE0 -> A[0xef]     T659EE8 -> A[0xf0]     T5A2A0 -> A[0x167]
      T5A2A8 -> A[0x168]     T5A658 -> A[0x1de]     T5A660 -> A[0x1df]
      T5A668 -> A[0x1e0]
  (offsets = (native_addr - 0x659768) / 8, re-derived store-by-store from
  the native asm 0x43fa51..0x43fd17 in VERIFY iteration 7; earlier tables
  listing 0x4aa..0x4ad / 0xcef / 0xcf0 / 0x1e3 were arithmetic errors.)
- Scalar pairs: DAT_00659ef0 = 0x59ee8 + 8 -> A[0xf1]; DAT_0065a2b0 =
  0x65a2a8 + 8 -> A[0x169]; DAT_0065a670 = 0x65a668 + 8 -> A[0x1e1].
- The iVar4==2 branch (iVar4 < 3) writes closed-form end conditions; the
  else branch runs the general tridiagonal pass.  iVar7/iVar2/iVar3 are
  all iVar4*8 byte mirrors -> element index iVar4 (`ie`).
- bVar5 = 0 < iVar9 gates the two elimination loops.
- float10 modelled as binary64; ffree(in_ST0) tail is dead bookkeeping.


Moved from the flat ``port_sync/FUN_0043fa51.py`` to
``pansym/geometry/spline_second_derivative_setup.py`` (deep-refactor step 20,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0043fa51.py``
is now a module-alias transition shim resolving to this
module object."""

from typing import Dict, List

from pansym.native.cells import SharedF64 as _SF64  # VERIFY-stage shared native-cell store


def _i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _F64Arr:
    """Sparse float64 array.  When `base` (a native address) is given the
    array is arena-backed: element i lives at base + i*8 in the image
    arena (the workspace overlaps FUN_0044178f's knot_table @ 0x659760,
    i.e. workspace[0] == knot_table[1])."""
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
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            b = bytes(a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF for k in range(8))
            return _st.unpack("<d", b)[0]
        return self.cells.get(_i32(idx), 0.0)

    def __setitem__(self, idx: int, v: float):
        if self._base is not None:
            import struct as _st
            a = self._arena()
            off = (self._base + _i32(idx) * 8) & 0xFFFFFFFF
            for k, bb in enumerate(_st.pack("<d", float(v))):
                a[(off + k) & 0xFFFFFFFF] = bb
            return
        self.cells[_i32(idx)] = float(v)


class _F64Cell:
    __slots__ = ("value",)

    def __init__(self, value: float = 0.0):
        self.value = float(value)


C_ZERO = 0.0                 # double @ 0x47ab50
C_47AB78 = _F64Cell(2.0)     # double @ 0x47ab78 (image value, was UNRESOLVED)
C_47AB70 = _F64Cell(3.0)     # double @ 0x47ab70 (image value, was UNRESOLVED)


def _x87_div(a: float, b: float) -> float:
    """x87 FDIV with the default masked status word: division by zero
    yields a signed infinity (0/0 and inf/inf yield the quiet NaN);
    the FPU never raises.  Python's `/` raises ZeroDivisionError, so the
    FDIV sites that can see a zero divisor route through this model
    (same helper as FUN_0042b357._x87_div)."""
    try:
        return a / b
    except ZeroDivisionError:
        import math as _m
        if a == 0.0 or a != a or b != b:
            return float("nan")
        neg = (_m.copysign(1.0, a) < 0.0) != (_m.copysign(1.0, b) < 0.0)
        return -float("inf") if neg else float("inf")

# ------------------------------------------------- one physical region
spline_workspace = _F64Arr("spline_workspace", base=0x659768)  # @ 0x659768

X0 = 0x0                     # T659768  (knot x[0])
X1 = 0x1                     # T659770  (knot x[1..] loop base)
Y_END_0 = 0x76               # T659B18  (end-condition inputs, +ie)
Y_END_1 = 0x77               # T659B20
Y_END_2 = 0x78               # T659B28
Y_END_3 = 0x79               # T659B30
WS_DIAG = 0xef               # T659EE0  (main-diagonal workspace, +ie)
WS_M = 0xf0                  # T659EE8  (second-derivative workspace [0..])
WS_C = 0x167                 # T5A2A0   (c-coefficient workspace, +ie)
WS_N = 0x168                 # T5A2A8   (n-coefficient workspace)
WS_H = 0x1de                 # T5A658   (h workspace, +ie)
WS_H_END = 0x1df             # T5A660   (h end value)
WS_M_END = 0x1e0             # T5A668   (M end workspace)

spline_bc_a = _SF64(0x65AA38)     # @ 0x65aa38 (boundary condition input)
spline_bc_b = _SF64(0x65AA40)     # @ 0x65aa40 (boundary condition input)


def spline_second_derivative_setup(param_1: List[int]) -> None:
    """Native 0x43fa51..0x43fd17.  See module docstring for semantics."""
    A = spline_workspace
    n = param_1[0]
    n_minus_1 = n - 1          # iVar9
    if 1 < n:
        if n < 3:
            in_ST0 = A[X1] - A[X0]
            A[WS_M] = _x87_div((A[Y_END_3] - A[Y_END_2]), in_ST0)
            A[WS_M_END] = C_ZERO
            A[WS_N] = C_ZERO
            A[WS_M + 1] = A[WS_M]     # DAT_00659ef0
            A[WS_N + 1] = C_ZERO      # DAT_0065a2b0
            A[WS_M_END + 1] = C_ZERO  # DAT_0065a670
        else:
            A[WS_M_END] = A[X1] - A[X0]
            interior = n - 2          # iVar7
            A[WS_N + 1] = _x87_div((A[Y_END_3] - A[Y_END_2]), A[WS_M_END])
            if 0 < interior:
                k = 0                 # A cursor (X1-relative)
                while True:           # do-while (0 < interior)
                    interior = interior - 1
                    h = A[X1 + k + 1] - A[X1 + k]          # dVar6
                    A[X1 + k + 0x1e0] = h
                    A[X1 + k + 0xf0] = ((A[X1 + k + 0x1df]
                                         + h) * C_47AB78.value)
                    h = _x87_div((A[X1 + k + 0x79]
                          - A[X1 + k + 0x78]), h)
                    A[X1 + k + 0x169] = h
                    A[X1 + k + 0x168] = (h - A[X1 + k + 0x168])
                    k = k + 1
                    if not (0 < interior):
                        break
            ie = n                    # iVar7/iVar2/iVar3 mirrors
            A[WS_M] = A[WS_M_END] * C_47AB78.value
            A[WS_DIAG + ie] = A[WS_H + ie] * C_47AB78.value
            A[WS_N] = C_ZERO
            A[WS_C + ie] = C_ZERO
            if n != 3:
                A[WS_N] = (_x87_div((A[Y_END_3] - A[Y_END_2]), A[WS_M_END])
                           - spline_bc_a.value)
                A[WS_C + ie] = (spline_bc_b.value
                                - _x87_div((A[Y_END_1 + ie] - A[Y_END_0 + ie]),
                                          A[WS_H + ie]))
            has_elim = 0 < n_minus_1  # bVar5
            if has_elim:
                k = 0                 # WS_M cursor
                elim_left = n_minus_1 # iVar10
                while True:           # do-while (0 < elim_left)
                    elim_left = elim_left - 1
                    # ASM 0x43fb9a..0x43fbcb (EBP walks B[0xf0], LEA +8 BEFORE the
                    # stores): q = B[0x1e0+k]/B[0xf0+k]  (pre-LEA [EBP+0x780]/[EBP])
                    # M[k+1] -= q * B[0x1e0+k]           (post-LEA [EBP+0x778])
                    # B[0x169+k] -= q * B[0x168+k]       ([EBP+0x3c0] / [EBP+0x3b8])
                    A[WS_M + k + 1] = (
                        A[WS_M + k + 1]
                        - _x87_div(A[WS_M + k + 0xf0],
                                  A[WS_M + k])
                        * A[WS_M + k + 0xf0])
                    A[WS_M + k + 0x79] = (
                        A[WS_M + k + 0x79]
                        - _x87_div(A[WS_M + k + 0xf0],
                                  A[WS_M + k])
                        * A[WS_M + k + 0x78])
                    k = k + 1
                    if not (0 < elim_left):
                        break
            A[WS_C + ie] = _x87_div(A[WS_C + ie],
                                    A[WS_DIAG + ie])
            if has_elim:
                k = ie                # WS_C cursor
                elim_left = n_minus_1
                while True:           # do-while (0 < elim_left)
                    elim_left = elim_left - 1
                    # ASM 0x43fbe0..0x43fbfb: C[k-1] = (C[k-1] - H[k]*C[k]) / DIAG[k-1]
                    # where H[k]=B[0x1de+k] ([EAX+0x3b8]) and DIAG[k-1]=B[0xef+k-1]
                    # ([EAX-0x3c0] after EAX -= 8).  Divisor is the M-diag table,
                    # NOT the H table.
                    A[WS_C + k - 1] = (
                        _x87_div((A[WS_C + k - 1]
                                  - A[WS_C + k + 0x77]
                                  * A[WS_C + k]),
                                 A[WS_C + k - 1 - 0x78]))
                    k = k - 1
                    if not (0 < elim_left):
                        break
            in_ST0 = ((A[WS_C + ie] * C_47AB78.value
                       + A[WS_C + n_minus_1]) * A[WS_H_END + n_minus_1])
            A[WS_DIAG + ie] = (_x87_div((A[Y_END_1 + ie] - A[Y_END_1 + n_minus_1]),
                                        A[WS_H_END + n_minus_1]) + in_ST0)
            if has_elim:
                k = 0                 # WS_N cursor
                while True:           # do-while (0 < n_minus_1)
                    n_minus_1 = n_minus_1 - 1
                    # k1 = k + 1
                    in_ST0 = ((A[WS_N + k] * C_47AB78.value
                               + A[WS_N + k + 1])
                              * A[WS_H_END + k + 1])
                    A[WS_N + k - 0x78] = (
                        _x87_div((A[Y_END_2 + k + 1]
                                  - A[Y_END_1 + k + 1]),
                                 A[WS_H_END + k + 1]) - in_ST0)
                    A[WS_H_END + k + 1] = (
                        _x87_div((A[WS_N + k + 1] - A[WS_N + k]),
                                 A[WS_H_END + k + 1]))
                    A[WS_N + k] = A[WS_N + k] * C_47AB70.value
                    k = k + 1
                    if not (0 < n_minus_1):
                        break
            A[WS_C + ie] = A[WS_C + ie] * C_47AB70.value
            A[WS_H_END + ie] = A[WS_H + ie]
    # ffree(in_ST0) — dead x87 bookkeeping.
    return


FUN_0043fa51 = spline_second_derivative_setup  # legacy alias



