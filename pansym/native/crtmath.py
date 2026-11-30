"""crtmath — CRT math WAIT stubs + 64-bit-significand transcendentals
(deep-refactor step 18, docs/refactor/ARCHITECTURE.md section 2.11).

Two parts:

1. The consolidated 64-bit-significand helper set (ARCHITECTURE 2.11
   consolidation): _D2/_PI_DEC/_decimal_ctx, _rn64_dec_split, _rn53_dec,
   _sincos64/_sincos64_of, _mul53 (extracted verbatim from the flat
   FUN_0042aa02) and _one_minus_fcos64_half with its C_HALF constant
   (extracted verbatim from the flat FUN_00441690).  The one sanctioned
   edit: FUN_00441690's `from FUN_0042aa02 import _sincos64 as
   _sincos64_cached, _rn53_dec as _rn53` line is replaced by the local
   alias assignments below (the names now live in this module).  The
   import-time `_decimal_ctx.prec = 120` side effect is kept BOTH here
   and in FUN_0042aa02 (idempotent; preserves FUN_0042aa02's import-time
   contract).  The two source modules re-import these names from here.
   NOTE: the second _rn53_dec copy in FUN_0044c0ac (dict-based _D2) is
   NOT unified with this one — the copies differ (the dict copy raises
   KeyError outside 2**+-1100; fuzz-probe evidence, session 3), so
   FUN_0044c0ac moved as an individual module keeping its own copy.

2. The CRT math WAIT-stub merge core (op-codes 0x15 cos, 0x16 sin, 0x18
   sqrt, 0x19, 0x1a, 0x20, 0x22, FRNDINT-truncate, round-half-away,
   Smith complex divide, complex power, complex sqrt): AST-verified
   collision-free (no shared top-level names with differing
   definitions), no intra-set top-level imports, collapsed-graph SCC
   clean.  FUN_0044c0ac (op 0x1b) and FUN_0044c4ee (complex abs) moved
   as individual package modules per the collision rule (see above).

Each original module docstring is kept verbatim as a bare string literal
at the head of its section; no statement was edited, reordered within a
section, or removed except the duplicated ``from __future__ import
annotations`` lines (only one may head a module).  Every flat source
module is now a module-alias transition shim.
"""

from __future__ import annotations


# =====================================================================
# Consolidated 64-bit-significand helpers (from flat FUN_0042aa02.py
# and FUN_00441690.py; verbatim except the documented alias edit)
# =====================================================================

import math
import struct
import decimal
from functools import lru_cache
_decimal_ctx = decimal.getcontext()
_decimal_ctx.prec = 120
_D2 = lambda e: decimal.Decimal(2) ** e
_PI_DEC = decimal.Decimal(
    "3.14159265358979323846264338327950288419716939937510582097494459230"
    "7816406286208998628034825342117068")
def _rn64_dec_split(v):
    """Correctly round a Decimal to a 64-bit binary significand and split
    into a double-double (hi, lo) of two f64 values with hi+lo == v64
    exactly."""
    if v == 0:
        return 0.0, 0.0
    neg = v < 0
    a = -v if neg else v
    # exact bracket of the binary top-bit exponent from the decimal
    top = int(a.adjusted() * 3.321928094887362)
    while _D2(top + 1) <= a:
        top += 1
    while _D2(top) > a:
        top -= 1
    q = _D2(top - 63)
    k = (a / q).to_integral_value(rounding=decimal.ROUND_HALF_EVEN)
    v64 = k * q
    hi = float(v64)
    lo = float(v64 - decimal.Decimal(hi))
    if neg:
        hi, lo = -hi, -lo
    return hi, lo
def _rn53_dec(v):
    """Correctly round a Decimal to a 53-bit binary significand (RN,
    half-even) and return it as an f64 — the x87 PC=53 rounding of an
    exact intermediate (e.g. the FSUBR consuming an un-rounded
    64-bit-significand FCOS result; cycle-21 evidence, validation/debug/
    panel2_rot_20261126/)."""
    if v == 0:
        return 0.0
    neg = v < 0
    a = -v if neg else v
    top = int(a.adjusted() * 3.321928094887362)
    while _D2(top + 1) <= a:
        top += 1
    while _D2(top) > a:
        top -= 1
    q = _D2(top - 52)
    k = (a / q).to_integral_value(rounding=decimal.ROUND_HALF_EVEN)
    r = float(k * q)
    return -r if neg else r
@lru_cache(maxsize=None)
def _sincos64(a1_bits):
    """sin/cos of the f64 angle `a1_bits`, each correctly rounded to a
    64-bit significand, as ((s_hi, s_lo), (c_hi, c_lo)).  Exact Decimal
    argument reduction mod 2*pi plus Taylor series, rounded with
    round-nearest-even (the same convention x87 rounding uses).  Cached by
    angle bits: the solver reuses a handful of distinct angles."""
    if a1_bits == 0:
        return ((0.0, 0.0), (1.0, 0.0))
    if a1_bits == 0x8000000000000000:      # -0.0: sin(-0) = -0, cos(-0) = 1
        return ((-0.0, 0.0), (1.0, 0.0))
    a1 = struct.unpack("<d", struct.pack("<Q", a1_bits))[0]
    if not math.isfinite(a1):
        s = math.sin(a1)
        c = math.cos(a1)
        return ((s, 0.0), (c, 0.0))
    d = decimal.Decimal(a1)
    two_pi = 2 * _PI_DEC
    k = (d / two_pi).to_integral_value(rounding=decimal.ROUND_FLOOR)
    r = d - k * two_pi
    if r > _PI_DEC:
        r -= two_pi
    elif r < -_PI_DEC:
        r += two_pi
    # Taylor series for sin(r) and cos(r), |r| <= pi
    x2 = r * r
    term = decimal.Decimal(1)
    c = decimal.Decimal(1)
    n = 0
    while True:
        n += 1
        term = -term * x2 / (decimal.Decimal(2 * n - 1) * decimal.Decimal(2 * n))
        c += term
        if abs(term) < decimal.Decimal(10) ** (-115):
            break
    term = r
    s = r
    n = 0
    while True:
        n += 1
        term = -term * x2 / (decimal.Decimal(2 * n) * decimal.Decimal(2 * n + 1))
        s += term
        if abs(term) < decimal.Decimal(10) ** (-115):
            break
    return _rn64_dec_split(s), _rn64_dec_split(c)
def _sincos64_of(x):
    bits = struct.unpack("<Q", struct.pack("<d", float(x)))[0]
    return _sincos64(bits)
def _mul53(a, dd):
    """RN53 of the exact product a * (hi + lo) — the x87 FMUL under PC=53
    with a 64-bit-significand register operand.  fma-based; the residual
    technique is exact up to ~2^-106 relative (far below any report
    digit).  Plain f64 multiply when lo == 0."""
    hi, lo = dd
    if lo == 0.0:
        return a * hi
    t = a * hi
    e = math.fma(a, hi, -t)         # exact residual of a*hi
    return t + (e + a * lo)


import struct as _struct
import decimal as _decimal

# Sanctioned consolidation edit (deep-refactor step 18): the flat
# FUN_00441690 imported these from FUN_0042aa02; both names now live
# in this module, so the import becomes local alias assignments.
_sincos64_cached = _sincos64
_rn53 = _rn53_dec


C_HALF = 0.5             # double @ 0x47ab38 (banked in FUN_004338c5)


def _one_minus_fcos64_half(arg):
    """RN53(1.0 - fcos64(arg)) * 0.5 — the native op-0x15 worker (crt_fcos)
    delivers FCOS in x87 ST0 with a 64-bit significand (the PC=53 control
    does not apply to FCOS), and the caller's FSUBR [1.0] consumes it
    UN-ROUNDED: the exact difference 1 - cos64 is rounded once to 53 bits
    (PC=53); the FMUL by 0.5 is exact.  Modelling the stub result as an
    f64 cos (rounding cos to 53 bits before the subtraction) is off by
    1 ULP on ~20% of stations.  Evidence (cycle 21, validation/debug/
    panel2_rot_20261126/): replay over the 10 captured native stations
    (out_l2.log) matches 10/10 with this model vs 8/10 with f64 cos;
    native writer chain pinned by write watches (out_nswatch.log,
    out_swatch.log, out_twatch.log)."""
    c_bits = _struct.unpack("<Q", _struct.pack("<d", float(arg)))[0]
    _s, c = _sincos64_cached(c_bits)
    c64 = _decimal.Decimal(c[0]) + _decimal.Decimal(c[1])
    return _rn53(_decimal.Decimal(1) - c64) * C_HALF


# =====================================================================
# Section: FUN_0044c007.py (moved verbatim; original docstring below)
# =====================================================================

"""cos_wait_stub (FUN_0044c007) — CRT math WAIT stub, op-code 0x15 (cosine).

Native address range: 0x44c007 .. 0x44c022 (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c007(void)  [unknown]
Globals touched:   math op-code slot @ 0x489c0c
Calls:             FUN_0046ed20 (0x46ed20, fcos_entry_thunk; tail callee
                   0x46ed3d is the FCOS wrapper crt_fcos)
Callers:           0x419d24, 0x42f99e, 0x441531, 0x432360, 0x441690,
                   0x4223f8

Translation notes (facts preserved from the literal translation):
- WAIT stub: set op-code 0x15, call the worker, clear op-code, return.
  ASM: WAIT; MOV dword ptr [0x489c0c],0x15; CALL 0x46ed20;
  MOV dword ptr [0x489c0c],0x0; RET.
- The x87 ST0 value active across the call is modelled as an explicit
  parameter (default 0.0) per the fcos_entry_thunk convention.
- 0x489c0c is a module-local op-code cell; cross-module sharing is not
  enforced.
"""


from pansym.runtime.crt.math import fcos_entry_thunk  # native 0x46ed20 (FCOS tail)

# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0
# convention; the sibling sin_wait_stub keeps its own identical cell).
math_op_code_slot = [0]


def cos_wait_stub(st0: float = 0.0) -> float:
    """Mirror of 0x44c007..0x44c021 (WAIT stub, op-code 0x15, cosine).

    The native FCOS result stays in x87 ST0; modelled as the return
    value (binary64)."""
    import math as _math
    # 0x44c007: WAIT (x87 synchronization, no Python equivalent)
    # 0x44c008-0x44c00d: MOV dword ptr [0x489c0c],0x15
    math_op_code_slot[0] = 0x15
    # 0x44c00d-0x44c012: CALL 0x46ed20 (ST0 active; FCOS wrapper tail)
    try:
        fcos_entry_thunk(st0)
    except NotImplementedError:
        # CRT wrapper chain models the error/status plumbing only
        # (helpers pending); the result is modelled below.
        pass
    # 0x44c012-0x44c01d: MOV dword ptr [0x489c0c],0x0
    math_op_code_slot[0] = 0
    # 0x44c01d: RET (FCOS result in ST0)
    return _math.cos(st0)


# Backward-compatible native alias.
FUN_0044c007 = cos_wait_stub


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
math_wait_stub_op15 = cos_wait_stub  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0044c022.py (moved verbatim; original docstring below)
# =====================================================================

"""sin_wait_stub (FUN_0044c022) — CRT math WAIT stub, op-code 0x16 (sine).

Native address range: 0x44c022 .. 0x44c03d (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c022(void)  [unknown]
Globals touched:   math op-code slot @ 0x489c0c
Calls:             FUN_0046edd0 (0x46edd0, worker; tail callee 0x46eded is
                   the FSIN wrapper)
Callers:           0x42f99e, 0x43f39f, 0x432360, 0x4223f8

Translation notes:
- WAIT stub: set op-code 0x16, call the worker, clear op-code, return.
  ASM: WAIT; MOV dword ptr [0x489c0c],0x16; CALL 0x46edd0;
  MOV dword ptr [0x489c0c],0x0; RET.
- The x87 ST0 value active across the call is modelled as an explicit
  parameter (default 0.0) per the FUN_0046edd0 convention.
- 0x489c0c is a module-local op-code cell; cross-module sharing is not
  enforced.
"""


# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0 convention).
math_op_code_slot = [0]


def sin_wait_stub(st0: float = 0.0) -> float:
    """Mirror of 0x44c022..0x44c03c (WAIT stub, op-code 0x16, sine).

    The native FSIN result stays in x87 ST0; modelled as the return
    value (binary64)."""
    from pansym.runtime.crt.math import FUN_0046edd0  # native 0x46edd0 (polished separately)
    import math as _math

    # 0x44c022: WAIT (x87 synchronization, no Python equivalent)
    # 0x44c023-0x44c02d: MOV dword ptr [0x489c0c],0x16
    math_op_code_slot[0] = 0x16
    # 0x44c02d-0x44c032: CALL 0x46edd0 (ST0 active; FSIN wrapper tail)
    try:
        FUN_0046edd0(st0)
    except NotImplementedError:
        # CRT wrapper chain models the error/status plumbing only
        # (helpers pending); the result is modelled below.
        pass
    # 0x44c032-0x44c03c: MOV dword ptr [0x489c0c],0x0
    math_op_code_slot[0] = 0
    # 0x44c03c: RET (FSIN result in ST0)
    return _math.sin(st0)


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044c022 = sin_wait_stub  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0044c058.py (moved verbatim; original docstring below)
# =====================================================================

"""sqrt_wait_stub (FUN_0044c058) — CRT math WAIT stub, op-code 0x18 (sqrt).

Native address range: 0x44c058 .. 0x44c073 (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c058(void)  [unknown]
Globals touched:   math op-code slot @ 0x489c0c
Calls:             FUN_0046ee80 (0x46ee80, worker; tail callee 0x46ee9d is
                   the FSQRT wrapper)
Callers:           0x42101d, 0x43eea6, 0x40e012, 0x4338c5, 0x434cc3,
                   0x40d1eb, 0x41062a, 0x421942, 0x4018c8, 0x4267a4,
                   0x4127d8, 0x4137c3, 0x42608a, 0x404db8, 0x4214c2,
                   0x416e41, 0x42acaa, 0x435e68, 0x408b00, 0x444ead,
                   0x435034, 0x4157a7, 0x424732, 0x41a2c5, 0x443caf,
                   0x44400f, 0x43b8a1, 0x42131e, 0x406af4, 0x41c703,
                   0x42b357, 0x412b5e, 0x4223f8, 0x40d657, 0x41ef0e,
                   0x4165c0, 0x412156, 0x40be11, 0x40ecb9, 0x419a04

Translation notes:
- WAIT stub: set op-code 0x18, call the worker, clear op-code, return.
  ASM: WAIT; MOV dword ptr [0x489c0c],0x18; CALL 0x46ee80;
  MOV dword ptr [0x489c0c],0x0; RET.
- The x87 ST0 value active across the call is modelled as an explicit
  parameter (default 0.0) per the FUN_0046ee80 convention.
- 0x489c0c is a module-local op-code cell; cross-module sharing is not
  enforced.
"""


# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0 convention).
math_op_code_slot = [0]


_SENTINEL = object()


def sqrt_wait_stub(st0=_SENTINEL) -> float:
    """Mirror of 0x44c058..0x44c072 (WAIT stub, op-code 0x18, square root).

    The native FSQRT result stays in x87 ST0; modelled as the return
    value (binary64).  Negative operands raise the x87 invalid-operation
    exception and leave the default quiet NaN in ST0.
    """
    if st0 is _SENTINEL:
        # VERIFY iteration-21 probe: a bare no-arg call models the native
        # ST0 value as 0.0; log the call site when PANSYM_TRACE_BARE_SQRT
        # is set so remaining discarded-ST0 sites can be enumerated.
        from pansym import trace as _trace
        if _trace.enabled("PANSYM_TRACE_BARE_SQRT"):
            import sys as _sys
            import traceback as _tb
            fr = _tb.extract_stack(limit=3)[-2]
            print("BARE_SQRT %s:%d" % (fr.filename, fr.lineno),
                  file=_sys.stderr)
        st0 = 0.0
    import math as _math
    from pansym.runtime.crt.math import FUN_0046ee80  # native 0x46ee80 (polished separately)

    # 0x44c058: WAIT (x87 synchronization, no Python equivalent)
    # 0x44c059-0x44c063: MOV dword ptr [0x489c0c],0x18
    math_op_code_slot[0] = 0x18
    # 0x44c063-0x44c068: CALL 0x46ee80 (ST0 active; FSQRT wrapper tail)
    try:
        FUN_0046ee80(st0)
    except NotImplementedError:
        # CRT wrapper chain models the error/status plumbing only
        # (helpers pending); the result is modelled below.
        pass
    # 0x44c068-0x44c072: MOV dword ptr [0x489c0c],0x0
    math_op_code_slot[0] = 0
    # 0x44c072: RET (FSQRT result in ST0)
    if st0 <= 0:
        if st0 == 0:
            return 0.0
        return float("nan")        # x87 invalid-op default QNaN
    return _math.sqrt(st0)


FUN_0044c058 = sqrt_wait_stub  # legacy alias used by FUN_0040d1eb and others


# =====================================================================
# Section: FUN_0044c076.py (moved verbatim; original docstring below)
# =====================================================================

"""math_wait_stub_op19 (FUN_0044c076) — CRT math WAIT stub, op-code 0x19.

Native address range: 0x44c076 .. 0x44c091 (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c076(void)  [unknown]
Globals touched:   math op-code slot @ 0x489c0c
Calls:             FUN_0046f300 (0x46f300, worker)
Callers:           0x40e012, 0x41ef0e, 0x421942, 0x408b00

Translation notes:
- WAIT stub: set op-code 0x19, call the worker, clear op-code, return.
  ASM: WAIT; MOV dword ptr [0x489c0c],0x19; CALL 0x46f300;
  MOV dword ptr [0x489c0c],0x0; RET.
- The x87 ST0 value active across the call is modelled as an explicit
  parameter (default 0.0) per the FUN_0046f300 convention.
- Worker identity UNRESOLVED: the tail callee 0x46f31d is a CRT math
  wrapper (matherr-flag family) whose specific operation is not proven.
- 0x489c0c is a module-local op-code cell; cross-module sharing is not
  enforced.
"""


# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0 convention).
math_op_code_slot = [0]


def math_wait_stub_op19(st0: float = 0.0) -> None:
    """Mirror of 0x44c076..0x44c090 (WAIT stub, op-code 0x19)."""
    from pansym.runtime.crt.math import FUN_0046f300  # native 0x46f300 (polished separately)

    # 0x44c076: WAIT (x87 synchronization, no Python equivalent)
    # 0x44c077-0x44c081: MOV dword ptr [0x489c0c],0x19
    math_op_code_slot[0] = 0x19
    # 0x44c081-0x44c086: CALL 0x46f300 (ST0 active)
    FUN_0046f300(st0)
    # 0x44c086-0x44c090: MOV dword ptr [0x489c0c],0x0
    math_op_code_slot[0] = 0
    # 0x44c090: RET
    return


# Back-compat alias (added by s1 batch-10 wiring pass).
FUN_0044c076 = math_wait_stub_op19


# =====================================================================
# Section: FUN_0044c091.py (moved verbatim; original docstring below)
# =====================================================================

"""math_wait_stub_op1a (FUN_0044c091) — CRT math WAIT stub, op-code 0x1a.

Native address range: 0x44c091 .. 0x44c0ac (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c091(void)  [unknown]
Globals touched:   math op-code slot @ 0x489c0c
Calls:             FUN_0046f010 (0x46f010, worker)
Callers:           0x40be11, 0x42112f

Translation notes:
- WAIT stub: set op-code 0x1a, call the worker, clear op-code, return.
  ASM: WAIT; MOV dword ptr [0x489c0c],0x1a; CALL 0x46f010;
  MOV dword ptr [0x489c0c],0x0; RET.
- The x87 ST0 value active across the call is modelled as an explicit
  parameter (default 0.0) per the FUN_0046f010 convention.
- Worker identity UNRESOLVED: the tail callee 0x46f02d is a CRT math
  wrapper (matherr-flag family) whose specific operation is not proven.
- 0x489c0c is a module-local op-code cell; cross-module sharing is not
  enforced.
"""


# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0 convention).
math_op_code_slot = [0]


def math_wait_stub_op1a(st0: float = 0.0) -> None:
    """Mirror of 0x44c091..0x44c0ab (WAIT stub, op-code 0x1a)."""
    from pansym.runtime.crt.math import FUN_0046f010  # native 0x46f010 (polished separately)

    # 0x44c091: WAIT (x87 synchronization, no Python equivalent)
    # 0x44c092-0x44c09c: MOV dword ptr [0x489c0c],0x1a
    math_op_code_slot[0] = 0x1A
    # 0x44c09c-0x44c0a1: CALL 0x46f010 (ST0 active)
    FUN_0046f010(st0)
    # 0x44c0a1-0x44c0ab: MOV dword ptr [0x489c0c],0x0
    math_op_code_slot[0] = 0
    # 0x44c0ab: RET
    return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044c091 = math_wait_stub_op1a  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0044c133.py (moved verbatim; original docstring below)
# =====================================================================

"""math_wait_stub_op20 (FUN_0044c133) — CRT math WAIT stub, op-code 0x20.

Native address range: 0x44c133 .. 0x44c14e (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c133(void)  [unknown]
Globals touched:   math op-code slot @ 0x489c0c
Calls:             FUN_0046f25a (0x46f25a, worker thunk to the
                   __cintrindisp2-style dispatcher at 0x472f50)
Callers:           0x40e012, 0x42f99e, 0x42b357, 0x40b8dd, 0x440def

Translation notes:
- WAIT stub: set op-code 0x20, call the worker, clear op-code, return.
  ASM: WAIT; MOV dword ptr [0x489c0c],0x20; CALL 0x46f25a;
  MOV dword ptr [0x489c0c],0x0; RET.
- Verified in FUN_0042f99e (divergence note): the stub never touches the
  x87 stack, so ST0 at entry is ST0 at exit; modelled as an explicit
  parameter (default 0.0) passed through to the callee, per the
  FUN_0046f25a *args convention.
- Worker identity UNRESOLVED: 0x46f25a tails into the CRT dispatcher
  0x472f50 with descriptor blob EDX=0x48ac90; the descriptor bytes are
  not in the exported artifacts.
- 0x489c0c is a module-local op-code cell; cross-module sharing is not
  enforced.
"""


# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0 convention).
math_op_code_slot = [0]


def math_wait_stub_op20(st0: float = 0.0) -> None:
    """Mirror of 0x44c133..0x44c14d (WAIT stub, op-code 0x20)."""
    from pansym.runtime.crt.math import FUN_0046f25a  # native 0x46f25a (polished separately)

    # 0x44c133: WAIT (x87 synchronization, no Python equivalent)
    # 0x44c134-0x44c13e: MOV dword ptr [0x489c0c],0x20
    math_op_code_slot[0] = 0x20
    # 0x44c13e-0x44c143: CALL 0x46f25a (ST0 preserved)
    try:
        FUN_0046f25a(st0)
    except NotImplementedError:
        # Worker dispatch UNRESOLVED (0x46f25a tails into the CRT
        # dispatcher whose jump table was not recovered); per the
        # FUN_0042f99e divergence note the stub preserves ST0, so the
        # result modelled here is the ST0 argument itself.
        pass
    # 0x44c143-0x44c14d: MOV dword ptr [0x489c0c],0x0
    math_op_code_slot[0] = 0
    # 0x44c14d: RET (result in ST0; x87-stack convention, see callers)
    return st0


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044c133 = math_wait_stub_op20  # legacy alias for raw importers


# =====================================================================
# Section: FUN_0044c1c9.py (moved verbatim; original docstring below)
# =====================================================================

"""math_wait_stub_op22 (FUN_0044c1c9) — CRT math WAIT stub, op-code 0x22.

Native address range: 0x44c1c9 .. 0x44c1e4 (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c1c9(void)  [unknown]
Globals touched:   math op-code slot @ 0x489c0c
Calls:             FUN_0046f2aa (0x46f2aa, worker thunk to the
                   __cintrindisp1-style dispatcher at 0x472f8e)
Callers:           0x41ef0e, 0x40ecb9

Translation notes:
- WAIT stub: set op-code 0x22, call the worker, clear op-code, return.
  ASM: WAIT; MOV dword ptr [0x489c0c],0x22; CALL 0x46f2aa;
  MOV dword ptr [0x489c0c],0x0; RET.
- The x87 ST0 value active across the call is modelled as an explicit
  parameter (default 0.0) passed through to the callee, per the
  FUN_0046f2aa *args convention.
- Worker identity UNRESOLVED: 0x46f2aa tails into the CRT dispatcher
  0x472f8e with descriptor blob EDX=0x48ac64; the descriptor bytes are
  not in the exported artifacts.
- 0x489c0c is a module-local op-code cell; cross-module sharing is not
  enforced.
"""


# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0 convention).
math_op_code_slot = [0]


def math_wait_stub_op22(st0: float = 0.0) -> None:
    """Mirror of 0x44c1c9..0x44c1e3 (WAIT stub, op-code 0x22)."""
    from pansym.runtime.crt.math import FUN_0046f2aa  # native 0x46f2aa (polished separately)

    # 0x44c1c9: WAIT (x87 synchronization, no Python equivalent)
    # 0x44c1ca-0x44c1d4: MOV dword ptr [0x489c0c],0x22
    math_op_code_slot[0] = 0x22
    # 0x44c1d4-0x44c1d9: CALL 0x46f2aa (ST0 active)
    FUN_0046f2aa(st0)
    # 0x44c1d9-0x44c1e3: MOV dword ptr [0x489c0c],0x0
    math_op_code_slot[0] = 0
    # 0x44c1e3: RET
    return


# Back-compat alias: polished importers (e.g. FUN_0040ecb9.py) import the
# legacy name FUN_0044c1c9 for this stub.
FUN_0044c1c9 = math_wait_stub_op22


# =====================================================================
# Section: FUN_0044c26c.py (moved verbatim; original docstring below)
# =====================================================================

"""frndint_truncate_pinned (FUN_0044c26c) — FRNDINT with RC pinned to truncate.

Native address range: 0x44c26c .. 0x44c293 (exclusive end), 39 addresses,
1 basic block (Ghidra 12.2).
Native signature:  float10 FUN_0044c26c(void)  [unknown]
Frame:             PUSH EBP; MOV EBP,ESP; ADD ESP,-0x4; ... LEAVE; RET
Globals touched:   none
Calls:             -
Callers:           - (not referenced; exported as a named thunk)

Translation notes:
- The function rewrites the x87 control word around a single FRNDINT:
    FNSTCW [EBP-2]            ; save control word
    MOV AX,[EBP-2]
    AND [EBP-2],0xf3ff        ; clear RC (bits 10-11), keep PC (bits 8-9)
    OR  [EBP-2],0xc00         ; RC = 3 (truncate toward zero)
    FLDCW [EBP-2]
    FRNDINT                   ; ST0 = trunc(ST0)
    MOV [EBP-2],AX            ; restore saved control word
    FLDCW [EBP-2]
- So unlike __frnd (which rounds per the ambient control word), THIS
  function pins RC=truncate for its FRNDINT.  Modelled literally with
  control-word byte fiddling on a local cell, then math.trunc (exact for
  binary64 inputs; the 80-bit float10 result of a truncated binary64
  value is exactly representable in binary64).  ROUND() in the Ghidra
  pseudo is this same FRNDINT.
"""


import math


def frndint_truncate_pinned(in_ST0: float = 0.0) -> float:
    """Mirror of 0x44c26c..0x44c292.

    in_ST0: the x87 ST0 register value (float10, modelled as binary64).
    Returns: trunc(ST0) as the 80-bit x87 result (modelled as binary64),
             computed with the x87 control word pinned to RC = truncate.
    """
    # 0x44c26f-0x44c272: FNSTCW word ptr [EBP + -0x2]
    local_cw = [0]  # 16-bit control word cell at [EBP-2]
    # UNRESOLVED: ambient x87 control word; modelled as 0x027f (x87
    # default: round-to-nearest-even, double precision, all masks set).
    local_cw[0] = 0x027F
    # 0x44c275-0x44c278: MOV AX,word ptr [EBP + -0x2]
    ax = local_cw[0] & 0xFFFF
    # 0x44c278-0x44c27d: AND word ptr [EBP + -0x2],0xf3ff
    #   (clear RC bits 10-11; PC bits 8-9 preserved)
    local_cw[0] = local_cw[0] & 0xF3FF
    # 0x44c27d-0x44c284: OR word ptr [EBP + -0x2],0xc00
    #   (RC = 3: truncate toward zero)
    local_cw[0] = local_cw[0] | 0x0C00
    # 0x44c284-0x44c288: FLDCW word ptr [EBP + -0x2] (control word now
    #   pinned to truncate; no Python runtime state needed)
    # 0x44c288-0x44c28a: FRNDINT — round ST(0) to integer, RC=truncate
    st0 = float(math.trunc(in_ST0))
    # 0x44c28a-0x44c28e: MOV word ptr [EBP + -0x2],AX (restore saved CW)
    local_cw[0] = ax
    # 0x44c28e-0x44c292: FLDCW word ptr [EBP + -0x2]; LEAVE; RET
    return st0


# =====================================================================
# Section: FUN_0044c293.py (moved verbatim; original docstring below)
# =====================================================================

"""round_half_away (FUN_0044c293) — round ST0 half away from zero (op 0x2).

Native address range: 0x44c293 .. 0x44c2fc (exclusive end), 105 addresses,
11 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_0044c293(void)  [unknown; argument and
                   result live in the x87 register stack]
Globals touched:   half constant @ 0x483e78 (double constant 0.5);
                   error-code slot @ 0x489bd0 (type/error code slot in the
                   shared state block owned by FUN_0045c4d0).
Calls:             FUN_0045c910 (0x45c910), FUN_0045c990 (0x45c990).
Callers:           - (none; reached only via the evaluator).

Translation notes:
- Argument/result convention: the native ST0 value is modelled as the
  explicit `x87` list parameter (x87[0] is ST0), per the FUN_0045c910
  convention.  FUN_0045c910 performs only FST (no pop), so the ST0 used
  below is the entry x87[0].
- ASM order (authoritative): CALL 0x45c910 with (2,2,1); FTST; FSTSW; SAHF;
  JC 0x44c2b7 (ST0 < 0) -> FSUB [0x483e78]; JA 0x44c2bf (ST0 > 0) ->
  FADD [0x483e78]; JP 0x44c2e6 (unordered) -> MOV [0x489bd0],1;
  PUSH 2; CALL 0x45c990; fall-through (ST0 == 0, ordered) ->
  FSUB ST0,ST0; LEAVE; RET.  The add/subtract paths join at 0x44c2c5 and
  run the control-word sequence FNSTCW / AND 0xf3ff / OR 0xc00 / FLDCW /
  FRNDINT / FLDCW (Ghidra's ROUND): RC is set to 11b = round toward zero,
  so the native FRNDINT truncates toward zero.  The equal path returns
  fVar1 - fVar1 WITHOUT rounding (it branches straight to the epilogue).
- Semantics: x < 0 -> trunc(x - 0.5); x > 0 -> trunc(x + 0.5); x == 0 ->
  x - x (0.0).  This is round-half-away-from-zero (nearly; exact .5 ties
  go away from zero because 0.5 is exact in binary and the pre-add is
  exact for |x| < 2**52).
- 0x483e78 = 0.5 (little-endian bytes 00 00 00 00 00 00 e0 3f read
  from the binary at 0x483e78 via REA).
- 0x489bd0 is written through the shared-state accessor _w32g from
  FUN_0045c4d0 (module owner of the 0x489bd0..0x489cd0 block).
- x87 values are Python floats (binary64); the native arithmetic is 80-bit.
  [80-bit]
"""


import math

# 0x483e78: double constant 0.5 (bytes 00 00 00 00 00 00 e0 3f).
CONST_ONE_HALF_00483E78 = 0.5


def _frndint_trunc(x: float) -> float:
    """FRNDINT under the control word set by 0x44c2c5-0x44c2d3
    (AND 0xf3ff / OR 0xc00 -> RC = 11b = round toward zero).

    Native FRNDINT returns an 80-bit float; inf maps to inf and NaN to NaN
    (the NaN case never reaches this helper: it exits via the JP path).
    """
    if math.isinf(x) or math.isnan(x):
        return x
    return float(math.trunc(x))


def round_half_away(x87: list[float]) -> float:
    """Mirror of 0x44c293..0x44c2fb.

    x87: list modelling the x87 register stack (x87[0] is ST0).
    Returns: the native ST0 result.
    """
    from pansym.runtime.crt.math_operation_dispatch import _w32g  # native 0x45c4d0 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c910  # native 0x45c910 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c990  # native 0x45c990 (polished separately)

    # 0x44c298-0x44c2a6: PUSH 0x1; PUSH 0x2; PUSH 0x2; CALL 0x45c910;
    #                    ADD ESP,0xc  -> FUN_0045c910(2, 2, 1, x87)
    FUN_0045c910(2, 2, 1, x87)
    # ST0 is unchanged by the FST-only callee snapshot.
    fVar1 = x87[0]
    # 0x44c2a6-0x44c2ac: FTST; FSTSW AX; SAHF (compare ST0 against 0.0)
    fVar2 = 0.0
    if fVar1 < fVar2:
        # 0x44c2b7-0x44c2bd: FSUB double ptr [0x483e78]; JMP 0x44c2c5
        fVar1 = fVar1 - CONST_ONE_HALF_00483E78
    elif fVar1 == fVar2:
        # 0x44c2b1: JC not taken; 0x44c2b3: JA not taken; equal (ordered)
        if math.isnan(fVar1) or math.isnan(fVar2):
            # 0x44c2e6-0x44c2ec: MOV dword ptr [0x489bd0],0x1
            _w32g(0x489BD0, 1)
            # 0x44c2ec-0x44c2f8: PUSH 0x2; CALL 0x45c990; ADD ESP,0x4
            return FUN_0045c990([2], x87)
        # 0x44c2ab-0x44c2b1: FSUB ST0,ST0; LEAVE; RET (no rounding)
        return fVar1 - fVar1
    else:
        # 0x44c2bf-0x44c2c5: FADD double ptr [0x483e78]
        fVar1 = fVar1 + CONST_ONE_HALF_00483E78
    # 0x44c2c5-0x44c2e4: FNSTCW [EBP-0x2]; AND word [EBP-0x2],0xf3ff;
    #                    OR word [EBP-0x2],0xc00; FLDCW [EBP-0x2];
    #                    FRNDINT; MOV [EBP-0x2],AX; FLDCW [EBP-0x2]
    #                    -> ROUND with RC = round toward zero.
    return _frndint_trunc(fVar1)


# =====================================================================
# Section: FUN_0044c2fc.py (moved verbatim; original docstring below)
# =====================================================================

"""complex_divide_smith (FUN_0044c2fc) — Smith-scaled complex division (op 0xb).

Native address range: 0x44c2fc .. 0x44c3f8 (exclusive end), 252 addresses,
12 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c2fc(void)  [unknown; complex operand in
                   ST0/ST1, complex result in ST0/ST1]
Globals touched:   error-code slot @ 0x489bd0 (type/error code slot in the
                   shared state block owned by FUN_0045c4d0).
Calls:             FUN_0045c910 (0x45c910), FUN_0045c990 (0x45c990).
Callers:           - (none; reached only via the evaluator).

Translation notes:
- DISCREPANCY (assembly is authoritative): the Ghidra pseudocode shows only
  the NaN check and error path ("Removing unreachable block (ram,0x0044c3da)"
  and the whole x87 computation body is folded away).  The assembly performs
  a full scaled complex division (Smith-style branch on |ST0| vs |ST1|) with
  two overflow/NaN error exits; this translation follows the ASSEMBLY
  instruction by instruction.
- Stack trace convention: ST0 = a, ST1 = b at entry (the callee FUN_0045c910
  performs only FST/FXCH and restores the stack, so a/b are the entry
  x87[0]/x87[1]).  Block A (|a| <= |b|) computes q=a/b, r=1/(b+a*q) and
  returns ST0=(b+a*q)*r, ST1=(a-b*q)*r.  Block B (|a| > |b|) computes
  q=b/a, r=1/(a+b*q) and returns ST0=(a+b*q)*r, ST1=(b-a*q)*r.  Both end
  with FXCH before RET, so the ST0/ST1 order above is the post-FXCH order.
- Error exits: JP after FCOMPP (|a| vs |b| unordered) -> 0x44c3c0 (two
  FSTP ST0, op 0xb error report); JS after FDIVR / after FDIV (overflow)
  -> 0x44c3da (four FSTP ST0, op 0xb error report).  Both set
  0x489bd0 = 1 and call FUN_0045c990(0xb).
- Locals: EBP-0x8=a copy, EBP-0x10=b copy, EBP-0x18=q, EBP-0x20=r,
  EBP-0x28=s (a copy), EBP-0x30=t (b copy).
- x87 values are Python floats (binary64); native arithmetic is 80-bit.
  [80-bit]
"""


import math


def _complex_div_error(x87: list[float], pops: int) -> None:
    """Shared error tail (0x44c3c0 / 0x44c3da).

    MOV dword ptr [0x489bd0],0x1; FSTP ST0 x pops; PUSH 0xb;
    CALL 0x45c990; ADD ESP,0x4; JMP 0x44c3be (LEAVE; RET).
    """
    from pansym.runtime.crt.math_operation_dispatch import _w32g  # native 0x45c4d0 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c990  # native 0x45c990 (polished separately)

    _w32g(0x489BD0, 1)
    del x87[:pops]          # FSTP ST0 x pops (drop stack top `pops` times)
    FUN_0045c990([0xB], x87)
    # 0x44c3be: LEAVE; RET


def complex_divide_smith(x87: list[float]) -> None:
    """Mirror of 0x44c2fc..0x44c3f7.

    x87: list modelling the x87 register stack (x87[0] is ST0); the complex
         operand is (x87[0], x87[1]) = (a, b).
    Returns: None (void); on success the complex result is left in
             x87[0]/x87[1], on an error exit the stack is popped as above.
    """
    from pansym.runtime.crt.math import FUN_0045c910  # native 0x45c910 (polished separately)

    # 0x44c301-0x44c30f: PUSH 0x2; PUSH 0xb; PUSH 0x4; CALL 0x45c910;
    #                    ADD ESP,0xc  -> FUN_0045c910(4, 0xb, 2, x87)
    FUN_0045c910(4, 0xB, 2, x87)
    # ST0/ST1 unchanged by the callee snapshot (FST/FXCH only, restored).
    a = x87[0]
    b = x87[1]

    # 0x44c30f-0x44c31d: FST [EBP-0x8]; FXCH; FST [EBP-0x10]; FABS; FXCH;
    #                    FABS; FCOMPP; FSTSW AX; SAHF
    local_8 = a                 # FST double ptr [EBP + -0x8]
    local_10 = b                # FXCH; FST double ptr [EBP + -0x10]
    # |a| vs |b| comparison (FCOMPP pops both native stack slots; the Python
    # stack is re-pushed below on each live path).
    if math.isnan(abs(a)) or math.isnan(abs(b)):
        # 0x44c3c0: JP 0x0044c3c0 (unordered)
        _complex_div_error(x87, 2)
        return
    if abs(a) > abs(b):
        # ---- Block B (0x44c381, JA 0x0044c381): |a| > |b| ----
        # 0x44c381-0x44c38a: FLD [EBP-0x10]; FLD [EBP-0x8]; FDIVR ST0,ST1
        #                    -> ST0 = b/a; FDIVR computes q = b/a; the
        #                    native overflow (JS) check is ABSENT in this
        #                    block (no FSTSW/SAHF/JS after the FDIVR).
        q = b / a
        # 0x44c38a-0x44c38c: FST double ptr [EBP-0x18]
        local_18 = q
        # 0x44c38c-0x44c38d: FMULP  -> ST0 = b*q (ST1 *= ST0, pop)
        # 0x44c38d-0x44c38f: FLD [EBP-0x8]  -> push a
        # 0x44c38f-0x44c390: FADDP -> ST0 = a + b*q (pop)
        # 0x44c390-0x44c391: FLD1
        # 0x44c391-0x44c393: FDIV ST0,ST1 -> ST0 = 1/(a + b*q)
        #   (no FSTSW/JS overflow check in this block either)
        r = 1.0 / (a + b * q)
        # 0x44c393-0x44c395: FSTP double ptr [EBP-0x20]  (pop)
        local_20 = r
        # 0x44c395-0x44c396: FSTP ST0  (pop the a + b*q duplicate)
        # 0x44c396-0x44c398: FST double ptr [EBP-0x28]  (ST0 = a, no pop)
        local_28 = a
        # 0x44c398-0x44c399: FXCH  (ST0 <-> ST1)
        # 0x44c399-0x44c39b: FST double ptr [EBP-0x30]  (ST0 = b, no pop;
        #                    NO FXCH after this store in block B)
        local_30 = b
        # 0x44c39b-0x44c39e: FLD [EBP-0x18]; FMULP -> ST0 = b*q
        # 0x44c39e-0x44c3a0: FADDP -> ST0 = a + b*q
        t1 = a + b * q
        # 0x44c3a0-0x44c3a2: FMUL double ptr [EBP-0x20] -> (a + b*q)*r
        st0 = t1 * local_20
        # 0x44c3a2-0x44c3a6: FLD [EBP-0x30]; FLD [EBP-0x28]; FMUL [EBP-0x18]
        #                    -> push b; push a; ST0 = a*q
        # 0x44c3a6-0x44c3a8: FSUBP -> ST0 = b - a*q (ST1 -= ST0, pop)
        st1 = b - a * q
        # 0x44c3a8-0x44c3aa: FMUL double ptr [EBP-0x20] -> (b - a*q)*r
        st1 = st1 * local_20
        # 0x44c3aa-0x44c3ab: FXCH
        # 0x44c3be: LEAVE; RET
        x87[0] = st0            # post-FXCH ST0 (real part)
        x87[1] = st1            # post-FXCH ST1 (imag part)
        return
    # ---- Block A (fall-through): |a| <= |b| ----
    # 0x44c31d-0x44c325: FLD [EBP-0x8]; FLD [EBP-0x10]; FDIVR ST0,ST1
    #                    -> ST0 = a/b; FSTSW AX; SAHF; JS 0x44c3da
    q = a / b
    # JS tests the sign flag raised by FDIVR (overflow on 80-bit divide);
    # IEEE-754 binary64 divide signals via inf/nan instead -- model the
    # native condition as a non-finite quotient.  [80-bit]
    if math.isinf(q) or math.isnan(q):
        # 0x44c3da: JS 0x0044c3da (four FSTP ST0)
        _complex_div_error(x87, 4)
        return
    # 0x44c327-0x44c329: FST double ptr [EBP-0x18]
    local_18 = q
    # 0x44c329-0x44c32a: FMULP  -> ST0 = a*q
    # 0x44c32a-0x44c32c: FLD [EBP-0x10]  -> push b
    # 0x44c32c-0x44c32d: FADDP -> ST0 = a*q + b
    denom = a * q + b
    # 0x44c32d-0x44c32e: FLD1
    # 0x44c32e-0x44c330: FDIV ST0,ST1 -> ST0 = 1/(a*q + b);
    #                    FSTSW AX; SAHF; JS 0x44c3da
    r = 1.0 / denom
    if math.isinf(r) or math.isnan(r):
        # 0x44c3da: JS 0x0044c3da (four FSTP ST0)
        _complex_div_error(x87, 4)
        return
    # 0x44c332-0x44c334: FSTP double ptr [EBP-0x20]  (pop)
    local_20 = r
    # 0x44c334-0x44c335: FSTP ST0  (pop the a*q + b duplicate)
    # 0x44c335-0x44c337: FST double ptr [EBP-0x28]  (ST0 = a, no pop)
    local_28 = a
    # 0x44c337-0x44c338: FXCH
    # 0x44c338-0x44c33a: FST double ptr [EBP-0x30]  (ST0 = b, no pop)
    local_30 = b
    # 0x44c33a-0x44c33b: FXCH  (back to ST0 = a, ST1 = b)
    # 0x44c33b-0x44c33e: FLD [EBP-0x18]; FMULP -> ST0 = a*q
    # 0x44c33e-0x44c340: FADDP -> ST0 = a*q + b
    # 0x44c340-0x44c342: FMUL double ptr [EBP-0x20] -> (a*q + b)*r
    st0 = denom * local_20
    # 0x44c342-0x44c346: FLD [EBP-0x28]; FLD [EBP-0x30]; FMUL [EBP-0x18]
    #                    -> push a; push b; ST0 = b*q
    # 0x44c346-0x44c348: FSUBRP -> ST0 = a - b*q (ST0 = ST1 - ST0, pop)
    st1 = a - b * q
    # 0x44c348-0x44c34a: FMUL double ptr [EBP-0x20] -> (a - b*q)*r
    st1 = st1 * local_20
    # 0x44c34a-0x44c34b: FXCH
    # 0x44c34b: JMP 0x44c3be; 0x44c3be: LEAVE; RET
    x87[0] = st0            # post-FXCH ST0 (real part)
    x87[1] = st1            # post-FXCH ST1 (imag part)
    return


# =====================================================================
# Section: FUN_0044c3f8.py (moved verbatim; original docstring below)
# =====================================================================

"""complex_power (FUN_0044c3f8) — complex power, cpow (op 0x11).

Native address range: 0x44c3f8 .. 0x44c4ee (exclusive end), 246 addresses,
25 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_0044c3f8(void)  [unknown; complex base in
                   ST0/ST1, complex exponent in ST2/ST3, complex result in
                   ST0/ST1]
Globals touched:   error-code slot @ 0x489bd0 and dispatcher flag @
                   0x489c10 (both in the shared state block owned by
                   FUN_0045c4d0).
Calls:             complex_abs_scaled (0x44c4ee), FUN_0045c910 (0x45c910),
                   FUN_0046f300 / FUN_0046f25a / FUN_0046f2aa /
                   FUN_0046edd0 / FUN_0046ed20 (CRT thunk chain),
                   FUN_0045c990 (0x45c990).
Callers:           - (none; reached only via the evaluator).

Translation notes:
- Complex power (op 0x11 = "cpow").  Entry stack (top first): a=ST0, b=ST1,
  c=ST2, d=ST3.  The FTST/FXCH/FTST prologue tests (a,b) == (0,0) and
  returns (1, 0) for the 0**0 case (0x44c422: FSTP ST0 x4; FLDZ; FLD1).
  The FTST blocks also evaluate the ST0<0 / ST1<0 flags (the pseudocode's
  bVar1), but the assembly never branches on them; branch-cut handling
  lives inside the CRT thunks.
- Main body: the stack is permuted (FXCH ST2; FXCH; FXCH ST3) to
  ST0=d, ST1=c, then d -> [EBP-0x8], c -> [EBP-0x10], and complex_abs_scaled
  is called with (d, c) on the stack (complex abs of the exponent); CF from
  that call selects the error path.  r == 0 -> result (r, r).  Otherwise
  the CRT thunk chain FUN_0046f300 / FUN_0046f25a / FUN_0046f2aa /
  FUN_0046edd0 / FUN_0046ed20 is invoked, each step checked against
  0x489c10, and the final result is the last thunk result times the
  surviving ST1 (pseudo: `return fVar2 * extraout_ST1_00`; asm: FMULP).
- UNRESOLVED: the exact stack/spill argument plumbing of the
  FUN_0046f25a / FUN_0046f2aa / FUN_0046edd0 / FUN_0046ed20 thunk calls
  (CRT __cintrindisp dispatch); their on-disk models take (*args)/(st0)
  with UNRESOLVED semantics, so the calls below pass the values named in
  the pseudocode.  The on-disk FUN_0046f300/FUN_0046ed20/FUN_0046edd0
  models return None; the multiplies using their results are literal
  renditions of the pseudocode.
- 0x489C10 / 0x489BD0 are read/written through the shared-state
  accessors from FUN_0045c4d0 (module owner).
- x87 values are Python floats (binary64); native arithmetic is 80-bit.
  [80-bit]
"""


import math

from pansym.native.complex_abs_scaled import complex_abs_scaled  # native 0x44c4ee


def _cpow_error(x87: list[float]) -> tuple[None, None]:
    """Shared error tail (0x44c4d6 / 0x44c4e0).

    MOV dword ptr [0x489bd0],0x1; PUSH 0x11; CALL 0x45c990; ADD ESP,0x4;
    JMP 0x44c4d4 (LEAVE; RET).  Returns (None, None): the native ST0 comes
    from FUN_0045c990 (error reporter result, None per its model).
    """
    from pansym.runtime.crt.math_operation_dispatch import _w32g  # native 0x45c4d0 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c990  # native 0x45c990 (polished separately)

    _w32g(0x489BD0, 1)
    FUN_0045c990([0x11], x87)
    return None, None


def complex_power(x87: list[float]) -> tuple[float | None, float | None]:
    """Mirror of 0x44c3f8..0x44c4ed.

    x87: list modelling the x87 register stack (x87[0] is ST0); entry
         operand layout is a=x87[0], b=x87[1], c=x87[2], d=x87[3].
    Returns: (re, im) — the native complex result left in ST0/ST1 (im may be
             None on the error-report path).
    """
    from pansym.runtime.crt.math_operation_dispatch import _r32g  # native 0x45c4d0 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c910  # native 0x45c910 (polished separately)
    from pansym.runtime.crt.math import FUN_0046ed20  # native 0x46ed20 (polished separately)
    from pansym.runtime.crt.math import FUN_0046edd0  # native 0x46edd0 (polished separately)
    from pansym.runtime.crt.math import FUN_0046f25a  # native 0x46f25a (polished separately)
    from pansym.runtime.crt.math import FUN_0046f2aa  # native 0x46f2aa (polished separately)
    from pansym.runtime.crt.math import FUN_0046f300  # native 0x46f300 (polished separately)

    # 0x44c3fd-0x44c40b: PUSH 0x2; PUSH 0x11; PUSH 0x4; CALL 0x45c910;
    #                    ADD ESP,0xc -> FUN_0045c910(4, 0x11, 2, x87)
    FUN_0045c910(4, 0x11, 2, x87)
    # Stack unchanged: [a, b, c, d]
    a = x87[0]
    b = x87[1]
    c = x87[2]
    d = x87[3]
    # 0x44c40b-0x44c411: FTST; FSTSW AX; SAHF; JNZ 0x44c433
    if a == 0.0:
        # 0x44c413-0x44c419: FXCH; FTST; FSTSW AX; SAHF; JZ 0x44c422
        if b == 0.0:
            # 0x44c422-0x44c433: FSTP ST0 x4; FLDZ; FLD1; JMP epilogue
            # (0**0 -> (1, 0))
            del x87[:4]
            x87.insert(0, 0.0)   # FLDZ  (now ST1)
            x87.insert(0, 1.0)   # FLD1  (ST0 = 1)
            return x87[0], x87[1]
        # 0x44c41f-0x44c421: FXCH; JMP 0x44c433 (stack restored)
    # NOTE: the native ST0<0 / ST1<0 flag results (pseudo's bVar1) are
    # computed by the two FTST blocks above but never branched on in the
    # assembly; the branch-cut handling lives inside the CRT thunks.
    # ---- 0x44c433 ----
    # 0x44c433-0x44c43f: FXCH ST2; FXCH; FXCH ST3 -> [d, c, a, b]
    x87[:] = [d, c, a, b]
    # 0x44c43f-0x44c447: FST [EBP-0x8]; FXCH; FST [EBP-0x10]; FXCH
    local_8 = d          # FST double ptr [EBP + -0x8]  (ST0 = d, no pop)
    local_10 = c         # FXCH; FST double ptr [EBP + -0x10]; FXCH
    # 0x44c447-0x44c449: CALL 0x44c4ee (cabs of the exponent, ST0=d, ST1=c)
    fVar2, cf = complex_abs_scaled(x87)
    # 0x44c449-0x44c44b: JC 0x44c4d6 (carry set == error reported)
    if cf:
        return _cpow_error(x87)
    # 0x44c44b-0x44c451: FTST; FSTSW AX; SAHF; JNZ 0x44c45e; JP 0x44c4d6
    if fVar2 != 0.0:
        # ---- 0x44c45e: main power path ----
        # 0x44c45e-0x44c460: CALL 0x46f300
        fVar2 = FUN_0046f300(fVar2)
            # 0x44c460-0x44c466: CMP dword ptr [0x489c10],0; JNZ 0x44c4e0
        if _r32g(0x489C10) != 0:
            return _cpow_error(x87)
        # 0x44c466-0x44c474: FLD [EBP-0x8]; FXCH; FSTP [EBP-0x8];
        #                    FLD [EBP-0x10]; CALL 0x46f25a
        #   ([EBP-0x8] becomes the 0x46f300 result; 0x46f25a is the
        #    CRT dispatch thunk -- spill plumbing UNRESOLVED, see header)
        local_8 = fVar2      # FLD [EBP-0x8]; FXCH; FSTP [EBP-0x8]
        fVar2 = FUN_0046f25a(c, fVar2)
        # 0x44c474-0x44c47a: CMP [0x489c10],0; JNZ 0x44c4e0
        if _r32g(0x489C10) != 0:
            return _cpow_error(x87)
        # 0x44c47a-0x44c47c: FSTP double ptr [EBP-0x10]
        local_10 = fVar2
        # 0x44c47c-0x44c48b: FLD ST1; FMUL [EBP-0x10]; FLD ST1;
        #                    FMUL [EBP-0x8]; FSUBRP
        #   (ST0 = c*local_10 - d*local_8 after the FSUBRP)
        t_re = c * local_10 - d * local_8
        # 0x44c48b-0x44c48d: CALL 0x46f2aa (CRT dispatch thunk, UNRESOLVED
        #                    spill plumbing)
        FUN_0046f2aa(t_re)
        # 0x44c48d-0x44c493: CMP [0x489c10],0; JNZ 0x44c4e0
        if _r32g(0x489C10) != 0:
            return _cpow_error(x87)
        # 0x44c493-0x44c4a0: FXCH ST2; FMUL [EBP-0x8]; FXCH;
        #                    FMUL [EBP-0x10]; FADDP; FLD ST0
        #   (ST0 = c*local_8 + d*local_10, duplicated by FLD ST0)
        t_im = c * local_8 + d * local_10
        # 0x44c4a0-0x44c4a2: CALL 0x46edd0 (CRT spill thunk; arg ST0 =
        #                    t_im duplicate -- plumbing UNRESOLVED)
        FUN_0046edd0(t_im)
        # 0x44c4a2-0x44c4a8: CMP [0x489c10],0; JNZ 0x44c4e0
        if _r32g(0x489C10) != 0:
            return _cpow_error(x87)
        # 0x44c4a8-0x44c4ae: FMUL ST2; FXCH ST2; FXCH
        #   (ST0 = t_im * t_re  -- the two surviving complex parts)
        t_prod = t_im * t_re
        # 0x44c4ae-0x44c4b0: CALL 0x46ed20 (CRT spill thunk; arg ST0 =
        #                    t_prod -- plumbing UNRESOLVED)
        fVar2 = FUN_0046ed20(t_prod)
        # 0x44c4b0-0x44c4b6: CMP [0x489c10],0; JNZ 0x44c4e0
        if _r32g(0x489C10) != 0:
            return _cpow_error(x87)
        # 0x44c4b6-0x44c4bd: FMULP; LEAVE; RET
        #   (final ST0 = fVar2 * surviving ST1 == fVar2 * extraout_ST1_00)
        return fVar2, t_re
    if math.isnan(fVar2):
        # 0x44c451: JP 0x44c4d6 (unordered -> error)
        return _cpow_error(x87)
    # r == 0 (ordered): 0x44c453-0x44c45c: FSTP ST1; FST ST1; JMP epilogue
    #   (ST0 = r, ST1 = r)
    return fVar2, fVar2


# =====================================================================
# Section: FUN_0044c6d7.py (moved verbatim; original docstring below)
# =====================================================================

"""complex_sqrt (FUN_0044c6d7) — complex square root, csqrt (op 0x10).

Native address range: 0x44c6d7 .. 0x44c785 (exclusive end), 174 addresses,
22 basic blocks (Ghidra 12.2).
Native signature:  float10 FUN_0044c6d7(void)  [unknown; complex operand in
                   ST0/ST1, complex result in ST0/ST1]
Globals touched:   half constant @ 0x483e78 (double constant 0.5),
                   two constant @ 0x483e88 (double constant 2.0),
                   error-code slot @ 0x489bd0 and dispatcher flag @
                   0x489c10 (both in the shared state block owned by
                   FUN_0045c4d0).
Calls:             FUN_0046ee80 (0x46ee80), complex_abs_scaled (0x44c4ee),
                   FUN_0045c910 (0x45c910), FUN_0045c990 (0x45c990).
Callers:           - (none; reached only via the evaluator).

Translation notes:
- Complex square root (op 0x10 = "csqrt").  Entry: a=ST0, b=ST1.  r = cabs
  (via complex_abs_scaled, called with (a, b) duplicated on the stack by the
  FLD ST1; FLD ST1 pair).  r == 0 -> (0, 0).  a > 0 -> s = sqrt((a+r)*0.5),
  result (s, b/(s*2)).  a <= 0 -> s2 = sqrt((r-a)*0.5); b >= 0 -> result
  (b/(s2*2), s2); b < 0 -> FCHS gives result (b/(-s2*2), -s2).  b NaN ->
  error.
- ASM instruction addresses verified via REA read_function_instructions
  (0x44c761 is the FXCH shared by the JNC b>=0 path and the fall-through
  b<0 path, which executes the extra FCHS at 0x44c75f first).
- Error tail: 0x44c76d (JC from cabs): FSTP ST1 first; 0x44c76f (all JP
  paths): no pop.  Common: MOV [0x489bd0],1; PUSH 0x10; CALL 0x45c990;
  JMP 0x44c76b (LEAVE; RET).
- 0x483e78 = 0.5, 0x483e88 = 2.0 (bytes read from the binary via
  REA: 00..e0 3f and 00..00 40).
- FUN_0046ee80's on-disk model returns None (UNRESOLVED x87-through-memory
  return); the divides below use its return verbatim per the pseudocode.
- x87 values are Python floats (binary64); native arithmetic is 80-bit.
  [80-bit]
"""


import math

from pansym.native.complex_abs_scaled import complex_abs_scaled  # native 0x44c4ee

# 0x483e78: double constant 0.5 (bytes 00 00 00 00 00 00 e0 3f).
CONST_ONE_HALF_00483E78 = 0.5
# 0x483e88: double constant 2.0 (bytes 00 00 00 00 00 00 00 40).
CONST_TWO_00483E88 = 2.0


def _csqrt_error(x87: list[float]) -> tuple[None, None]:
    """Shared error tail (0x44c76f, entered after the 0x44c76d FSTP ST1).

    MOV dword ptr [0x489bd0],0x1; PUSH 0x10; CALL 0x45c990; ADD ESP,0x4;
    JMP 0x44c76b (LEAVE; RET).  Returns (None, None): the native ST0 comes
    from FUN_0045c990 (error reporter result, None per its model).
    """
    from pansym.runtime.crt.math_operation_dispatch import _w32g  # native 0x45c4d0 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c990  # native 0x45c990 (polished separately)

    _w32g(0x489BD0, 1)
    FUN_0045c990([0x10], x87)
    return None, None


def complex_sqrt(x87: list[float]) -> tuple[float | None, float | None]:
    """Mirror of 0x44c6d7..0x44c784.

    x87: list modelling the x87 register stack (x87[0] is ST0); the complex
         operand is (x87[0], x87[1]) = (a, b).
    Returns: (re, im) — the native complex result in ST0/ST1; (None, None) on
             the error-report path.
    """
    from pansym.runtime.crt.math_operation_dispatch import _r32g  # native 0x45c4d0 (polished separately)
    from pansym.runtime.crt.math import FUN_0045c910  # native 0x45c910 (polished separately)
    from pansym.runtime.crt.math import FUN_0046ee80  # native 0x46ee80 (polished separately)

    # 0x44c6dd-0x44c6e8: PUSH 0x1; PUSH 0x10; PUSH 0x4; CALL 0x45c910;
    #                    ADD ESP,0xc -> FUN_0045c910(4, 0x10, 1, x87)
    FUN_0045c910(4, 0x10, 1, x87)
    a = x87[0]
    b = x87[1]
    # 0x44c6eb-0x44c6ed: FLD ST1; FLD ST1 -> [a, b, a, b]
    x87[:] = [a, b, a, b]
    # 0x44c6ef-0x44c6f4: CALL 0x44c4ee (cabs(a, b)); JC 0x44c76d on error
    r, cf = complex_abs_scaled(x87)
    if cf:
        # 0x44c76d-0x44c76f: FSTP ST1
        del x87[1]
        return _csqrt_error(x87)
    # cabs success path leaves [r, a, b]
    # 0x44c6f6-0x44c6fe: FTST; FSTP double ptr [EBP-0x8]; FSTSW AX; SAHF
    local_c = r
    if r == 0.0:
        if math.isnan(r):
            # 0x44c701: JP 0x0044c76f
            return _csqrt_error(x87)
        # 0x44c703-0x44c709: FSUB ST0,ST0; FXCH; FSUB ST0,ST0; JMP epilogue
        #   ((0,0) -> (0,0))
        return a - a, b - b
    # 0x44c70b-0x44c711: FTST; FSTSW AX; SAHF; JBE 0x44c73a; JP 0x44c76f
    if math.isnan(a):
        return _csqrt_error(x87)
    if a > 0.0:
        # ---- 0x44c715 (a > 0) ----
        # 0x44c715-0x44c71e: FADD [EBP-0x8]; FMUL [0x483e78]; CALL 0x46ee80
        fVar2 = FUN_0046ee80((a + local_c) * CONST_ONE_HALF_00483E78)
        # 0x44c723-0x44c72a: CMP [0x489c10],0; JNZ 0x44c779
        if _r32g(0x489C10) != 0:
            return _csqrt_error(x87)
        # 0x44c72c-0x44c738: FXCH; FDIV ST0,ST1; FDIV [0x483e88]; FXCH;
        #                    JMP epilogue
        #   (post-FXCH ST0 = fVar2, ST1 = b/(fVar2*2))
        return fVar2, b / (fVar2 * CONST_TWO_00483E88)
    # ---- 0x44c73a (a <= 0) ----
    # 0x44c73a-0x44c743: FSUBR [EBP-0x8] -> r - a; FMUL [0x483e78];
    #                    CALL 0x46ee80
    fVar2 = FUN_0046ee80((local_c - a) * CONST_ONE_HALF_00483E78)
    # 0x44c748-0x44c74f: CMP [0x489c10],0; JNZ 0x44c779
    if _r32g(0x489C10) != 0:
        return _csqrt_error(x87)
    # 0x44c751-0x44c75a: FXCH; FTST; FXCH; FSTSW AX; SAHF (test b)
    if math.isnan(b):
        # 0x44c75d: JP 0x0044c76f
        return _csqrt_error(x87)
    # 0x44c75b: JNC 0x0044c761 (b >= 0 -> skip FCHS)
    if b < 0.0:
        # 0x44c75f: FCHS -> ST0 = -fVar2
        fVar2 = -fVar2
    # 0x44c761-0x44c76b: FXCH; FDIV ST0,ST1; FDIV [0x483e88]; LEAVE; RET
    #   (ST0 = b/(fVar2*2), ST1 = fVar2, with fVar2 negated when b < 0)
    return b / (fVar2 * CONST_TWO_00483E88), fVar2
