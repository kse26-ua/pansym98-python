"""math_wait_stub_op1b (FUN_0044c0ac) — CRT math WAIT stub, op-code 0x1b.

Native address range: 0x44c0ac .. 0x44c0c7 (exclusive end), 27 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0044c0ac(void)  [unknown]
Globals touched:   math op-code slot @ 0x489c0c
Calls:             FUN_0046ef40 (0x46ef40, worker)
Callers:           0x44191b, 0x4267a4

Translation notes:
- WAIT stub: set op-code 0x1b, call the worker, clear op-code, return.
  ASM: WAIT; MOV dword ptr [0x489c0c],0x1b; CALL 0x46ef40;
  MOV dword ptr [0x489c0c],0x0; RET.
- The x87 ST0 value active across the call is modelled as an explicit
  parameter (default 0.0) per the FUN_0046ef40 convention.
- Worker identity PROVEN (cycle 22, validation/debug/ycorner_20261126/):
  the tail callee 0x46ef5d is the CRT ACOS wrapper.  For |x| < 1
  (0x46ef78..0x46ef86, CW forced to 0x27f = PC=53):
      fld1; fadd %st(1),%st     ; a = rn53(1+x)
      fld1; fsub %st(2),%st     ; b = rn53(1-x)
      fmulp                     ; p = rn53(a*b)
      fsqrt                     ; s = rn53(sqrt(p))  (IEEE, PC applies)
      fxch; fpatan              ; r = atan2(s, x)
  FPATAN is NOT affected by the PC field (Intel SDM): it delivers a
  64-bit-significand result in ST0 (same class as the cycle-18 FSINCOS
  and cycle-21 FCOS findings).  The caller stores it with FSTL/FSTPL
  (one rounding to binary64); the FUN_0044191b monotonicity clamp instead
  consumes the UN-ROUNDED 64-bit ST0 in its FSUB (0x441a1a).
  |x| >= 1 branches: x == 1 -> fldz (0.0); x == -1 -> fldpi (64-bit pi);
  |x| > 1 -> fldt 0x48abf0 (80-bit QNaN constant) via the matherr path.
- Result model: _acos64 returns (hi, lo), the double-double split of the
  64-bit-significand FPATAN delivery (Decimal atan2 of the exact f64
  operands, rounded half-even to 64 bits).  Validated bit-exact against
  236/236 native (arg -> stored) pairs captured from every
  FUN_0044191b first-fill-loop call of the example_naca0015_m0p35_a5p0
  run (validation/debug/ycorner_20261126/mass_validate.py, 236/236 model
  vs 112/236 for math.acos).
- 0x489c0c is a module-local op-code cell; cross-module sharing is not
  enforced.


Moved from the flat ``port_sync/FUN_0044c0ac.py`` to
``pansym/native/math_wait_stub_op1b.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044c0ac.py``
is now a module-alias transition shim resolving to this
module object."""

import decimal as _decimal
import math as _math
import struct as _struct

# Op-code slot at 0x489c0c (module-local cell per the FUN_00447fb0 convention).
math_op_code_slot = [0]

_decimal.getcontext().prec = 130

_PI_DEC = _decimal.Decimal(
    '3.141592653589793238462643383279502884197169399375105820974944592307'
    '81640628620899862803482534211706798214808651328230664709384460955058'
    '223172535940812848111745028410270193852110555964462294895493038196')
_D2 = {e: _decimal.Decimal(2) ** e for e in range(-1100, 1100)}


def _rn64_dec_split(v):
    """Correctly round a Decimal to a 64-bit binary significand and split
    into a double-double (hi, lo) of two f64 values with hi+lo == v64
    exactly (same convention as FUN_0042aa02._rn64_dec_split)."""
    if v == 0:
        return 0.0, 0.0
    neg = v < 0
    a = -v if neg else v
    top = int(a.adjusted() * 3.321928094887362)
    while _D2[top + 1] <= a:
        top += 1
    while _D2[top] > a:
        top -= 1
    q = _D2[top - 63]
    k = (a / q).to_integral_value(rounding=_decimal.ROUND_HALF_EVEN)
    v64 = k * q
    hi = float(v64)
    lo = float(v64 - _decimal.Decimal(hi))
    if neg:
        hi, lo = -hi, -lo
    return hi, lo


def _rn53_dec(v):
    """Correctly round a Decimal to a 53-bit binary significand (RN,
    half-even) and return it as an f64 — the x87 PC=53 rounding of an
    exact intermediate (e.g. the clamp FSUB consuming the un-rounded
    64-bit-significand FPATAN delivery; cycle-22 evidence,
    validation/debug/ycorner_20261126/)."""
    if v == 0:
        return 0.0
    neg = v < 0
    a = -v if neg else v
    top = int(a.adjusted() * 3.321928094887362)
    while _D2[top + 1] <= a:
        top += 1
    while _D2[top] > a:
        top -= 1
    q = _D2[top - 52]
    k = (a / q).to_integral_value(rounding=_decimal.ROUND_HALF_EVEN)
    r = float(k * q)
    return -r if neg else r


def _atan_taylor(u):
    """Decimal atan Taylor series, |u| <= 1/3 after reduction."""
    u2 = u * u
    term = u
    s = u
    n = 0
    while True:
        n += 1
        term = -term * u2
        d = term / (2 * n + 1)
        s += d
        if abs(d) < _decimal.Decimal(10) ** (-120):
            break
    return s


def _atan_pos_dec(t):
    """Decimal atan of a positive Decimal t, any magnitude."""
    if t > 1:
        return _PI_DEC / 2 - _atan_pos_dec(1 / t)
    if t > _decimal.Decimal('0.5'):
        # atan(t) = pi/4 + atan((t-1)/(t+1)), |u| <= 1/3
        return _PI_DEC / 4 + _atan_taylor((t - 1) / (t + 1))
    return _atan_taylor(t)


_ACOS64_CACHE = {}


def _acos64(x):
    """The CRT op-0x1b worker result for the f64 argument `x`, as the
    double-double (hi, lo) split of the 64-bit-significand ST0 delivery.

    hi is the value an FSTL/FSTPL store of ST0 delivers (binary64); hi+lo
    is the un-rounded ST0 value the FUN_0044191b clamp FSUB consumes.
    """
    if x == 1.0:
        return 0.0, 0.0                      # fldz path (0x46efc6)
    if x == -1.0:
        # fldpi path (0x46efc2): FLDPI loads the 64-bit-significand pi;
        # the f64 store of it is math.pi, lo = residual of the x87 pi.
        pi64 = _PI_DEC
        top = int(pi64.adjusted() * 3.321928094887362)
        while _D2[top + 1] <= pi64:
            top += 1
        while _D2[top] > pi64:
            top -= 1
        q = _D2[top - 63]
        k = (pi64 / q).to_integral_value(rounding=_decimal.ROUND_HALF_EVEN)
        v64 = k * q
        hi = float(v64)
        return hi, float(v64 - _decimal.Decimal(hi))
    if not (-1.0 < x < 1.0):
        return float("nan"), 0.0             # fldt 0x48abf0 QNaN path
    key = _struct.unpack("<Q", _struct.pack("<d", x))[0]
    r = _ACOS64_CACHE.get(key)
    if r is not None:
        return r
    # 0x46ef78..0x46ef82: a = rn53(1+x); b = rn53(1-x); p = rn53(a*b);
    # s = rn53(sqrt(p)) — all plain binary64 ops.
    s = _math.sqrt((1.0 + x) * (1.0 - x))
    # 0x46ef86: FPATAN -> atan2(s, x), delivered with a 64-bit significand.
    if s == 0.0:
        res = _decimal.Decimal(0) if x > 0 else _PI_DEC
    elif x == 0.0:
        res = _PI_DEC / 2                    # atan2(s, +-0) = pi/2
    elif x > 0:
        res = _atan_pos_dec(_decimal.Decimal(s) / _decimal.Decimal(x))
    else:
        res = _PI_DEC - _atan_pos_dec(_decimal.Decimal(s) / _decimal.Decimal(-x))
    r = _rn64_dec_split(res)
    _ACOS64_CACHE[key] = r
    return r


def math_wait_stub_op1b_st0(st0: float = 0.0):
    """The stub's ST0 result as a double-double (hi, lo): hi is the value
    an FSTL/FSTPL store delivers; hi+lo is the un-rounded 64-bit value a
    following x87 op (e.g. the FUN_0044191b clamp FSUB) consumes."""
    import math as _m
    from pansym.runtime.crt.math import FUN_0046ef40  # native 0x46ef40 (polished separately)

    math_op_code_slot[0] = 0x1B
    try:
        FUN_0046ef40(st0)
    except NotImplementedError:
        pass
    math_op_code_slot[0] = 0
    return _acos64(st0)


def math_wait_stub_op1b(st0: float = 0.0) -> float:
    """Mirror of 0x44c0ac..0x44c0c6 (WAIT stub, op-code 0x1b).

    The native result stays in x87 ST0 (tail callee crt_facos); modelled
    as the binary64 value an FSTL/FSTPL store of ST0 delivers (hi of the
    64-bit-significand FPATAN result).  Out-of-domain operands leave the
    x87 default QNaN.
    """
    return math_wait_stub_op1b_st0(st0)[0]


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0044c0ac = math_wait_stub_op1b  # legacy alias for raw importers
