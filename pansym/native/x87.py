"""x87 80-bit extended-precision emulation for the Pansym98 VERIFY stage. No native code address (emulation layer).

Moved from the flat ``port_sync/x87fpu.py`` to ``pansym/native/x87.py``
(deep-refactor step 4, docs/refactor/ARCHITECTURE.md); the flat module
``x87fpu.py`` is now a module-alias transition shim resolving to this
module object.  This is the native numeric semantics module of
ARCHITECTURE.md invariant 2 (x87 double-double family + PC=53 family).

The native binary performs its solver arithmetic on the x87 FPU: values
are loaded from f64 memory exactly (FLD), combined in 80-bit extended
precision (64-bit significand, round-nearest-even per op), and stored
back rounded to f64 (FSTP).  Python floats are binary64; any plain-f64
reimplementation of a cancellation-heavy dot chain diverges from native
at the scale those residuals live at (measured: mirror-plane residuals
~1e-9..1e-8 off by 10x+, growing through the 33-pass coupled solve).

This module models an x87 register value as a double-double (hi, lo)
compacted after EVERY arithmetic op to a 64-bit significand, giving
bit-faithful x87 semantics (up to ~2^-43 double-rounding probability per
op, far below anything a 6-decimal report can expose).

Representation invariant: value == hi + lo exactly in real arithmetic;
hi is an f64; lo is an f64 with |lo| <= ulp(hi)/2 carrying bits 54..64
(11 bits) of the significand, so the pair holds a 64-bit significand.
Uses only the stdlib (math.fma, Python >= 3.13).
"""

import math

__all__ = ["X", "xload", "xstore", "xadd", "xsub", "xmul", "xdiv",
           "xsqrt", "xcmp", "xneg", "xiszero",
           "xadd53", "xsub53", "xmul53", "xdiv53", "xsqrt53"]


class X:
    """One x87 80-bit register value (see module docstring)."""
    __slots__ = ("hi", "lo")

    def __init__(self, hi=0.0, lo=0.0):
        self.hi = float(hi)
        self.lo = float(lo)

    def __repr__(self):
        return "X(%r, %r)" % (self.hi, self.lo)


def xload(v):
    """FLD: f64 memory -> x87 register (exact)."""
    return X(v, 0.0)


def xstore(x):
    """FSTP: x87 register -> f64 memory (round-nearest-even to 53 bits).

    The exact value is x.hi + x.lo; the f64 add performs a single correct
    rounding of that exact sum, which is exactly what FSTP does."""
    return x.hi + x.lo


def _twosum(a, b):
    """Knuth TwoSum: returns (s, e) with s = RN(a+b) and e the exact
    residual, so a + b == s + e exactly.  Branch-light version."""
    s = a + b
    bp = s - a
    ap = s - bp
    eb = b - bp
    ea = a - ap
    return s, ea + eb


def _twoprod(a, b):
    """Exact product split: returns (p, e) with p = RN(a*b) and
    a * b == p + e exactly (via math.fma)."""
    p = a * b
    e = math.fma(a, b, -p)
    return p, e


def _compact(hi, e):
    """Round the exact sum hi + e to a 64-bit significand (x87
    round-nearest-even), returning (hi, lo).

    hi must be an f64; |e| <= ulp(hi)/2 is required (guaranteed by the
    error-free transforms at every call site).  The quantum t is the
    64-bit significand LSB below hi's top bit.  hi is always an exact
    multiple of t (its 53-bit significand spans bits above t by 11
    orders), so rounding hi + e to a multiple of t rounds e/t with
    ties-to-even on the total significand; hi/t is always even
    (significand(hi) * 2^11), so the tie parity is parity(k) alone.
    |k| <= 1024 < 2048, so no carry into hi can occur."""
    if e == 0.0:
        return hi, 0.0
    if hi == 0.0:
        return e, 0.0
    ex = math.frexp(hi)[1]          # hi = m * 2^ex, |m| in [0.5, 1)
    t = math.ldexp(1.0, ex - 64)    # 64-bit-significand LSB quantum
    r = e / t                       # exact (power-of-two scaling)
    k = math.floor(r)               # exact
    f = r - k                       # exact
    if f > 0.5:
        k += 1.0
    elif f == 0.5:
        # tie: total significand parity = parity(hi/t + k); hi/t even
        if k % 2 == 1:
            k += 1.0
    return hi, k * t                # k*t exact (power-of-two scaling)


def xadd(a, b):
    """FADD: (a.hi+a.lo) + (b.hi+b.lo) rounded to 64-bit significand."""
    s, e = _twosum(a.hi, b.hi)
    t, f = _twosum(a.lo, b.lo)
    e = e + t                       # |e|,|t| ~ ulp(s)/2: error <= 2^-107 rel
    hi, lo = _compact(s, e)         # |f| <= 2^-107 rel: absorbed below
    # fold the tiny f so it is not lost when it sits above the quantum
    if f != 0.0:
        hi, lo = _compact(hi, lo + f)
    return X(hi, lo)


def xsub(a, b):
    """FSUB."""
    return xadd(a, xneg(b))


def xmul(a, b):
    """FMUL: (a.hi+a.lo) * (b.hi+b.lo) rounded to 64-bit significand."""
    p, e = _twoprod(a.hi, b.hi)
    # cross terms; dropped a.lo*b.lo is <= 2^-106 relative
    t1 = a.hi * b.lo
    t2 = a.lo * b.hi
    e = (e + t1) + t2               # each add errs <= ~2^-107 rel
    hi, lo = _compact(p, e)
    return X(hi, lo)


def xdiv(a, b):
    """FDIV: (a.hi+a.lo) / (b.hi+b.lo) rounded to 64-bit significand."""
    if b.hi == 0.0 and b.lo == 0.0:
        raise ZeroDivisionError("x87 FDIV by zero")
    q0 = a.hi / b.hi
    # exact-ish residual of the top term, plus lo corrections
    r = math.fma(q0, -b.hi, a.hi)
    r = (r + a.lo) - q0 * b.lo
    q1 = r / b.hi
    hi, lo = _compact(q0, q1)
    return X(hi, lo)


def xsqrt(a):
    """FSQRT: sqrt(a.hi+a.lo) rounded to 64-bit significand."""
    if a.hi == 0.0:
        return X(0.0, 0.0)
    s = math.sqrt(a.hi)
    r = math.fma(-s, s, a.hi)       # a.hi - s*s (exact-ish)
    r = r + a.lo
    e = r / (2.0 * s)
    hi, lo = _compact(s, e)
    return X(hi, lo)


def xneg(a):
    """FCHS: negate."""
    return X(-a.hi, -a.lo)


def xiszero(a):
    return a.hi == 0.0 and a.lo == 0.0


def xcmp(a, b):
    """FCOMP-style exact three-way compare of the represented values."""
    if a.hi < b.hi:
        return -1
    if a.hi > b.hi:
        return 1
    if a.lo < b.lo:
        return -1
    if a.lo > b.lo:
        return 1
    return 0


# ---------------------------------------------------------------------
# PC=53 op family — x87 arithmetic under fpcw=0x027F (precision control
# 53 bits, round-nearest).  With PC=53 every arithmetic op rounds its
# exact result to a 53-bit significand, so for values inside the binary64
# exponent range each op is bit-identical to the IEEE binary64 operation
# and every register value stays f64-clean (lo == 0).  Evidence: PANSYM
# cycle-24/25 native cdb captures (fpcw=0x027F at the FUN_00406af4
# assembly stores and at every FUN_004137c3 accumulator store; strict
# binary64 replay reproduces the captured native stores bit-exactly —
# validation/debug/ma_assembly_20261126/ and
# validation/debug/f5_self_20261126/).
# ---------------------------------------------------------------------
def xadd53(a, b):
    """FADD at PC=53 (== binary64 add for in-range values)."""
    return X(a.hi + b.hi, 0.0)


def xsub53(a, b):
    """FSUB at PC=53."""
    return X(a.hi - b.hi, 0.0)


def xmul53(a, b):
    """FMUL at PC=53."""
    return X(a.hi * b.hi, 0.0)


def xdiv53(a, b):
    """FDIV at PC=53 (caller handles the zero-divisor flag semantics)."""
    return X(a.hi / b.hi, 0.0)


def xsqrt53(a):
    """FSQRT at PC=53 (caller handles the negative-input QNaN case)."""
    return X(math.sqrt(a.hi), 0.0)


def xdot_reg(terms, init=None):
    """Pure-register x87 dot: products accumulated in an 80-bit register
    over ALL terms (faddp chain), single f64 rounding at the end (the
    native `fld a; fmul b; faddp` loop with one terminal fst).

    terms: iterable of (a, b) f64 pairs in native execution order.
    init: optional X register seed (native ST0 entering the chain)."""
    acc = X(0.0, 0.0) if init is None else init
    for a, b in terms:
        acc = xadd(acc, xmul(xload(a), xload(b)))
    return acc


def xdot_mem(terms, init=0.0):
    """Memory-accumulator x87 dot: the running sum is stored to (and
    reloaded from) f64 memory once per UNROLLED GROUP OF 4 (native
    `fadd [mem]` pattern at each group head), 80-bit within the group.
    Trailing 1-3 terms run as short groups (the scalar remainder loop).

    terms: iterable of (a, b) f64 pairs in native execution order.
    init: f64 accumulator seed (the zeroed memory cell)."""
    acc = float(init)
    grp = []
    for t in terms:
        grp.append(t)
        if len(grp) == 4:
            a0, b0 = grp[0]
            cur = xadd(xmul(xload(a0), xload(b0)), xload(acc))
            for a, b in grp[1:]:
                cur = xadd(cur, xmul(xload(a), xload(b)))
            acc = xstore(cur)
            grp = []
    if grp:
        a0, b0 = grp[0]
        cur = xadd(xmul(xload(a0), xload(b0)), xload(acc))
        for a, b in grp[1:]:
            cur = xadd(cur, xmul(xload(a), xload(b)))
        acc = xstore(cur)
    return acc


# ---------------------------------------------------------------------
# self-test (runs only as __main__)
# ---------------------------------------------------------------------
if __name__ == "__main__":
    import struct

    def bits(x):
        return struct.pack("<d", x).hex()

    # invariant + known-value checks
    one = xload(1.0)
    three = xload(3.0)
    q = xdiv(one, three)              # 1/3 in 80-bit
    print("1/3 80-bit:", q)
    back = xstore(q)
    print("1/3 f64   :", back, bits(back))
    # x87 1/3 = 0xAAAA...AB pattern in 64 bits; f64 store must equal
    # the f64 division result (same value class)
    print("f64 1/3   :", 1.0 / 3.0, bits(1.0 / 3.0))

    # cancellation: (1 + 1e-20) - 1 keeps 1e-20 in x87
    a = xadd(xload(1.0), xload(1e-20))
    d = xsub(a, xload(1.0))
    print("1+1e-20-1 in 80-bit:", d)

    # dot with cancellation vs plain f64
    import random
    random.seed(1)
    terms = [(random.uniform(-1, 1), random.uniform(-1, 1))
             for _ in range(58)]
    acc64 = 0.0
    acc80 = X(0.0, 0.0)
    for u, v in terms:
        acc64 += u * v
        acc80 = xadd(acc80, xmul(xload(u), xload(v)))
    print("f64 dot :", acc64)
    print("x87 dot :", xstore(acc80))
    print("X repr  :", acc80)
