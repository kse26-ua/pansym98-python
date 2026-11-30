"""__frnd — CRT x87 round-to-integer (Pansym98.exe @ 0x476c84,
Ghidra "Library Function - Single Match: __frnd", Visual Studio CRT).

Native range: 0x476c84 .. 0x476c96 (exclusive end) — 18 addresses,
1 basic block (Ghidra 12.2).
Native signature: float10 __frnd(double param_1)  [__cdecl; 80-bit
result returned on the x87 stack].
Frame: PUSH EBP; MOV EBP,ESP; PUSH ECX; PUSH ECX; ... LEAVE; RET.
Globals touched: none.  Calls: -.  Caller: 0x47415b.

Literal behaviour: FLD param_1; FRNDINT; FSTP local; FLD local — i.e.
rounds the double to an integer in the current x87 rounding mode and
returns the 80-bit result.

Translation notes:
- FRNDINT rounds according to the x87 control word (RC field).  The
  default x87 control word is round-to-nearest-even, which Python's
  round() matches.  UNRESOLVED: if a caller sets RC to
  toward-zero/down/up, this model does not track it (no translated
  function in the artifacts is observed writing the control word).
- FRNDINT operates in 80-bit precision; the input is a double, so the
  rounded result is exactly representable and the binary64 model is
  exact.


Moved from the flat ``port_sync/__frnd.py`` to
``pansym/native/__frnd.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``__frnd.py``
is now a module-alias transition shim resolving to this
module object."""

import struct

U32: int = 0xFFFFFFFF


def _u32(x: int) -> int:
    """Wrap to unsigned 32-bit, modelling x86 32-bit register arithmetic."""
    return x & U32


def _dbl(lo: int, hi: int) -> float:
    """Reinterpret (lo, hi) u32 halves as an IEEE-754 double."""
    return struct.unpack("<d", struct.pack("<II", lo & U32, hi & U32))[0]


def _f64_bits(x: float) -> tuple[int, int]:
    """Raw (lo, hi) u32 halves of a float64 bit pattern."""
    lo, hi = struct.unpack("<II", struct.pack("<d", float(x)))
    return lo, hi


def __frnd(param_1: tuple[int, int]) -> float:
    """Mirror of 0x476c84..0x476c96.

    param_1: (lo, hi) tuple of u32 — native `double param_1` at [EBP+8].
    Returns: the 80-bit x87 result (modelled as binary64).
    """
    lo, hi = _u32(param_1[0]), _u32(param_1[1])

    # 0x476c8a: FLD double [EBP+8]
    _st0 = _dbl(lo, hi)
    # 0x476c8d: FRNDINT — round ST(0) to integer per RC (nearest-even here)
    _st0 = float(round(_st0))
    # 0x476c8f: FSTP double [EBP-8]
    _lo, _hi = _f64_bits(_st0)
    # 0x476c92: FLD double [EBP-8]
    _result = _dbl(_lo, _hi)
    # 0x476c95-0x476c96: LEAVE; RET
    return _result
