"""check_pentium_fdiv_flaw (FUN_00448d90) — readable translation of
Pansym98.exe code at 0x448d90.

Native: 0x448d90 .. 0x448e00 (exclusive end), 112 addresses, 6 basic
blocks (Ghidra 12.2).  Caller: 0x4018c8 (startup init sequence).
Callees: deref_logical_string_test (0x45bde0), error_report_basic (0x456760).

Translation notes:
- Pentium FDIV-defect self-test.  Constants (asm 11-16):
  a = 4195835.0 (0x4150017e:0xc0000000 LE), b = 3145727.0
  (0x4147ffff:0x80000000), c = 0.0.  Native computes the residual via
  FLD a; FDIV b; FMUL b; FSUBR c (ST0 = c - t); FADD a, then
  FCOMP _DAT_0047ace0; TEST AH,0x40 (C3); JNZ skip.
  Warning body runs iff residual != C_47ACE0.
- x87 rule: all four FP ops run in 80-bit with NO intervening binary64
  store (no fstp before the FCOMP), so the compare sees the extended-
  precision residual.  Modelled with plain Python floats in the exact
  native operation order; the conforming-FPU residual is exactly
  representable, so the binary64 model agrees with the 80-bit result.
- VERIFIED DIVERGENCE: Ghidra pseudo renders only
  `if (_DAT_0047ace0 != 0.0)` (drops the FDIV test entirely) —
  translated per assembly.
- Warning path: deref_logical_string_test('FOR_RUN_FLAWED_PENTIUM' @
  0x483ab4) == 0 -> error_report_basic(0xc00000c9, 0).


Moved from the flat ``port_sync/FUN_00448d90.py`` to
``pansym/runtime/forrtl/check_pentium_fdiv_flaw.py`` (deep-refactor step 16,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00448d90.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.forrtl.deref_logical_string_test import deref_logical_string_test  # native 0x45bde0
from pansym.runtime.forrtl.error_report_basic import error_report_basic         # native 0x456760

# UNRESOLVED: runtime double @ 0x47ace0 — value 0.0 per .data snapshot in
# the raw translation; the constant the residual is compared against.
C_47ACE0 = 0.0

S_FOR_RUN_FLAWED_PENTIUM_00483AB4 = 0x483AB4  # string address placeholder

_FDIV_TEST_A = 4195835.0     # [EBP-0x10] 0x4150017e:0xc0000000
_FDIV_TEST_B = 3145727.0     # [EBP-0x18] 0x4147ffff:0x80000000
_FDIV_TEST_C = 0.0           # [EBP-0x8]

# Native status code 0xc00000c9 passed to error_report_basic on the
# flawed-CPU warning path.
_STATUS_FDIV_FLAWED = 0xC00000C9


def check_pentium_fdiv_flaw() -> None:
    """Mirror of 0x448d90..0x448dff (Pentium FDIV-defect self-test)."""
    # FLD a; FDIV b; FMUL b; FSUBR c; FADD a  (all in x87 80-bit, no store)
    residual = _FDIV_TEST_C - (_FDIV_TEST_A / _FDIV_TEST_B) * _FDIV_TEST_B
    residual = residual + _FDIV_TEST_A
    # FCOMP C_47ACE0; TEST AH,0x40 (C3); JNZ skip
    if residual != C_47ACE0:
        ok = deref_logical_string_test(S_FOR_RUN_FLAWED_PENTIUM_00483AB4)
        if ok == 0:
            error_report_basic(_STATUS_FDIV_FLAWED, 0)
    return


FUN_00448d90 = check_pentium_fdiv_flaw  # legacy native alias
