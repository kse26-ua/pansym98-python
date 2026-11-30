"""Regression test: FUN_004223f8 NBL strip resultant norm (CN producer).

Cycle-34 evidence (validation/debug/nbl_cn_20261127/):
- native disassembly (native_sqrt_disasm.txt, objdump 0x423b04-0x423b70):
  the x87 chain feeding the FSQRT stub call at 0x423b61 sums THREE
  squared terms — fld [ebp-0x18]/fmul st,st(0) (l1c^2),
  fld [ebp-0x10]/fmul st,st(2) (l14^2), faddp st(1),st (S = l1c^2+l14^2),
  fld [ebp-0x20]/fmul st,st(2) (l24^2), fadd st,st(1)
  (ST0 = l24^2 + S); the ffree chain 0x423b53-0x423b5f clears
  st(1..7) only, leaving the three-term sum in ST0.
- native cdb write-watch (native_tbl.log): the fstp at 0x423b66 stores
  the FSQRT result to 0x5fe048 (= force_strip base 0x5fada8 + 0x32a0,
  the force_strip_b[p8b_i + 0x654] cell read back by the NBL summary
  printer at 0x423cc9 as force_strip_c[p8c_i + 0x708]).
- native cdb input capture (native_arg.log, bp 0x423b61): row-1 locals
  l14=0xbf9631d3ab0bc845, l1c=0x4015dc7162e245e9,
  l24=0x3fa773eb30cafbab with ST0 (80-bit) = 29.871812859093118675;
  row-2 locals l14=0xbf96f631eee6b3d4, l1c=0xc015b981199d1a77,
  l24=0x3fa78116a8d0a753 with ST0 = 29.500071607180966993.
- native cdb formatter capture (native_fmt.log): the stored CN cells
  print as 0x4015dcaef8ed5d39 (5.465511216628607, ou line 507 "5.466")
  and 0x4015b9c017b3de57 (5.431396837571433, ou line 508 "5.431").
- offline replay: the binary64-stepwise three-term evaluation matches
  both stored CN values bit-exactly; the pre-fix two-term reading
  (l14^2 + l1c^2) reproduces the pre-fix port cell 5.4653192627449
  (port_fmt.jsonl, 0x4015dc7ca71ec0b1 -> printed "5.465").

The pre-fix port dropped the local_24^2 term (a mis-reading of the
ffree chain as discarding the third fld/fmul/fadd pair), producing
ou line 507 CN "5.465" vs native "5.466".

These tests pin _strip_norm against the captured native bits; they
FAIL on the pre-fix two-term transcription.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pansym.report.pressure_force_moment_integrate import _strip_norm


def _d(bits: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


def _bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


# native cdb captures (native_arg.log / native_fmt.log)
_ROW1 = (0xBF9631D3AB0BC845, 0x4015DC7162E245E9, 0x3FA773EB30CAFBAB,
         0x4015DCAEF8ED5D39)
_ROW2 = (0xBF96F631EEE6B3D4, 0xC015B981199D1A77, 0x3FA78116A8D0A753,
         0x4015B9C017B3DE57)


def test_nbl_cn_row1_bit_exact():
    l14, l1c, l24, cn = _ROW1
    assert _bits(_strip_norm(_d(l14), _d(l1c), _d(l24))) == cn


def test_nbl_cn_row2_bit_exact():
    l14, l1c, l24, cn = _ROW2
    assert _bits(_strip_norm(_d(l14), _d(l1c), _d(l24))) == cn


def test_nbl_cn_three_term_not_two():
    # the pre-fix two-term reading must NOT reproduce the native cell
    l14, l1c, l24, cn = _ROW1
    two_term = _bits(_strip_norm(_d(l14), _d(l1c), 0.0))
    assert two_term != cn
    # and the captured pre-fix port value matches the two-term reading
    # on the port's own (1e-10-class) inputs, not on the native cell
    assert two_term == _bits(((_d(l14) * _d(l14))
                              + (_d(l1c) * _d(l1c))) ** 0.5)


def test_nbl_cn_association_order():
    # native association: l24^2 + (l14^2 + l1c^2) — the inner sum is
    # rounded before the outer add; (l24^2 + l14^2) + l1c^2 can differ
    l14, l1c, l24, cn = _ROW1
    a, b, c = _d(l14), _d(l1c), _d(l24)
    import math
    native_order = math.sqrt(c * c + (a * a + b * b))
    assert _bits(_strip_norm(a, b, c)) == _bits(native_order)
