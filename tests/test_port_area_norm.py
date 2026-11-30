"""Regression test: FUN_004223f8 AREA strip norm (local_114 producer).

Cycle-35 evidence (validation/debug/sc2_0714_20261127/):
- native disassembly (objdump 0x422c32-0x422c72): the x87 chain
  feeding the FSQRT stub call at 0x422c72 sums THREE squared cross
  components — comp_g = A2*C2 - A1*C1 (0x422c32-0x422c3c),
  comp_f = B1*C1 - B2*C2 (0x422c42-0x422c4a),
  comp_a = A1*B2 - A2*B1 (0x422c54-0x422c5c) — with the native
  association ST0 = comp_a^2 + (comp_f^2 + comp_g^2)
  (comp_g^2 at 0x422c3e-40, comp_f^2 + comp_g^2 at 0x422c4e-50,
  comp_a^2 added last at 0x422c60-62); the ffree chain
  0x422c64-0x422c70 clears st(1..7) only.
- native cdb capture (c35_area.log, bp 0x422c32 / 0x422c72 /
  0x422c7d on example_sc2-0714_m0p35_a5p0): the six stack
  components, the 80-bit SSQ (row 0: 25.00176970751123, row 1:
  25.001769707611235) and the stored [ebp-0x110] cells
  0x4014002e64188cf2 / 0x4014002e6418b8ed (both print
  AREA "5.00018").
- port component dump (port_area_sq.jsonl, PANSYM_TRACE_AREA_SQ
  hook): the port's six components are bit-identical to the native
  capture on both rows.
- offline replay (replay_verify.py): the binary64-stepwise
  three-term evaluation reproduces both stored cells bit-exactly;
  the pre-fix two-term reading (dropping comp_a^2) reproduces the
  pre-fix port cells 0x4014002c9b5a1ff2 / 0x4014002c9a3eaaa7
  (printed "5.00017").

The pre-fix port dropped the comp_a^2 term (a mis-reading of the
ffree chain as discarding the third cross component), shifting the
sc2-0714 AREA from 5.0001771 to 5.0001702 across the 5.000175
print boundary (native "5.00018" vs port "5.00017" on ou lines
383/443).

These tests pin _area_norm against the captured native bits; the
bit-exact tests FAIL on the pre-fix two-term transcription.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pansym.report.pressure_force_moment_integrate import _area_norm


def _d(bits: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


def _bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


# component bits: native cdb c35_area.log (80-bit, exact in binary64);
# the port's PANSYM_TRACE_AREA_SQ dump matched them bit-for-bit.
_ROW0 = dict(A1=0xBFF0000000000000, A2=0x0000000000000000,
             B1=0x3F80E560418949E0, B2=0xBF80E560418924B8,
             C1=0xC0140000008DBBE2, C2=0xBE41B77C30000000,
             cell=0x4014002E64188CF2)
_ROW1 = dict(A1=0xBFF0000000000000, A2=0x0000000000000000,
             B1=0xBF80E5604188FF90, B2=0xBF80EA9E6EEB5D92,
             C1=0x4013FFFFFF72441D, C2=0xBE5A933A68000000,
             cell=0x4014002E6418B8ED)


def _norm_from_components(r):
    a1, a2 = _d(r["A1"]), _d(r["A2"])
    b1, b2 = _d(r["B1"]), _d(r["B2"])
    c1, c2 = _d(r["C1"]), _d(r["C2"])
    comp_g = a2 * c2 - a1 * c1
    comp_f = b1 * c1 - b2 * c2
    comp_a = a1 * b2 - a2 * b1
    return _area_norm(comp_g, comp_f, comp_a)


def test_area_norm_row0_bit_exact():
    assert _bits(_norm_from_components(_ROW0)) == _ROW0["cell"]


def test_area_norm_row1_bit_exact():
    assert _bits(_norm_from_components(_ROW1)) == _ROW1["cell"]


def test_area_norm_three_term_not_two():
    # the pre-fix two-term reading (comp_a^2 dropped) must NOT
    # reproduce the native cell; it must reproduce the captured
    # pre-fix port cell instead
    import math
    for r, prefix_cell in ((_ROW0, 0x4014002C9B5A1FF2),
                           (_ROW1, 0x4014002C9A3EAAA7)):
        a1, a2 = _d(r["A1"]), _d(r["A2"])
        b1, b2 = _d(r["B1"]), _d(r["B2"])
        c1, c2 = _d(r["C1"]), _d(r["C2"])
        comp_g = a2 * c2 - a1 * c1
        comp_f = b1 * c1 - b2 * c2
        two_term = math.sqrt(comp_f * comp_f + comp_g * comp_g)
        assert _bits(two_term) != r["cell"]
        assert _bits(two_term) == prefix_cell


def test_area_norm_association_order():
    # native association: comp_a^2 + (comp_f^2 + comp_g^2) — the
    # inner sum is rounded before the outer add
    import math
    r = _ROW0
    a1, a2 = _d(r["A1"]), _d(r["A2"])
    b1, b2 = _d(r["B1"]), _d(r["B2"])
    c1, c2 = _d(r["C1"]), _d(r["C2"])
    comp_g = a2 * c2 - a1 * c1
    comp_f = b1 * c1 - b2 * c2
    comp_a = a1 * b2 - a2 * b1
    native_order = math.sqrt(comp_a * comp_a
                             + (comp_f * comp_f + comp_g * comp_g))
    assert _bits(_norm_from_components(r)) == _bits(native_order)
