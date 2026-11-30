"""Regression tests for FUN_0042aa02 (three_axis_point_rotation) x87
precision semantics.

Evidence: validation/debug/fam6_trace_20261126/ (cycle 18).  Native cdb
captures on example_naca0015_m0p35_a5p0 pinned the per-element fam6 store
divergence to this rotation: the process x87 control word runs with PC=53
(double precision control), so FADD/FSUB/FMUL round to plain binary64, but
FSINCOS delivers 64-bit-significand results that FMUL consumes.  The port
must therefore evaluate data*transcendental products with the 64-bit
significand sin/cos (single-rounding fma-based multiply) instead of f64
math.sin/cos.  Replay classification matched all four native-constrained
elements (post-rotation fam6[4/5/6] and the group-B round trip) bit-exactly
under this model and rejected f64 transcendentals, true-80-bit registers,
and RZ/RD/RU rounding.
"""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pansym.geometry.three_axis_point_rotation as rot


def _bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", float(x)))[0]


def _f(bits: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", bits))[0]


class ThreeAxisRotationPC53Tests(unittest.TestCase):
    """Native-validated (cdb, cycle 18) fam6-column rotation of elements
    4..6 for the group-A call at native 0x42c456 and the group-B call at
    0x42d1ae.  Inputs/outputs are archived binary64 captures."""

    def setUp(self) -> None:
        rot.rotation_offset_x.set_double(0.0)
        rot.rotation_offset_y.set_double(0.0)
        rot.rotation_offset_z.set_double(0.0)
        rot.rotation_pivot.value = 0.0
        rot.rotation_center_y.value = 0.0
        rot.rotation_center_z.value = 5.0
        rot.rotation_angle_a2.value = 0.0
        rot.rotation_angle_a3.value = 0.0

    def _columns(self):
        # native captures: psr/fam6/fam10 elements 4..6 (pre-rotation)
        psr = [0.0, 0.0, 0.0, 0.0, _f(0x3FA7A92325DC1985),
               _f(0x3FB25281098236AD), _f(0x3FBA199F571C6699)]
        fam6 = [0.0, 0.0, 0.0, 0.0, _f(0x3FA5D0532955F725),
                _f(0x3FAA4FFEDABF0B3A), _f(0x3FAE26E8E1618CA1)]
        fam10 = [0.0, 0.0, 0.0, 0.0, 5.0, 5.0, 5.0]
        return psr, fam6, fam10

    def test_group_a_rotation_matches_native_bit_exact(self) -> None:
        rot.rotation_angle_a1.value = _f(0xC00921FA47D4B30D)
        psr, fam6, fam10 = self._columns()
        rot.three_axis_point_rotation(rot._Cell32(7), psr, fam6, fam10)
        self.assertEqual(_bits(fam6[4]), 0xBFA5D0532955C72D)
        self.assertEqual(_bits(fam6[5]), 0xBFAA4FFEDABED15D)
        self.assertEqual(_bits(fam6[6]), 0xBFAE26E8E1614A53)
        # x column is the rotation axis input and stays untouched
        self.assertEqual(_bits(psr[5]), 0x3FB25281098236AD)
        # native post-A fam10[5] (z-column store of the same call)
        self.assertEqual(_bits(fam10[5]), 0x4014000006E5CD02)

    def test_group_b_round_trip_matches_native_bit_exact(self) -> None:
        # start from the native post-A state, rotate back by +angle
        rot.rotation_angle_a1.value = _f(0x400921FA47D4B30D)
        psr = [0.0] * 7
        fam6 = [0.0, 0.0, 0.0, 0.0, _f(0xBFA5D0532955C72D),
                _f(0xBFAA4FFEDABED15D), _f(0xBFAE26E8E1614A53)]
        fam10 = [0.0, 0.0, 0.0, 0.0, _f(0x4014000005B7E5B2),
                 _f(0x4014000006E5CD02), _f(0x4014000007E77743)]
        rot.three_axis_point_rotation(rot._Cell32(7), psr, fam6, fam10)
        # native W1-copy source for plane cell 0x2687180
        self.assertEqual(_bits(fam6[5]), 0x3FAA4FFEDABF0B39)


if __name__ == "__main__":
    unittest.main()
