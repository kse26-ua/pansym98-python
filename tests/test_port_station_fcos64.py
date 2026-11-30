"""Regression tests for the FUN_00441690 / FUN_00441531 spacing-table
fill x87 FCOS semantics (cycle 21).

Evidence: validation/debug/panel2_rot_20261126/ (native cdb on
example_naca0015_m0p35_a5p0).  The station generator computes
table[k] = (1 - cos((k*pi)/(count-1))) * 0.5.  Native op-0x15 (crt_fcos)
delivers FCOS in x87 ST0 with a 64-bit significand (PC=53 does not apply
to FCOS) and the caller's FSUBR [1.0] consumes it UN-ROUNDED: the exact
difference is rounded once to 53 bits (PC=53) and the FMUL by 0.5 is
exact.  Rounding cos to f64 first (math.cos) is off by 1 ULP on ~20% of
stations.  The native write watch (out_gwatch.log) pins the generator
store 0x4416e7 as the writer of normalized_point_table[24] =
0x3fedb5afdecfb92b, and the loop-2 capture (out_l2.log) archives ten
native station values (indices 30..21 of G65B1C0).  Replay
(replay_station_cos.py): 64-bit-cos model 10/10, f64-cos model 8/10.
"""

import math
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pansym.geometry.spacing_table_fill as gen1690
import pansym.geometry.spacing_table_fill_fraction as gen1531


def _bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", float(x)))[0]


# Archived native station values (out_l2.log, bp 0x441a6b loop-2 reads of
# G65B1C0[30..21] == generated stations 29..20), count = 30.
NATIVE_STATIONS = {
    29: 0x3FF0000000000000,
    28: 0x3FEFE7FD33DB0B28,
    27: 0x3FEFA03CE03604C9,
    26: 0x3FEF29965F22E4AA,
    25: 0x3FEE856DCDA23E68,
    24: 0x3FEDB5AFDECFB92B,   # the cycle-21 divergent element (t[5] class)
    23: 0x3FECBCCC151C732C,
    22: 0x3FEB9DAD72EDA707,
    21: 0x3FEA5BB1B8904531,   # second divergent element in the capture
    20: 0x3FE8FA9F49CAB6DF,
}


class StationGeneratorFCOS64Tests(unittest.TestCase):
    """The (1 - fcos64(arg)) * 0.5 chain must reproduce the archived
    native stations bit-exactly (PC=53 FSUBR of the un-rounded
    64-bit-significand FCOS)."""

    def test_helper_matches_native_stations(self):
        for k, want in NATIVE_STATIONS.items():
            arg = (float(k) * gen1690.C_47ABB0) / 29.0
            got = gen1690._one_minus_fcos64_half(arg)
            self.assertEqual(
                _bits(got), want,
                "station %d: got %016x want %016x" % (k, _bits(got), want))

    def test_helper_endpoints_exact(self):
        # k = 0: cos(0) = 1 -> (1-1)*0.5 = +0.0
        self.assertEqual(_bits(gen1690._one_minus_fcos64_half(0.0)), 0)
        # k = count-1: arg = pi -> cos = -1 -> (1-(-1))*0.5 = 1.0
        self.assertEqual(
            _bits(gen1690._one_minus_fcos64_half(math.pi)),
            0x3FF0000000000000)

    def test_fill_loop_uses_fcos64_chain(self):
        # Fill-level check with the forrtl trace tail muted: the produced
        # table must hold the archived native stations.
        saved = gen1690.trace_open_record
        gen1690.trace_open_record = lambda *a, **k: None
        try:
            table = {}
            gen1690.spacing_table_fill(table, [30])
        finally:
            gen1690.trace_open_record = saved
        for k, want in NATIVE_STATIONS.items():
            self.assertEqual(
                _bits(table[k]), want,
                "fill station %d: got %016x want %016x"
                % (k, _bits(table[k]), want))

    def test_fraction_variant_shares_chain(self):
        # FUN_00441531 carries the identical FSUBR/FMUL transcription and
        # must use the same 64-bit-FCOS helper.
        self.assertIs(gen1531._one_minus_fcos64_half,
                      gen1690._one_minus_fcos64_half)


if __name__ == "__main__":
    unittest.main()
