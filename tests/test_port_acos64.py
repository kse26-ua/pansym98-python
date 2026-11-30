"""Regression tests for the FUN_0044c0ac op-0x1b CRT ACOS semantics
(cycle 22).

Evidence: validation/debug/ycorner_20261126/ (native cdb on
example_naca0015_m0p35_a5p0).  The y-corner 1-ULP class (48 corner
diffs, 6 stations x 3 passes) was traced end-to-end: plane_07 cell
0x268efb0 <- assembled_records[4245] <- record_copy_source[253] <-
rotated_point_scratch[132] <- FUN_0044191b final copy <- G65B448[132] =
knot_table_spline_eval output for row 12.  The spline stage replays
bit-exact on native inputs (replay_spline.py 4/4); the divergence is
the spline QUERY: native op-0x1b (CRT acos worker 0x46ef5d) computes
atan2(sqrt((1-x)*(1+x)), x) with FPATAN, which the PC field does NOT
affect (Intel SDM) — ST0 carries a 64-bit-significand result.  The
caller's FSTL store rounds it once to binary64; the FUN_0044191b
monotonicity clamp's FSUB (0x441a1a) consumes the UN-ROUNDED 64-bit
value.  math.acos is correctly rounded here and therefore 1 ULP off
the native delivery on ~half of the observed arguments.

Model (pansym/native/math_wait_stub_op1b.py): Decimal atan2 of the exact f64
operands, rounded half-even to a 64-bit significand (_rn64_dec_split);
the clamp FSUB rounds once to 53 bits (_rn53_dec).  Mass validation
(mass_validate.py on native_acos_pairs.log): 236/236 native (arg ->
stored) pairs bit-exact, vs 112/236 for math.acos.

Fixtures below are the archived native pairs: ACOS_HI = distinct
(arg_bits -> FSTL-store bits) from the first-fill-loop capture
(native_acos_pairs.log); SEQ_SRC/SEQ_STORED = one full 59-row native
call (src_rows bits -> stored knot_table[1+r] bits, 29 clamped rows).
"""

import struct
import sys
import unittest
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pansym.native.math_wait_stub_op1b import (math_wait_stub_op1b, math_wait_stub_op1b_st0,
                          _rn53_dec)

C_47AB98 = 6.2831853000000004      # double @ 0x47ab98 (2*pi image value)


def _bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", float(x)))[0]


def _f(q: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", q))[0]


# distinct (st0_arg bits -> native FSTL-store bits), unclamped path
ACOS_HI = [
(0x3fabc01a36e2eb20, 0x3ff843dea5bb5641),
(0x3fc4b5dcc63f1410, 0x3ff688529d05ccf9),
(0x3fd1205bc01a36e4, 0x3ff4cc5eb349e52b),
(0x3fd7b15b573eab38, 0x3ff310add245196b),
(0x3fddfa43fe5c91d0, 0x3ff1554496e7170d),
(0x3fe1f559b3d07c84, 0x3fef32e2418e229a),
(0x3fe4b780346dc5d6, 0x3febbb6b2d148235),
(0x3fe73b645a1cac08, 0x3fe844110d95910c),
(0x3fe978d4fdf3b646, 0x3fe4cdef291dab66),
(0x3feb6ae7d566cf42, 0x3fe15623212f534a),
(0x3fed0b0f27bb2fec, 0x3fdbba9b5d58f3e3),
(0x3fee52bd3c361134, 0x3fd4cf66f6aae9cf),
(0x3fef404ea4a8c154, 0x3fcbbeb2de647965),
(0x3fefd07c84b5dcc6, 0x3fbb95dbf83f6611),
(0x3ff0000000000000, 0x0000000000000000),
(0xbfabc01a36e2eb20, 0x3ffa001802cd03f0),
(0xbfc4b5dcc63f1414, 0x3ffbbba40b828d39),
(0xbfd1205bc01a36e2, 0x3ffd7797f53e7505),
(0xbfd7b15b573eab36, 0x3fff3348d64340c5),
(0xbfddfa43fe5c91d2, 0x4000775908d0a192),
(0xbfe1f559b3d07c84, 0x40015542c3e0a472),
(0xbfe4b780346dc5d6, 0x4002332088ff0c8b),
(0xbfe73b645a1cac08, 0x400310f710dec8d5),
(0xbfe978d4fdf3b646, 0x4003ee7f89fcc23f),
(0xbfeb6ae7d566cf42, 0x4004cc728bf85846),
(0xbfed0b0f27bb2fec, 0x4005aaa7e8990e9c),
(0xbfee52bd3c361134, 0x4006880e756ecfde),
(0xbfef404ea4a8c155, 0x40076610265de583),
(0xbfefd07c84b5dcc6, 0x4008454c748231e8),
(0xbff0000000000000, 0x400921fb54442d18),
]

# one full native first-fill-loop call: src_rows bits and the stored
# knot_table[1+r] bits (clamp applied where the stored value exceeds pi)
SEQ_SRC = [
0x3ff0000000000000,
0x3fefe83e425aee63,
0x3fefa027525460aa,
0x3fef295e9e1b089a,
0x3fee858793dd97f6,
0x3fedb573eab367a1,
0x3fecbc6a7ef9db23,
0x3feb9db22d0e5604,
0x3fea5bc01a36e2eb,
0x3fe8faacd9e83e42,
0x3fe77e90ff972474,
0x3fe5ec56d5cfaace,
0x3fe44816f0068db9,
0x3fe296bb98c7e282,
0x3fe0de00d1b71759,
0x3fde43fe5c91d14e,
0x3fdad288ce703afb,
0x3fd76fd21ff2e48f,
0x3fd427525460aa65,
0x3fd102de00d1b717,
0x3fcc154c985f06f7,
0x3fc690ff97247454,
0x3fc189374bc6a7f0,
0x3fba1cac083126e9,
0x3fb25460aa64c2f8,
0x3fa7a786c226809d,
0x3f9ad42c3c9eecc0,
0x3f87f62b6ae7d567,
0x3f67c1bda5119ce0,
0x0000000000000000,
0x3f67c1bda5119ce0,
0x3f87f62b6ae7d567,
0x3f9ad42c3c9eecc0,
0x3fa7a786c226809d,
0x3fb25460aa64c2f8,
0x3fba1cac083126e9,
0x3fc189374bc6a7f0,
0x3fc690ff97247454,
0x3fcc154c985f06f7,
0x3fd102de00d1b717,
0x3fd427525460aa65,
0x3fd76fd21ff2e48f,
0x3fdad288ce703afb,
0x3fde43fe5c91d14e,
0x3fe0de00d1b71759,
0x3fe296bb98c7e282,
0x3fe44816f0068db9,
0x3fe5ec56d5cfaace,
0x3fe77e90ff972474,
0x3fe8faacd9e83e42,
0x3fea5bc01a36e2eb,
0x3feb9db22d0e5604,
0x3fecbc6a7ef9db23,
0x3fedb573eab367a1,
0x3fee858793dd97f6,
0x3fef295e9e1b089a,
0x3fefa027525460aa,
0x3fefe83e425aee63,
0x3ff0000000000000,
]
SEQ_STORED = [
0x0000000000000000,
0x3fbb95dbf83f6611,
0x3fcbbeb2de647965,
0x3fd4cf66f6aae9cf,
0x3fdbba9b5d58f3e3,
0x3fe15623212f534a,
0x3fe4cdef291dab66,
0x3fe844110d95910c,
0x3febbb6b2d148235,
0x3fef32e2418e229a,
0x3ff1554496e7170d,
0x3ff310add245196b,
0x3ff4cc5eb349e52b,
0x3ff688529d05ccf9,
0x3ff843dea5bb5641,
0x3ffa001802cd03f0,
0x3ffbbba40b828d39,
0x3ffd7797f53e7505,
0x3fff3348d64340c5,
0x4000775908d0a192,
0x40015542c3e0a472,
0x4002332088ff0c8b,
0x400310f710dec8d5,
0x4003ee7f89fcc23f,
0x4004cc728bf85846,
0x4005aaa7e8990e9c,
0x4006880e756ecfde,
0x40076610265de583,
0x4008454c748231e8,
0x400921fb54442d18,
0x4009feaa330f77fa,
0x400adde68133c45f,
0x400bbbe83222da04,
0x400c994ebef89b46,
0x400d77841b99519c,
0x400e55771d94e7a3,
0x400f32ff96b2e10d,
0x4010086b0f494eab,
0x40107759f1d882b8,
0x4010e64ecf608428,
0x401155291e3804c0,
0x4011c415567937b0,
0x4012331250e831a3,
0x4012a1f5531593f5,
0x40131103aa59ff61,
0x40137fe6ac8761b3,
0x4013eee3a6f65ba6,
0x40145dcfdf378e96,
0x4014ccaa2e0f0f2e,
0x40153b9f0b97109e,
0x4015aa8dee2644aa,
0x40161979321622d0,
0x4016883d6ea51f84,
0x4016f736efa2ea88,
0x401766519df345b3,
0x4017d504e45e2654,
0x40184405bcd5b126,
0x4018b3a3e3e7d759,
0x401921fb53c8d4f1,
]

# the pinned cycle-22 query pair (second-fill-loop row 12): native
# knot_table[0] after the acos store
PINNED_ARG = 0x3FD11F2F2E2F1E3C
PINNED_NATIVE = 0x3FF4CCACAFAB2E25


class TestAcos64(unittest.TestCase):
    def test_hi_store_bit_exact(self):
        for arg_q, want_q in ACOS_HI:
            got = math_wait_stub_op1b(_f(arg_q))
            self.assertEqual(_bits(got), want_q,
                             "arg=%016x got=%016x want=%016x"
                             % (arg_q, _bits(got), want_q))

    def test_pinned_query_pair(self):
        got = math_wait_stub_op1b(_f(PINNED_ARG))
        self.assertEqual(_bits(got), PINNED_NATIVE)

    def test_first_fill_loop_sequence(self):
        # mirror of the port FUN_0044191b first fill loop (0x4419a6..):
        # sign-normalise, acos, FSTL store, 64-bit clamp compare + FSUB
        prev = 0.0
        for r, src_q in enumerate(SEQ_SRC):
            x = _f(src_q)
            s = x * 2.0 - 1.0
            arg = 1.0 if 1.0 < s else s
            t_hi, t_lo = math_wait_stub_op1b_st0(arg)
            stored = t_hi
            t64 = Decimal(t_hi) + Decimal(t_lo)
            if t64 < Decimal(prev):
                stored = _rn53_dec(Decimal(C_47AB98) - t64)
            self.assertEqual(_bits(stored), SEQ_STORED[r],
                             "row %d arg=%016x" % (r, _bits(arg)))
            prev = stored

    def test_edges(self):
        self.assertEqual(math_wait_stub_op1b(1.0), 0.0)
        import math
        self.assertEqual(_bits(math_wait_stub_op1b(-1.0)), _bits(math.pi))
        self.assertTrue(math_wait_stub_op1b(2.0) != math_wait_stub_op1b(2.0))
        self.assertEqual(_bits(math_wait_stub_op1b(0.0)),
                         _bits(1.5707963267948966))


if __name__ == "__main__":
    unittest.main()
