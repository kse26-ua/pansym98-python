"""Regression test: FUN_0042b357 strip rotation angle (0x42c310 worker).

Cycle-36 evidence (validation/debug/variant04_20261127/):
- native objdump of the FLD/FSTP shuffle at 0x42c2e8..0x42c30e: the
  atan2 worker (FUN_0044c133 WAIT stub, op 0x20, descriptor 0x48ac90)
  receives ST0 = dz = ppb[k-0x2ee] - ppb[k-0x2ef] (signed strip z-span)
  and ST1 = dy = ppb[k-0x314] - ppb[k-0x315].
- native cdb (c36_ang_variant04.log / c36b_ang_example.log, bps
  0x42c310 / 0x42cd2c): variant04_naca0012 (tapered, outboard block 2)
  both iterations (dz=+3.5, dy=+0.0); example_naca0015 k=0 (dz=+5.0,
  dy=+0.0), k=1 (dz=-5.0, dy=+1e-5 — the untapered wing's block-2 far
  section snaps to section 0 via the chord match, so the strip runs
  inboard).
- native cdb worker-return capture (c36_ret.log / c36b_ret.log, bp
  0x42c315, gate skipped in all four): (dz=+3.5, dy=+0.0) -> +0.0 bits;
  (dz=+5.0, dy=+0.0) -> +0.0 bits; (dz=-5.0, dy=+1e-5) ->
  +3.14159065358979324128 (80-bit pi - 2e-6); the angle cell used for
  the rotation group is 0.0 - worker (c00921fa47d4b30d for the example
  k=1, +0.0 for variant04 — IEEE 0.0 - (+0.0) = +0.0).

The pre-fix port hardcoded local_5c_d = -(pi - 2e-6) for every
local_48_k >= 1 (frida ground truth captured on untapered
example-family cases only).  On tapered inputs (variant04) the correct
angle is +0.0 (outboard strip, no pi-flip); the hardcoded -pi rotated
the block-2 panel records once, reversing the block-2 surface order
(lower-first instead of upper-first), which then made the
FUN_004352b7 smoothing cancel the block-1 far-corner and block-2
near-corner Y coordinates to ~1e-14 (printed 0.000 vs native 0.008)
and corrupted the solution (res mismatch).

These tests pin _strip_angle against the captured native bits; the
variant04-case test FAILS on the pre-fix hardcode (which returns
-(pi - 2e-6) for every k >= 1).
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pansym.geometry.panel_record_build_driver import _strip_angle


def _bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def test_variant04_outboard_strip_angle_is_positive_zero():
    # variant04_naca0012 k=1: dz = +3.5, dy = +0.0 (port ppb cells match
    # the native cdb capture bit-for-bit).  Native angle cell = +0.0
    # (cdb c36_ang_variant04.log COPYARM dq 0x1dc3270).
    assert _bits(_strip_angle(0.0, 3.5)) == 0x0000000000000000


def test_example_block1_angle_is_positive_zero():
    # example_naca0015 k=0: dz = +5.0, dy = +0.0 (cdb c36b_ang_example.log
    # first ATAN2_CALL); worker returned +0.0 (c36b_ret.log).
    assert _bits(_strip_angle(0.0, 5.0)) == 0x0000000000000000


def test_example_block2_inboard_strip_angle_bit_exact():
    # example_naca0015 k=1: dz = -5.0, dy = +1e-5.  Native rotation angle
    # cell = 0xC00921FA47D4B30D = -(pi - 2e-6) (cdb c36b_ang_example.log
    # COPYARM#2 dq 0x1dc3270); math.atan2(1e-5, -5.0) == math.pi - 2e-6
    # bit-exactly, so the model reproduces the cell bit-for-bit.
    assert _bits(_strip_angle(1e-5, -5.0)) == 0xC00921FA47D4B30D


def test_zero_dz_sign_convention():
    # dy = +0.0 with dz > 0 must not produce -0.0 (the native zero-route
    # returns fldz = +0.0; a -0.0 angle would flip signed-zero
    # coordinates through the rotation).
    assert str(_strip_angle(0.0, 3.5)) == "0.0"
