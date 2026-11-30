"""Regression test: FUN_00406af4 _smooth_x87 binary64 smoothing chain.

Cycle-23 evidence (validation/debug/solution_chain_20261126/): the native
smoothing 3-term store at 0x4088f6 (mA cell 0x1dcb188, invocation 1 of
example_naca0015_m0p35_a5p0) consumes its operands at EFFECTIVE DOUBLE
x87 precision.  A strict binary64 chain in the native op order over the
native cdb-captured operands (native/smooth.log) reproduces the native
stored value (native/maw.log, native/preinv.log) bit-exactly; the earlier
80-bit emulation produced a 1-ULP-divergent value and a 2334/3364-cell
1-ULP class in the pre-inversion influence matrix.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pansym.influence.assembly import _smooth_x87


def h2d(h):
    return struct.unpack("<d", struct.pack("<Q", int(h, 16)))[0]


# Native operand capture (validation/debug/solution_chain_20261126/
# native/smooth.log, bp 0x4088d2 edx==0x1ddea00 first hit) and the native
# stored result (native/maw.log write-watch, eip 0x4088f6).
NATIVE_PREV = h2d("3fb4a865a3da5313")   # [0x1dcb188] pre-smoothing mA cell
NATIVE_M = h2d("bfb3568ec063b5df")      # [0x1ddea08] table-B operand
NATIVE_NXT = h2d("beddf700bee274e6")    # [0x1df2288] table-C operand
NATIVE_W1 = h2d("bfe5e2c144d989b7")     # [edi-0x3e68] prev weight
NATIVE_W2 = h2d("3fe7586e4cdb8b4e")     # [edi+0x10]  m weight
NATIVE_W3 = h2d("3f6095cb030297fe")     # [edi+0x3e88] nxt weight
NATIVE_STORED = -0.11029889024989246    # 0x4088f6 fstp [edx-0x13878]


def test_smooth_chain_matches_native_stored_bit_exactly():
    got = _smooth_x87(NATIVE_PREV, NATIVE_M, NATIVE_NXT,
                      NATIVE_W1, NATIVE_W2, NATIVE_W3)
    assert struct.pack("<d", got) == struct.pack("<d", NATIVE_STORED)


def test_smooth_chain_is_binary64_not_extended():
    # strict binary64 chain in the native op order
    t = NATIVE_M * NATIVE_W2
    t = t + NATIVE_PREV * NATIVE_W1
    t = t + NATIVE_NXT * NATIVE_W3
    got = _smooth_x87(NATIVE_PREV, NATIVE_M, NATIVE_NXT,
                      NATIVE_W1, NATIVE_W2, NATIVE_W3)
    assert struct.pack("<d", got) == struct.pack("<d", t)


def test_smooth_chain_port_pre_fix_value_is_not_reproduced():
    # the 80-bit model delivered this 1-ULP-off value; guard against
    # reintroducing extended precision in this context
    got = _smooth_x87(NATIVE_PREV, NATIVE_M, NATIVE_NXT,
                      NATIVE_W1, NATIVE_W2, NATIVE_W3)
    assert got != -0.11029889024989248
