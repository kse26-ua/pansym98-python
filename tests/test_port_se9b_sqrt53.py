"""Regression test: FUN_00406af4 SE9B sqrt-staging precision (0x407d49 block).

Cycle-26 evidence (validation/debug/se9b_s_20261126/): the native x87
control word at the SE9B sqrt staging (the 0x407def fst [edi]) is
0x027F (PC=53, round-to-nearest), captured live for the r28c37 edge
(cell 0x1dd0a28, staging cell 0x5f4348).  Over the captured native
source cells the strict-binary64 chain (x53 family) replays BIT-EXACTLY:

- d2 = RN53(RN53(ibc*src0) - RN53(ibc*src1)) = -0.0031289269946623843
  (native st3 at 0x407def; the pre-fix port's 80-bit product/diff chain
  gave -0.0031289269946623904)
- sqrt = RN53(sqrt(RN53 chain of squares)) = 0x3f69f6e0f814afd2
  (native [edi] store; pre-fix port 80-bit sqrt 0.0031694787909568446)
- cum = RN53(sqrt + prev_cum) = 0x3f89e1f527e6793e
  (native [edi-0x320] store; pre-fix port 0.012638011245880185,
  44 ULP off the native 0.012638011245880262)
- the plane-B/C increment products RN53(S*dy) / RN53(S*dz) reproduce
  the captured native fadd operands at 0x407ea3/0x407eb3 bit-exactly.

These tests pin the binary64 staging semantics against the captured
native values and guard against reintroducing the 80-bit model.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pansym.native.x87 as x87fpu


def h2d(h):
    return struct.unpack("<d", struct.pack("<Q", int(h, 16)))[0]


def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


IBC = h2d("3ff11490ed3bea5a")   # [0x26735c0] inv_beta_compressibility

# Captured native source cells for the r28c37 edge (stage26.log
# ===STAGE=== #1, ebx=0x26739e0 == port local_74d 232; all six verified
# bit-identical to the port's ARR_026738f8 reads).
SRC0 = h2d("3fefe7fd33db0b28")
SRC1 = h2d("3ff0000000000000")
SRC2 = h2d("3f613f4eba420442")
SRC3 = h2d("3f5a36e2eb1c432e")
SRC4 = h2d("3cd0000000000000")
SRC5 = h2d("3cd0000000000000")

# Captured native staging results (same block).
D2_NATIVE = -0.0031289269946623843      # st3 at 0x407def
SQRT_NATIVE = h2d("3f69f6e0f814afd2")   # [edi] store
PREV_CUM_NATIVE = h2d("3f83643ce9e14d49")  # [edi-0x8]
CUM_NATIVE = h2d("3f89e1f527e6793e")    # [edi-0x320] store (== native S)

# Captured native increment operands (se9b26.log ===SE9B_PRE=== #1 and
# the ===SE9B_PROD_B/C=== fadd operands, invocation 1 segment 1).
DY = h2d("bf8fa95f80000001")
DZ = h2d("3f211d475ffffffc")
PROD_B_NATIVE = h2d("bf299be413b9a1b9")   # st0 at the 0x407ea3 fadd
PROD_C_NATIVE = h2d("3ebbaf717cb8d285")   # st0 at the 0x407eb3 fadd

# Pre-fix port 80-bit values (the defect; must NOT be reproduced).
SQRT_80BIT = 0.0031694787909568446
CUM_80BIT = 0.012638011245880185


def _staging_x53():
    """The fixed PC=53 staging chain over the captured native cells."""
    f29p = x87fpu.xmul53(x87fpu.xload(IBC), x87fpu.xload(SRC0))
    f30p = x87fpu.xmul53(x87fpu.xload(IBC), x87fpu.xload(SRC1))
    d1 = x87fpu.xsub53(x87fpu.xload(SRC2), x87fpu.xload(SRC3))
    d2 = x87fpu.xsub53(f29p, f30p)
    d3 = x87fpu.xsub53(x87fpu.xload(SRC4), x87fpu.xload(SRC5))
    sq1 = x87fpu.xmul53(d1, d1)
    sq2 = x87fpu.xmul53(d2, d2)
    sq3 = x87fpu.xmul53(d3, d3)
    arg = x87fpu.xadd53(sq3, x87fpu.xadd53(sq2, sq1))
    sqx = x87fpu.xsqrt53(arg)
    cum = x87fpu.xadd53(sqx, x87fpu.xload(PREV_CUM_NATIVE))
    return d2, sqx, cum


def test_staging_diff_d2_bit_exact():
    d2, _, _ = _staging_x53()
    assert x87fpu.xstore(d2) == D2_NATIVE


def test_staging_sqrt_bit_exact():
    _, sqx, _ = _staging_x53()
    assert x87fpu.xstore(sqx) == SQRT_NATIVE
    assert x87fpu.xstore(sqx) != SQRT_80BIT


def test_staging_cumulative_bit_exact():
    _, _, cum = _staging_x53()
    assert x87fpu.xstore(cum) == CUM_NATIVE
    assert x87fpu.xstore(cum) != CUM_80BIT


def test_increment_products_bit_exact():
    # The SE9B plane-B/C fadd operands: RN53(S*dy), RN53(S*dz) with the
    # native (f64-clean) S.
    assert CUM_NATIVE * DY == PROD_B_NATIVE
    assert CUM_NATIVE * DZ == PROD_C_NATIVE
    # The pre-fix port S produces different products (the m/p divergence).
    assert CUM_80BIT * DY != PROD_B_NATIVE
    assert CUM_80BIT * DZ != PROD_C_NATIVE
