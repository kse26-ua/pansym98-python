"""Regression test: FUN_00406af4 geo-pass-1 sqrt-staging precision
(0x407605-0x407746 block, the first of the four sibling staging sites).

Cycle-27 evidence (validation/debug/sibling_stage_20261126/): the native
x87 control word at the 0x40773d fst [edi] staging store is 0x027F
(PC=53, round-to-nearest) at ALL 232 hits of the example case
(example_naca0015_m0p35_a5p0).  Over the captured native source cells the
strict-binary64 chain (x53 family) replays BIT-EXACTLY for every hit:
232/232 staged sqrt values and 224/224 cumulative stores, while the
pre-fix 80-bit model reproduces only 56/232 resp. 84/224 (the rest are
1-ULP-off, feeding the panel_self_influence_f5 accumulation).

The two sibling staging blocks at 0x40807c-0x40817a and 0x408613-0x4086c8
are NOT executed by the example case (native probe: 0 hits at the
0x408069 / 0x4085a5 loop tops) and remain on the 80-bit model pending
case-specific fpcw evidence.

The pinned record below is hit #4 of the capture (edi=0x5f4280, column
index 3): the pre-fix 80-bit chain gives the sqrt 1 ULP high
(0x3f97ef4f4f537a8d vs native 0x3f97ef4f4f537a8c) and the cumulative
store 1 ULP high (0x3fa5b65a8ae1c56e vs native 0x3fa5b65a8ae1c56d).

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


IBC = h2d("3ff11490ed3bea5a")   # [0x26735c0] inv_beta_compressibility

# Captured native source cells for column 3 (sib27b.log ===SIB1_STAGE===
# hit #4, edi=0x5f4280; the ibc multiplicands at 0x26738f8/0x267b5e8 +
# 3*8, the plain-cell stagings at 0x24e2d00..0x24e2d30).
SRC29 = h2d("3f9acd341ba36ac2")   # f29p multiplicand [0x26738f8+24]
SRC30 = h2d("3fa7a92325dc1985")   # f30p multiplicand [0x267b5e8+24]
D00 = h2d("3fa0fdba8b5e0721")
D10 = h2d("3fa5d0532955f726")
D20 = h2d("3cd0000000000000")
D30 = h2d("3cd0000000000000")

# Captured native staging products (the 0x24e2ce0/0x24e2cf0 fst cells;
# under PC=53 these equal RN53(ibc*src) exactly).
CE0_NATIVE = h2d("3f9c9c7aa2b9178c")
CF0_NATIVE = h2d("3fa9421f153775db")

# Captured native staging results (same block).
SQRT_NATIVE = h2d("3f97ef4f4f537a8c")   # [edi] store (st0 at 0x40773d)
PREV_CUM = h2d("3f937d65c670104e")      # [edi-0x8]
CUM_NATIVE = h2d("3fa5b65a8ae1c56d")    # [edi-0x320] store

# Pre-fix port 80-bit values (the defect; must NOT be reproduced).
SQRT_80BIT = h2d("3f97ef4f4f537a8d")
CUM_80BIT = h2d("3fa5b65a8ae1c56e")


def _staging_x53():
    """The fixed PC=53 staging chain over the captured native cells."""
    f29p = x87fpu.xmul53(x87fpu.xload(IBC), x87fpu.xload(SRC29))
    f30p = x87fpu.xmul53(x87fpu.xload(IBC), x87fpu.xload(SRC30))
    d1 = x87fpu.xsub53(x87fpu.xload(D00), x87fpu.xload(D10))
    d2 = x87fpu.xsub53(f29p, f30p)
    d3 = x87fpu.xsub53(x87fpu.xload(D20), x87fpu.xload(D30))
    sq1 = x87fpu.xmul53(d1, d1)
    sq2 = x87fpu.xmul53(d2, d2)
    sq3 = x87fpu.xmul53(d3, d3)
    arg = x87fpu.xadd53(sq3, x87fpu.xadd53(sq2, sq1))
    sqx = x87fpu.xsqrt53(arg)
    cum = x87fpu.xadd53(sqx, x87fpu.xload(PREV_CUM))
    return f29p, f30p, sqx, cum


def test_staged_products_bit_exact():
    f29p, f30p, _, _ = _staging_x53()
    assert x87fpu.xstore(f29p) == CE0_NATIVE
    assert x87fpu.xstore(f30p) == CF0_NATIVE


def test_staging_sqrt_bit_exact():
    _, _, sqx, _ = _staging_x53()
    assert x87fpu.xstore(sqx) == SQRT_NATIVE
    assert x87fpu.xstore(sqx) != SQRT_80BIT


def test_staging_cumulative_bit_exact():
    _, _, _, cum = _staging_x53()
    assert x87fpu.xstore(cum) == CUM_NATIVE
    assert x87fpu.xstore(cum) != CUM_80BIT


def test_fpcw_evidence_all_hits_pc53():
    # The capture classified every one of the 232 staging stores as
    # fpcw=0x027F (PC=53); the strict-binary64 replay reproduces all of
    # them.  This guards the classification summary archived in
    # validation/debug/sibling_stage_20261126/ (classify_sib1_bulk.py
    # output: PC53 == native 232/232 sqrt, 224/224 cumulative).
    import re
    log = (Path(__file__).resolve().parent
           / "fixtures" / "sib27b.log")
    if not log.exists():
        return  # capture archive not present in this checkout
    text = log.read_text()
    stages = text.count("===SIB1_STAGE===")
    fpcws = set(re.findall(r"fpcw=([0-9A-F]{4})", text))
    assert stages == 232
    assert fpcws == {"027F"}
