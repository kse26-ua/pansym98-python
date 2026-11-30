"""Regression test: FUN_00406af4 mA assembly-loop accumulation stores.

Cycle-24 evidence (validation/debug/ma_assembly_20261126/): the native
x87 control word at the 06af4 assembly-loop store sites is 0x027F
(PC=53, round-to-nearest), captured live at the FADD instructions.  The
plane-A accumulation stores replay as strict binary64 chains in the
native op order over the native cdb-captured operands:

- 672/672 S997 (0x407997, mA += (sel*ibc)*w0 + cell)
- 8/8   S9F4 (0x4079f4, mA += (sel*ibc)*wp + cell)
- 32/32 S898 (0x407898, mA += d70*ibc + cell)
- 8/8   S84F (0x40784f, mA += d58*ibc + cell)
- 32/32 SE9B (0x407e9b, mA += (S*dx)*ibc + cell)

while the 80-bit emulation produces 1-ULP-off ADDENDS on 183/672 S997
and 2/8 S9F4 captured stores.  These tests pin the binary64 store
semantics against the captured native (operands -> stored) pairs and
guard against reintroducing the 80-bit model.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pansym.influence.assembly import _mac_f64
import pansym.native.x87 as x87fpu


def h2d(h):
    return struct.unpack("<d", struct.pack("<Q", int(h, 16)))[0]


def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


IBC = h2d("3ff11490ed3bea5a")          # [0x26735c0] inv_beta_compressibility
W0 = h2d("3f7a817674157000")           # [0x5f4268] segment distance

# S898 (0x407898, mA cell 0x1dcb188): d70*ibc + old -> native stored
# (native/ma_asm.log ===S898=== hits 1-2, invocation 1).
S898_VECTORS = [
    ("3fa39d4f8d5f2162", "0000000000000000", "3fa4f05ad4456078"),
    ("3fa3167f7727ea20", "3fa4f05ad4456018", "3fb4a865a3da52e2"),
]

# S997 (0x407997, case 0 select sel = d88+da0): (sel*ibc)*w0 + old.
# (native/ma_asm.log ===S997=== hits, invocation 1; cells 0x1dcb188 and
# 0x1dcb180).  Vectors 1/3/4 have f80-sensitive addends (the 80-bit
# model produces a 1-ULP-off addend vs the captured native st0).
S997_VECTORS = [
    ("3c14000000000000", "bd5529d92c48d23e", "3fa4f05ad4456078",
     "3fa4f05ad4455f4d"),
    ("3be8000000000000", "bd4c9b47c7f86594", "3fa4f05ad4455f4d",
     "3fa4f05ad4455e83"),
    ("bc13400000000000", "bd13a02ddfc10afc", "3fde9aec227dec0d",
     "3fde9aec227dec0b"),
    ("bc12400000000000", "bd3815b25beee8b6", "3fa4f05ad4455c45",
     "3fa4f05ad4455bf0"),
]

# S9F4 (0x4079f4, cell 0x1dcb4a0): (sel*ibc)*wp + old
# (native/ma_asm2.log ===S9F4=== hits 1-2).
S9F4_VECTORS = [
    ("3c12000000000000", "bd3140cf26c449cd", "3f7a817674157000",
     "bfb65f0754edcb72", "bfb65f0754edcb91"),
    ("bbe0000000000000", "3d3140cf1d5b342a", "3f7a8176740aeced",
     "3fd07bde59c3569e", "3fd07bde59c356a6"),
]


def test_s898_store_matches_native_bit_exactly():
    for d70, old, exp in S898_VECTORS:
        got = _mac_f64(h2d(d70), IBC, h2d(old))
        assert bits(got) == bits(h2d(exp)), (d70, old, exp)


def test_s997_store_matches_native_bit_exactly():
    for d88, da0, old, exp in S997_VECTORS:
        sel = h2d(d88) + h2d(da0)          # native case-0 sum (RN53)
        got = _mac_f64(sel * IBC, W0, h2d(old))
        assert bits(got) == bits(h2d(exp)), (d88, da0, old, exp)


def test_s997_addend_precision_guard():
    """The 80-bit model must NOT reproduce the captured native addends
    for the f80-sensitive vectors (guards against reintroducing f80)."""
    sensitive = 0
    for d88, da0, old, exp in S997_VECTORS:
        sel64 = h2d(d88) + h2d(da0)
        add64 = (sel64 * IBC) * W0
        sel80 = x87fpu.xadd(x87fpu.xload(h2d(d88)), x87fpu.xload(h2d(da0)))
        add80 = x87fpu.xstore(x87fpu.xmul(
            x87fpu.xmul(sel80, x87fpu.xload(IBC)), x87fpu.xload(W0)))
        # f64 addend feeds the native-exact store
        assert bits(add64 + h2d(old)) == bits(h2d(exp))
        if bits(add80) != bits(add64):
            sensitive += 1
    assert sensitive >= 2, (
        "expected >=2 f80-sensitive addends among the pinned vectors; "
        "the captured native addends are strict binary64")


def test_s9f4_store_matches_native_bit_exactly():
    for d88, da0, wp, old, exp in S9F4_VECTORS:
        sel = h2d(d88) + h2d(da0)
        got = _mac_f64(sel * IBC, h2d(wp), h2d(old))
        assert bits(got) == bits(h2d(exp)), (d88, da0, wp, old, exp)


def test_se9b_zero_diff_store():
    """SE9B (0x407e9b): the captured r0c1 addends are exactly 0.0
    (dx == 0 on the symmetry plane): (S*0)*ibc + old == old."""
    S = h2d("3f7a817674157000")
    old = h2d("3fb4a865a3da5313")
    got = _mac_f64(S * 0.0, IBC, old)
    assert bits(got) == bits(old)
