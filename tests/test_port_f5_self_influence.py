"""Regression test: FUN_004137c3 panel_self_influence_f5 semantics.

Cycle-25 evidence (validation/debug/f5_self_20261126/):

1. fpcw=0x027F (x87 PC=53, round-to-nearest) captured live at the f5
   entry and at every captured accumulator store (native/f5_cap.log,
   native/f5_cr.log, native/f5_a15.log).  The whole function therefore
   computes in strict binary64; the port uses the x87fpu PC=53 op family
   (xadd53/...).  The earlier 80-bit (PC=64) model produced 0/15
   bit-exact accumulators on the captured first call.

2. Correction-block cross products (0x415071-0x4150cb, native/f5_cr.log
   operand capture + rigorous symbolic x87 stack trace):
       cpA = dVar22c*dVar41c - dVar40c*dVar23c
       cpB = dVar40c*dVar18c - dVar13c*dVar41c
       cpC = dVar13c*dVar23c - dVar22c*dVar18c
       combo_a = dVar23c*cpC - dVar41c*cpB
       combo_b = dVar41c*cpA - cpC*dVar18c
       combo_c = dVar18c*cpB - cpA*dVar23c
   The pre-cycle-25 port had dVar18c/dVar22c swapped in cpA/cpB and used
   cpB*dVar18c in combo_b.

3. Inner-loop dVar60/61/62 tail association (0x41460a/0x414638/0x414664
   fadd [old] BEFORE the ratio-term fadd): new = ratio_term + (product +
   old), not product + (ratio_term + old) — native/f5_loop.log
   per-iteration capture (products and olds bit-exact, stores 1 ULP off
   from iteration 1 under the wrong association, amplified ~1e5x by the
   loop cancellation into the plain acc_14/acc_15 stores).

The tests replay the captured first 0x40781f call of invocation 1
(example_naca0015_m0p35_a5p0) through the port and pin the native
results bit-exactly.
"""
import json
import os
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pansym.influence.self_influence as f5


def h2d(h):
    return struct.unpack(">d", bytes.fromhex(h))[0]


def bits(x):
    return struct.pack(">d", x).hex()


# Captured first-call entry state (native/f5_cap.log ===F5_ENTRY_1===).
CORNERS = ["0000000000000000", "0000000000000000", "3f69a1d5e3a2fdff",
           "3f69a1d5e3a2fdff", "bba0000000000000", "0000000000000000",
           "3f7733891b991a44", "3cf9828000000000", "3cd0000000000000",
           "4014000000000000", "3cd0000000000000", "4013ffffff9eafc8"]
EVALPTS = ["3f59a1d5e3a2fdff", "3f5733891b9933c6", "4003ffffffcf57e4"]
INTS = [1, 0, 1, 1, 0]          # scratch_init, sign_flip, mca, mcb, count
SELS = [1, 0]                   # mirror_pass_selector_a/b

# Native post-call accumulator block (===F5_POST_1===).
POST = ["3fbed469d0fee484", "3fdc0ae5d57bcd5c", "3f36fb5b1f3f1df5",
        "3fdcab5c7810ea44", "3fb3899d49ed789f", "3f2319455116791c",
        "3bec000000000000", "bbe2000000000000", "bb3c000000000000",
        "bd17cdea388bef92", "bef7352c8499a1b0", "be4755327806b05a",
        "bfe076a74b844a34", "3fe2303ba761e568", "3f31f0cd1a6c7915"]

# Correction-block center differences (native/f5_cr.log ===CR_SLOTS===)
# and the captured native products/combos formed from them.
CDIFF = {"d13c": "3f69a1d5e3a2fdff", "d18c": "0000000000000000",
         "d22c": "be28540e00000000", "d23c": "4013ffffffcf57e4",
         "d40c": "3f6733891b9933c6", "d41c": "bf6733891b9900c1"}
NAT_CR = {"cpA": None,  # derived below from the captured products
          "a13_add": "bfe076a713470389",   # cpA*m1  (===CR_A13=== st0)
          "a15_add": "3f351988de16a9ef",   # cpB*m1  (===CR_A15=== st0)
          "a14_add": "3fe2303b77453624",   # cpC*m1  (===CR_A14=== st0)
          "combo_a": "3fb4066f854189d7",   # ===CR_CA=== st0
          "combo_b": "3f0507021c5912c8",   # ===CR_CB=== st0
          "combo_c": "3fb220431d0b657c"}   # ===CR_CC=== st0

# Inner-loop iteration-0 products/olds and the iteration-1 olds (==
# iteration-0 stores) from native/f5_loop.log; the iteration-0 store
# values pin the ratio_term + (product + old) association.
LOOP_P61_IT0 = -0.7578203953414003     # ===D61P=== hit 1 st0
LOOP_O61_IT0 = h2d("bfe76df37e66983f")
LOOP_P62_IT0 = -701.8331173512836      # ===D62P=== hit 1 st0
LOOP_O62_IT0 = h2d("c084846d9485c9d9")
LOOP_O61_IT1 = h2d("bff7d7018f72c557")  # ===D61P=== hit 2 mem (old)
LOOP_O62_IT1 = h2d("c095398be6f9f322")  # ===D62P=== hit 2 mem (old)


def _poke_entry_state():
    for k in range(12):
        f5.f5_quad_corners[k].value = h2d(CORNERS[k])
    f5.eval_point_a.value = h2d(EVALPTS[0])
    f5.eval_point_b.value = h2d(EVALPTS[1])
    f5.eval_point_c.value = h2d(EVALPTS[2])
    (f5.scratch_init_flag.value, f5.sign_flip_flag.value,
     f5.mirror_config_a.value, f5.mirror_config_b.value,
     f5.center_correction_count.value) = INTS
    (f5.mirror_pass_selector_a.value,
     f5.mirror_pass_selector_b.value) = SELS
    f5.mirror_plane_offset.value = 0.0
    accs = [f5.f5_acc_01, f5.f5_acc_02, f5.f5_acc_03, f5.f5_acc_04,
            f5.f5_acc_05, f5.f5_acc_06, f5.f5_acc_07, f5.f5_acc_08,
            f5.f5_acc_09, f5.f5_acc_10, f5.f5_acc_11, f5.f5_acc_12,
            f5.f5_acc_13, f5.f5_acc_14, f5.f5_acc_15]
    for a in accs:
        a.value = 0.0
    for k in range(20):
        f5.f5_scratch[k].value = 0.0
    return accs


def _run_first_call(extra_env=None):
    accs = _poke_entry_state()
    saved = {}
    tmp = None
    if extra_env:
        tmp = tempfile.TemporaryDirectory()
        for k, v in extra_env.items():
            saved[k] = os.environ.get(k)
            os.environ[k] = os.path.join(tmp.name, v)
    try:
        f5.panel_self_influence_f5()
        out = [a.value for a in accs]
        logs = {}
        if extra_env:
            for k, v in extra_env.items():
                p = os.path.join(tmp.name, v)
                with open(p) as fh:
                    logs[k] = [json.loads(line) for line in fh]
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        if tmp is not None:
            tmp.cleanup()
    return out, logs


def test_first_call_outputs_match_native_bit_exactly():
    out, _ = _run_first_call()
    got = [bits(v) for v in out]
    assert got == POST, "\n".join(
        "acc_%02d port %s native %s" % (i + 1, g, n)
        for i, (g, n) in enumerate(zip(got, POST)) if g != n)


def test_correction_block_cross_products_match_native():
    # cpA/cpB/cpC from the captured center diffs (strict binary64).
    d13c, d18c = h2d(CDIFF["d13c"]), h2d(CDIFF["d18c"])
    d22c, d23c = h2d(CDIFF["d22c"]), h2d(CDIFF["d23c"])
    d40c, d41c = h2d(CDIFF["d40c"]), h2d(CDIFF["d41c"])
    cpA = d22c * d41c - d40c * d23c
    cpB = d40c * d18c - d13c * d41c
    cpC = d13c * d23c - d22c * d18c
    # The port's correction block must form these exact values: check via
    # the env-gated intermediates hook (cp1/cp2/cp3 = fVar72c/in_ST2c/
    # fVar75c).
    _, logs = _run_first_call({"PANSYM_TRACE_F5ACC3": "acc3.jsonl"})
    rec = logs["PANSYM_TRACE_F5ACC3"][0]
    assert bits(rec["cp1"]) == bits(cpA)
    assert bits(rec["cp2"]) == bits(cpB)
    assert bits(rec["cp3"]) == bits(cpC)
    # combo_a/b/c per the native formulas, pinned against the captured
    # native products.
    combo_a = d23c * cpC - d41c * cpB
    combo_b = d41c * cpA - cpC * d18c
    combo_c = d18c * cpB - cpA * d23c
    assert bits(combo_a) == NAT_CR["combo_a"]
    assert bits(combo_b) == NAT_CR["combo_b"]
    assert bits(combo_c) == NAT_CR["combo_c"]
    assert bits(rec["ca"]) == NAT_CR["combo_a"]


def test_loop_tail_association_matches_native():
    # With the native association new = ratio_term + (product + old), the
    # iteration-0 stores (== iteration-1 olds) reproduce the captured
    # native values; the pre-cycle-25 association
    # product + (ratio_term + old) is 1 ULP off on o61 already at
    # iteration 1.
    _, logs = _run_first_call({"PANSYM_TRACE_F5LOOP": "loop.jsonl"})
    recs = logs["PANSYM_TRACE_F5LOOP"]
    assert bits(recs[0]["p61"]) == bits(LOOP_P61_IT0)
    assert bits(recs[0]["o61"]) == bits(LOOP_O61_IT0)
    assert bits(recs[0]["p62"]) == bits(LOOP_P62_IT0)
    assert bits(recs[0]["o62"]) == bits(LOOP_O62_IT0)
    assert bits(recs[1]["o61"]) == bits(LOOP_O61_IT1)
    assert bits(recs[1]["o62"]) == bits(LOOP_O62_IT1)
