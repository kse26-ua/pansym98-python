"""cross_epsilon_test (FUN_00444ead) — 3D cross-product magnitude epsilon
test between two segment-difference vector pairs.

Native: 0x444ead .. 0x444f80, 211 addresses, 2 blocks (Ghidra 12.2).
Native signature: void FUN_00444ead() [unknown; body shows
void FUN_00444ead(int *param_1, uint *param_2)  [stdcall, RET 0x8]]
Callers: 0x443caf (polished: block_candidate_pack_normals, passes
[candidate_idx] and a 1-element flag list).  Callee: sqrt_wait_stub
(FUN_0044c058, polished).

Translation notes (facts preserved from the literal translation):
- Element index i = *param_1.  Two segment-difference vectors are read
  from the G61xxx-family scratch block (module-local sparse views; the
  caller writes the family through its own arrays at 600-element field
  stride — native storage is shared, each module models its own view and
  the integration layer reconciles the aliasing, per the sibling
  FUN_00443caf convention):
    a = (G6260F8[i] - G6215F8[i],
         G62F6F8[i] - G62ABF8[i],
         G61CAF8[i] - G617FF8[i])
    b = (G631C78[i] - G62D178[i],
         G628678[i] - G623B78[i],
         G61F078[i] - G61A578[i])
  The x87 stack computes the first two cross components:
    fVar6 = a.x*b.x - a.y*b.y_of_b(fVar3)      (in_ST-order per asm)
    fVar4 = a.y*fVar2 - fVar5, with
    fVar2 = b.z (G61F078-G61A578), fVar3 = b.y (G628678-G623B78),
    fVar5 = a.z*b.x.
- The value in ST0 at CALL 0x44c058 is the SUM OF SQUARES
  fVar6*fVar6 + fVar4*fVar4 (native 0x444f31-0x444f48: FLD ST6;
  FMUL ST7; FADDP ST2,ST0; FLD ST0; FMUL ST1; FADD ST0,ST2 leaves the
  norm on ST0) — passed positionally as the ST0 argument per the
  established convention.  The callee's FSQRT wrapper tail leaves
  sqrt(norm) in ST0, modelled with math.sqrt (correctly-rounded
  binary64; [80-bit]: the native norm and root run in float10).
- Final gate: FABS; FCOMP 1e-5; FNSTSW; AND AH,0x5; SETNP -> *param_2 =
  (ordered) ABS(result) < 1e-5.  0x47ab10 = 1e-5 (banked).
  NaN compares unordered -> flag 0 in both models.
- float10 modelled as binary64.


Moved from the flat ``port_sync/FUN_00444ead.py`` to
``pansym/geometry/cross_epsilon_test.py`` (deep-refactor step 29b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00444ead.py``
is now a module-alias transition shim resolving to this
module object."""

import math

from pansym.native.crtmath import sqrt_wait_stub  # native 0x44c058 (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

C_1EM5 = 1e-05               # double @ 0x47ab10


class _F64Arr:
    """Sparse float64 cell block; missing elements read as 0.0
    (zero-initialized .data storage), negative indices included."""

    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx):
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx, v):
        self.cells[idx] = float(v)


# Segment-pair scratch arrays (native addresses; see family map above).
G61CAF8 = _SF64Arr(0x61CAF8)   # @ 0x61caf8  a.z (arena-backed: shared native array)
G617FF8 = _SF64Arr(0x617FF8)   # @ 0x617ff8  a.z partner (arena-backed: shared native array)
G6260F8 = _SF64Arr(0x6260F8)   # @ 0x6260f8  a.x (arena-backed: shared native array)
G6215F8 = _SF64Arr(0x6215F8)   # @ 0x6215f8  a.x partner (arena-backed: shared native array)
G62F6F8 = _SF64Arr(0x62F6F8)   # @ 0x62f6f8  a.y (arena-backed: shared native array)
G62ABF8 = _SF64Arr(0x62ABF8)   # @ 0x62abf8  a.y partner (arena-backed: shared native array)
G61F078 = _SF64Arr(0x61F078)   # @ 0x61f078  b.z (arena-backed: shared native array)
G61A578 = _SF64Arr(0x61A578)   # @ 0x61a578  b.z partner (arena-backed: shared native array)
G628678 = _SF64Arr(0x628678)   # @ 0x628678  b.y (arena-backed: shared native array)
G623B78 = _SF64Arr(0x623B78)   # @ 0x623b78  b.y partner (arena-backed: shared native array)
G631C78 = _SF64Arr(0x631C78)   # @ 0x631c78  b.x (arena-backed: shared native array)
G62D178 = _SF64Arr(0x62D178)   # @ 0x62d178  b.x partner (arena-backed: shared native array)


def cross_epsilon_test(param_1: list, param_2: list) -> None:
    """Mirror of 0x444ead..0x444f7f (stdcall, RET 0x8).

    param_1: 1-element list holding the element index (native int*).
    param_2: 1-element list receiving the 0/1 epsilon-test flag
             (native uint*; 1 iff |a x b| < 1e-5, ordered compare).
    The native returns void; its ST1 residue (dead in all callers) has
    no Python equivalent.
    """
    i = param_1[0]
    # 0x444eb4-0x444f1a: cross-product stack (per Ghidra pseudo)
    fVar2 = G61F078[i] - G61A578[i]          # b.z difference
    fVar3 = G628678[i] - G623B78[i]          # b.y difference
    fVar6 = (G6260F8[i] - G6215F8[i]) * (G631C78[i] - G62D178[i]) \
        - (G62F6F8[i] - G62ABF8[i]) * fVar3
    fVar5 = (G61CAF8[i] - G617FF8[i]) * (G631C78[i] - G62D178[i])
    fVar4 = (G62F6F8[i] - G62ABF8[i]) * fVar2 - fVar5
    # 0x444f1a-0x444f48: ST0 at CALL = fVar6*fVar6 + fVar4*fVar4 (norm)
    norm_sq = fVar6 * fVar6 + fVar4 * fVar4              # [80-bit]
    sqrt_wait_stub(norm_sq)      # WAIT-stub side effects (op-code slot)
    fVar2 = math.sqrt(norm_sq)   # native ST0 result: FSQRT wrapper tail
    # 0x444f48-0x444f7c: *param_2 = (ABS(fVar2) < 1e-5) ordered
    param_2[0] = 1 if abs(fVar2) < C_1EM5 else 0
    return


# Backward-compatible native alias (FUN_00443caf imports FUN_00444ead).
FUN_00444ead = cross_epsilon_test
