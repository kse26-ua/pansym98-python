"""block_candidate_pack_normals (FUN_00443caf) — per-row candidate block
packs (A/B) with a cross-product epsilon pick, a 3-field 4-sum box scale,
and cross-product normal emission scaled by C_47AB40/|n|.

Native: 0x443caf .. 0x44400f (exclusive end), 864 addresses, 17 basic
blocks (Ghidra 12.2).  Callers: 0x43b8a1, 0x405c30, 0x435e68.
Callees: FUN_00444ead (0x444ead, cross-product epsilon test, translated —
pending export in another stream; guarded), FUN_0044c058
(0x44c058, sqrt_wait_stub, polished; sole argument is ST0 at CALL,
returns the ST0 result).

Translation notes (preserved from the raw):
- Section 1 (0x443cd0 loop, iVar4 = *param_1 iterations, row cursor
  slide +1/iter into F24EBCA0): for each row, TWO candidate 12-field
  packs are written into the G617FF8 family at element candidate_idx
  (1-based; family = ONE array, 12 fields at elem offsets
  F12G = {0,600,...,6600}, stride 600).  Candidate A offsets (per asm
  0x443d0d-0x443d47): src = c + {0,-600,600,0,2400,1800,3000,2400,
  4800,4200,5400,4800}; candidate B (0x443d99-0x443dd3): c + {0,600,
  1200,0,2400,3000,3600,2400,4800,5400,6000,4800}.  After each pack
  FUN_00444ead(&candidate_idx, &DAT_005fe6d0) runs a cross-product
  epsilon test; its double return is DEAD (never consumed natively).
  Flag update (verified asm 0x443d65-0x443d72 / 0x443ddd-0x443de9):
  after A: iVar3 = candidate_idx-1 if DAT_005fe6d0 == 1 else candidate_idx;
  after B: iVar3 = candidate_idx-1 if DAT_005fe6d0 == 1 else candidate_idx
  (pseudo renders both identically; native JZ/JNZ polarities checked).
  New candidate index candidate_idx = iVar3 + 1.  *param_2 = iVar3.
- Section 2 (0x43e82, iVar3 iterations): G607980[c + {0,1200,2400}] =
  (sum of 4 G61A580 elems at stride-1200 groups starting {-1200,
  +3600, +8400}) * C_47AB58.  Cursors slide +1.  Offsets verified
  against asm LEA slide (+8 folded into the [ESI+0x2578]-style
  displacements).
- Section 3 (0x43f08, iVar3 iterations): full x87 stack trace
  (FSTP ST(k) keep-copy; FMULP ST(k) leaves product at ST(k-1))
  VERIFIED against Ghidra — no divergence.  Six differences from
  G618000 (cursor slide +1, 0-based):
    A = g[c+2400]-g[c]      B = g[c+7200]-g[c+4800]
    C = g[c+12000]-g[c+9600] D = g[c+3600]-g[c+1200]
    E = g[c+8400]-g[c+6000] F = g[c+13200]-g[c+10800]
  dVar1 = B*F - C*E; dVar2 = C*D - A*F; dVar3 = A*E - B*D (stored
  [EBP-0x10]/[-0x18]/[-0x20]).  ST0 at CALL sqrt_wait_stub =
  dVar1^2 + dVar2^2 + dVar3^2 (asm 0x443f9a-0x443fba FADDP chain).
  q = C_47AB40 / ret; G615A80[c] = ret * C_47AB38;
  G615A80[c-3600] = -(dVar1*q); [c-2400] = -(dVar2*q); [c-1200] =
  -(dVar3*q).  Cursors slide +1.
- Region aliases (documented, modelled as separate arrays like Ghidra):
  G61A580 = G617FF8-family field 600, elem +1 view; G618000 = same
  family elem +1 view (different field base).  G607980/G615A80
  standalone.  Negative-index reads default to 0.0 (sparse cells).
- Constants: C_47AB58 = 0.25 (banked iter 7).  C_47AB38 UNRESOLVED
  (conflicting prior bankings 0.5 vs 0.001f — iter 10 flag).
  C_47AB40 UNRESOLVED (new).


Moved from the flat ``port_sync/FUN_00443caf.py`` to
``pansym/geometry/block_candidate_pack_normals.py`` (deep-refactor step 29b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_00443caf.py``
is now a module-alias transition shim resolving to this
module object."""

try:
    from pansym.geometry.cross_epsilon_test import FUN_00444ead as cross_epsilon_test  # 0x444ead
except ImportError:
    def cross_epsilon_test(*args):
        raise NotImplementedError(
            "FUN_00444ead (0x444ead) is a pending export")
from pansym.native.crtmath import sqrt_wait_stub  # native 0x44c058 (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

C_47AB58 = 0.25              # double @ 0x47ab58 (banked iter 7)
C_47AB38 = 0.0               # double @ 0x47ab38 (UNRESOLVED; 0.5 vs 0.001f conflict)
C_47AB40 = 0.0               # double @ 0x47ab40 (UNRESOLVED runtime value)

F12G = [600 * j for j in range(12)]            # G617FF8-family field elem offsets
PACK_A = [0, -600, 600, 0, 2400, 1800, 3000, 2400, 4800, 4200, 5400, 4800]
PACK_B = [0, 600, 1200, 0, 2400, 3000, 3600, 2400, 4800, 5400, 6000, 4800]
S2_DST = [0, 1200, 2400]                        # G607980 field offsets
S2_SRC_START = [-1200, 3600, 8400]              # 4-sum groups, stride 1200
DIFF_PAIRS = [(2400, 0), (7200, 4800), (12000, 9600),
              (3600, 1200), (8400, 6000), (13200, 10800)]  # (hi, lo) -> A..F


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[idx] = float(v)


class _IArr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> int:
        return self.cells.get(idx, 0)

    def __setitem__(self, idx: int, v: int) -> None:
        self.cells[idx] = int(v)


F24EBCA0 = _SF64Arr(0x24EBCA0)   # @ 0x24ebca0 (source rows) (arena-backed: shared native array)
G617FF8 = _SF64Arr(0x617FF8)     # @ 0x617ff8 (12 fields, stride 600, 1-based) (arena-backed: shared native array)
G607980 = _SF64Arr(0x607980)     # @ 0x607980 (box-scale destination) (arena-backed: shared native array)
G61A580 = _SF64Arr(0x61A580)     # @ 0x61a580 (alias: G617FF8 field600 elem+1) (arena-backed: shared native array)
G618000 = _SF64Arr(0x618000)     # @ 0x618000 (alias: G617FF8 elem+1 view) (arena-backed: shared native array)
G615A80 = _SF64Arr(0x615A80)     # @ 0x615a80 (normal emission) (arena-backed: shared native array)
DAT_005FE6D0 = [0]               # @ 0x5fe6d0 (int flag cell)


def block_candidate_pack_normals(row_count_cell, chosen_count_cell) -> None:
    """Mirror of 0x443caf..0x44400e (cdecl).

    Section 1 writes two candidate 12-field packs per source row and uses
    the cross-product epsilon test to pick the surviving candidate count.
    Section 2 box-scales three destination fields from 4-sums of the
    candidate family.  Section 3 emits unit-scaled cross-product normals
    (scaled by C_47AB40/|n|, magnitude C_47AB38*|n|) into G615A80.
    """
    chosen = 0                                 # iVar3
    rows_left = row_count_cell[0]              # iVar4
    if 0 < rows_left:
        row = 0                                # c, puVar6 cursor F24EBCA0
        while True:
            # candidate A pack (0x443d0d)
            candidate_idx = chosen + 1         # local_8 (1-based)
            for j in range(12):
                G617FF8[candidate_idx + F12G[j]] = F24EBCA0[row + PACK_A[j]]
            cross_epsilon_test([candidate_idx], DAT_005FE6D0)  # return dead
            chosen = candidate_idx + -1
            if DAT_005FE6D0[0] != 1:
                chosen = candidate_idx
            # candidate B pack (0x443d99)
            candidate_idx = chosen + 1
            for j in range(12):
                G617FF8[candidate_idx + F12G[j]] = F24EBCA0[row + PACK_B[j]]
            cross_epsilon_test([candidate_idx], DAT_005FE6D0)  # return dead
            chosen = candidate_idx
            if DAT_005FE6D0[0] == 1:
                chosen = candidate_idx + -1
            rows_left = rows_left + -1
            row = row + 1
            if rows_left <= 0:
                break
    chosen_count_cell[0] = chosen              # *param_2
    if 0 < chosen:
        # section 2 (0x43e82): 3-field 4-sum box scale into G607980
        rows_left = chosen
        dst = 0                                # pdVar5, cursor G607980
        src = 0                                # pdVar7, cursor G61A580
        while True:
            rows_left = rows_left + -1
            for k in range(3):
                s = 0.0
                base = src + S2_SRC_START[k]
                for m in range(4):
                    s = s + G61A580[base + 1200 * m]
                G607980[dst + S2_DST[k]] = s * C_47AB58
            dst = dst + 1
            src = src + 1
            if rows_left <= 0:
                break
    if 0 < chosen:
        # section 3 (0x43f08): cross-product normal via G618000 -> G615A80
        src = 0                                # pdVar5, cursor G618000
        dst = 0                                # pdVar7, cursor G615A80
        while True:
            g = G618000
            c = src
            diffs = [g[c + hi] - g[c + lo] for (hi, lo) in DIFF_PAIRS]
            A, B, C, D, E, F = (diffs[0], diffs[1], diffs[2],
                                diffs[3], diffs[4], diffs[5])
            dVar1 = B * F - C * E
            dVar2 = C * D - A * F
            dVar3 = A * E - B * D
            # ST0 arg = dVar1^2 + dVar2^2 + dVar3^2 (FADDP chain);
            # the ST0 RESULT is a runtime-helper value modelled as the
            # stub's return (injectable in tests).
            norm = sqrt_wait_stub(dVar1 * dVar1 + dVar2 * dVar2
                                  + dVar3 * dVar3)
            scale_q = C_47AB40 / norm          # in_ST1
            G615A80[dst] = norm * C_47AB38
            G615A80[dst - 0xe10] = -(dVar1 * scale_q)
            G615A80[dst - 0x960] = -(dVar2 * scale_q)
            G615A80[dst - 0x4b0] = -(dVar3 * scale_q)
            src = src + 1
            dst = dst + 1
            chosen = chosen + -1
            if chosen <= 0:
                break
    return


FUN_00443caf = block_candidate_pack_normals  # legacy alias
