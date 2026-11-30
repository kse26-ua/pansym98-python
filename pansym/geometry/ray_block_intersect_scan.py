"""ray_block_intersect_scan (FUN_0044400f) — per-row ray/plane-block
intersection test over the G607980/G618000 strips; on hit writes the hit
point to G675520/28/30 and sets DAT_024e47f8 = 1, else 0.

Native: 0x44400f .. 0x4444ae2 (exclusive end), 2771 addresses, 52 basic
blocks (Ghidra 12.2).  Callers: 0x43b8a1, 0x405c30, 0x435e68.
Callee: FUN_0044c058 (0x44c058, sqrt_wait_stub, polished; sole argument
is ST0 at CALL, returns the ST0 result — a runtime-helper value modelled
as the stub's return, injectable in tests).

Translation notes (offsets verified against decompiled asm.txt):
- G607980 fields {0,1200,2400,3600,4800,6000} and G618000 fields
  {0,1200,...,13200} (4 verts x 3 coords: x {0,1200,2400,3600},
  y {4800,6000,7200,8400}, z {9600,10800,12000,13200}); row cursors
  slide +1 per outer iteration.
- Ray delta: ray_dx/dy/dz = F24E4818/20/28 - F24E4800/08/10.
- Gate polarities: native = comparison OR NaN continues (FCOMP C2/C3
  set on unordered); Ghidra renders plain C compares (NaN -> skip).
  Translated per assembly via `not (x > C)` forms. Sites: 0x4440ae
  (denom<=C_47AB50 or NaN), 0x4440fd (|denom|>=C_47AB48 or NaN ->
  t-path), 0x44412c (|plane_offset|<=C_47AB48 or NaN -> edge path),
  0x444135 (|plane_offset|>=C_47AB48 or NaN -> t-path), 0x44460e
  (t>=C_47AB50 or NaN), 0x44462f (t<=C_47AB40 or NaN), 0x4448c1
  (best-dist<=min or NaN), 0x444a20 (acc-field<=C_47AB30 or NaN
  -> found), 0x444220 (edge-len<=C_47AB48 or NaN).
- ST0 args at every sqrt_wait_stub call = SUM OF THREE SQUARES; Ghidra
  renders only two (pseudo lines 132/140/148/156/249/255/266) —
  VERIFIED DIVERGENCE, translated per assembly.
- Store tables use [EBP-x] slots whose Ghidra dVar names are STALE
  (slot reuse). Translated per address; see FE... helper mapping
  below (loop-1 table asm 656-694; loop-2 table asm 266-301 with
  reference point (G607980[c+0], [c+1200], [c+2400]) throughout).
- acc-field accumulation (pseudo 228) verified: acc =
  c058(fVar38^2+fVar39^2+in_ST2^2) * C_47AB38 + acc (asm 738-747).
- The min-scan (pseudo 164-171) verified: update iff cur < next
  ORDERED (asm FCOMP/AND 0x5/JP fall-through).
- UNRESOLVED (FUN_0043f28c precedent): the edge-path interior
  (pseudo 240-353, asm 104-448) was NOT exhaustively reconciled at
  operand level (deep FSTP/FMULP shuffle, ~60 instr). Two SUSPECTED
  divergences flagged, translated per Ghidra:
    S1 asm 0x44447d FSUBRP ST4,ST0 -> native in_ST3 = (dVar8-fVar40)*
       in_ST1 - (dVar7-fVar39)*fVar38 (OPPOSITE SIGN vs pseudo 316).
    S2 asm 0x444490-49: native last in_ST0 term order dVar9*fVar38 -
       dVar17*in_ST1 (SWAPPED vs pseudo 319).
- 0x5fe610-family/0x5fe650-family cells modelled as ONE table
  T5FE5E8 with elem = (addr - 0x5fe5e8)/8; distance cells
  0x5fe6b0..0x5fe6c8 are T5FE5E8[25..28].
- Constants: C_47AB30/0x47ab38/0x47ab40/0x47ab48/0x47ab50 all
  UNRESOLVED runtime doubles (0x47ab38 has conflicting prior
  bankings 0.5 vs 0.001f, iter-10 flag).


Moved from the flat ``port_sync/FUN_0044400f.py`` to
``pansym/geometry/ray_block_intersect_scan.py`` (deep-refactor step 29b,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044400f.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import sqrt_wait_stub  # native 0x44c058 (polished)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store

C_47AB30 = 0.0               # double @ 0x47ab30 (UNRESOLVED)
C_47AB38 = 0.0               # double @ 0x47ab38 (UNRESOLVED; 0.5 vs 0.001f)
C_47AB40 = 0.0               # double @ 0x47ab40 (UNRESOLVED)
C_47AB48 = 0.0               # double @ 0x47ab48 (UNRESOLVED)
C_47AB50 = 0.0               # double @ 0x47ab50 (UNRESOLVED)
# CONCAT44(DAT_0047ab54, DAT_0047ab50) = the double at 0x47ab50 (hi 0x47ab54)
# CONCAT44(DAT_0047ab44, DAT_0047ab40) = the double at 0x47ab40 (hi 0x47ab44)


class _F64Arr:
    __slots__ = ("name", "cells")

    def __init__(self, name: str):
        self.name = name
        self.cells = {}

    def __getitem__(self, idx: int) -> float:
        return self.cells.get(idx, 0.0)

    def __setitem__(self, idx: int, v: float) -> None:
        self.cells[idx] = float(v)


G607980 = _SF64Arr(0x607980)     # @ 0x607980 (fields {0,1200,...,6000+}) (arena-backed: shared native array)
G618000 = _SF64Arr(0x618000)     # @ 0x618000 (fields {0,1200,...,13200}) (arena-backed: shared native array)
T5FE5E8 = _SF64Arr(0x5FE5E8)     # @ 0x5fe5e8 (table, elem=(addr-0x5fe5e8)/8) (arena-backed: shared native array)

# scalar cells
F24E4800 = _SF64Arr(0x24E4800)   # @ 0x24e4800 (ray origin / extent base) (arena-backed: shared native array)
F24E4818 = _SF64Arr(0x24E4818)   # @ 0x24e4818 (arena-backed: shared native array)
F24E4820 = _SF64Arr(0x24E4820)   # @ 0x24e4820 (arena-backed: shared native array)
F24E4828 = _SF64Arr(0x24E4828)   # @ 0x24e4828 (arena-backed: shared native array)
G675520 = _SF64Arr(0x675520)     # @ 0x675520 (hit point xyz) (arena-backed: shared native array)
DAT_024E47F8 = [0]               # @ 0x24e47f8 (int flag)

# address -> T5FE5E8 element constants (elem = (addr - 0x5fe5e8) / 8)
E5F0 = 1     # 0x5fe5f0  (iVar37*8 + 0x5fe5e8, iVar37=1..4 -> elems 1..4)
E610 = 5     # 0x5fe610  (loop-1 pdVar35[-4] cursor: elems 5..8)
E628 = 8     # 0x5fe628  (&DAT_005fe628 + iVar37*8 -> elems 9..12)
E630 = 9     # 0x5fe630  (loop-1 pdVar35 cursor: elems 9..12)
E608i = 4    # 0x5fe608  (&DAT_005fe608 + iVar37*8 -> elems 5..8)
E650 = 13    # 0x5fe650  (loop-2 pdVar35 cursor: elems 13..16; +4=17, +8=21)
E648 = 12    # 0x5fe648  (&DAT_005fe648 + iVar33*8 -> elems 13..16)
E668 = 16    # 0x5fe668  (&DAT_005fe668 + iVar33*8 -> elems 17..20)
E688 = 20    # 0x5fe688  (&DAT_005fe688 + iVar33*8 -> elems 21..24)
EDIST = 25   # 0x5fe6b0  (4 distance cells elems 25..28)


def ray_block_intersect_scan(row_count_cell) -> None:
    """Mirror of 0x44400f..0x4444ae1 (cdecl).

    For each of the *row_count_cell strip rows: ray-vs-block gate on the
    plane denominator; the near-parallel/edge path tests two edge lengths
    and runs a four-vertex inside test writing the accumulated
    cross-product residual against C_47AB30; the regular path intersects
    the ray with the block plane, keeps the hit iff its distance to the
    nearest vertex reference does not exceed the vertex minimum, then
    runs the same four-vertex inside test.  On success writes the hit
    point to G675520 and sets DAT_024e47f8 = 1 (0 after a full scan).
    """
    rows_left = row_count_cell[0]              # local_20
    ray_dx = F24E4818[0] - F24E4800[0]         # dVar19
    ray_dy = F24E4820[1] - F24E4800[1]         # dVar20
    ray_dz = F24E4828[2] - F24E4800[2]         # dVar21
    if 0 < rows_left:
        row = 0                    # c (row cursor, slide +1)
        while True:
            g6 = G607980
            g8 = G618000
            t = T5FE5E8
            # plane point fields
            dVar6 = g6[row + 4800]     # [EBP-0x48]  (local_24[0x12c0])
            dVar22 = g6[row + 0]       # [EBP-0x28]
            dVar7 = g6[row + 3600]     # [EBP-0x40]  (local_24[0xe10])
            dVar31 = g6[row + 2400]    # [EBP-0x38]  (*pdVar1)
            dVar5 = g6[row + 6000]     # [EBP-0x50]  (local_24[6000])
            dVar30 = g6[row + 1200]    # *pdVar35 (all dVar3..dVar31 copies)
            # denom = ray . (dVar7, dVar6, dVar5)   (asm 43-66)
            denom = (ray_dx * dVar7 + ray_dy * dVar6) + ray_dz * dVar5
            # asm 67-70: body iff NOT(denom > C_47AB50)  [<= or NaN]
            if not (denom > C_47AB50):
                # plane_offset = (dVar31-Z0)*dVar5 + (dVar22-X0)*dVar7
                #                + (dVar30-Y0)*dVar6   (asm 71-83)
                plane_offset = ((dVar31 - F24E4800[2]) * dVar5
                                + (dVar22 - F24E4800[0]) * dVar7
                                + (dVar30 - F24E4800[1]) * dVar6)
                # asm 84-89: JP -> t-path iff |denom| >= C_47AB48 or NaN
                goto_t = abs(denom) >= C_47AB48 or denom != denom
                if not goto_t:
                    # asm 90-96: edge path iff NOT(|plane_offset| > C_47AB48)
                    if not (abs(plane_offset) > C_47AB48):
                        # asm 97-103: t-path iff |plane_offset| >= C or NaN
                        if (abs(plane_offset) >= C_47AB48
                                or plane_offset != plane_offset):
                            goto_t = True
                        if not goto_t:
                            # ---- edge/parallel path (UNRESOLVED interior) ----
                            edge_x = g8[row + 3600] - g8[row + 0]     # local_64
                            edge_y = g8[row + 8400] - g8[row + 4800]  # local_6c
                            edge_z = (g8[row + 13200]
                                      - g8[row + 9600])               # local_74
                            # ST0 arg = THREE squares (divergence: Ghidra 2)
                            edge_len = sqrt_wait_stub(
                                edge_x * edge_x + edge_y * edge_y
                                + edge_z * edge_z)
                            # asm 130-135: second edge iff NOT(len > C_47AB48)
                            if not (edge_len > C_47AB48):
                                edge_x = g8[row + 2400] - g8[row + 0]
                                edge_y = g8[row + 7200] - g8[row + 4800]
                                edge_z = (g8[row + 12000]
                                          - g8[row + 9600])
                                edge_len = sqrt_wait_stub(
                                    edge_x * edge_x + edge_y * edge_y
                                    + edge_z * edge_z)
                            # table of vertex-minus-reference stores
                            # (asm 266-301; ref = g6[row+0/1200/2400]; addrs
                            # 0x5fe650..0x5fe6a8 are contiguous elems 13..24;
                            # listed in native store order)
                            t[21] = g8[row + 0] - g6[row + 0]          # 0x5fe690
                            t[13] = g8[row + 4800] - g6[row + 1200]    # 0x5fe650
                            t[17] = g8[row + 6000] - g6[row + 2400]    # 0x5fe670
                            t[22] = g8[row + 1200] - g6[row + 0]       # 0x5fe698
                            t[14] = g8[row + 6000] - g6[row + 1200]    # 0x5fe658
                            t[18] = g8[row + 10800] - g6[row + 2400]   # 0x5fe678
                            t[23] = g8[row + 2400] - g6[row + 0]       # 0x5fe6a0
                            t[15] = g8[row + 7200] - g6[row + 1200]    # 0x5fe660
                            t[19] = g8[row + 9600] - g6[row + 2400]    # 0x5fe680
                            t[24] = g8[row + 3600] - g6[row + 0]       # 0x5fe6a8
                            t[16] = g8[row + 8400] - g6[row + 1200]    # 0x5fe668
                            t[20] = g8[row + 13200] - g6[row + 2400]   # 0x5fe688
                            # edge_len = C_47AB40 / len (asm 157-160)
                            edge_len = C_47AB40 / edge_len
                            dVar2 = edge_x * edge_len
                            dVar3 = edge_y * edge_len
                            dVar4 = edge_z * edge_len
                            dVar17 = -(dVar6 * dVar4) + dVar3 * dVar5
                            dVar18 = -(dVar2 * dVar5) + dVar7 * dVar4
                            # ST0 arg = THREE squares (Ghidra 2 at pseudo 266)
                            face_len = sqrt_wait_stub(
                                dVar17 * dVar17 + dVar18 * dVar18
                                + (-(dVar7 * dVar3)
                                   + dVar2 * dVar6) ** 2)
                            face_len = C_47AB40 / face_len
                            hit_found = False                       # bVar32
                            dVar5 = dVar17 * face_len
                            in_ST2 = dVar18 * face_len
                            dVar6 = ((-(dVar7 * dVar3) + dVar2 * dVar6)
                                     * face_len)
                            # dVar7/dVar8: UNRESOLVED x87 chain (asm 217-265);
                            # Ghidra rendering translated, flagged in header.
                            dVar7 = ((F24E4800[2] - g6[row + 2400]) * dVar4
                                     + dVar2 * (F24E4800[0] - g6[row + 0])
                                     + (F24E4800[1] - g6[row + 1200]) * dVar3)
                            dVar8 = ((F24E4800[2] - g6[row + 2400]) * dVar6
                                     + dVar7 * dVar5
                                     + in_ST2 * (F24E4800[1]
                                                 - g6[row + 1200]))
                            dVar17 = (ray_dz * dVar4 + ray_dx * dVar2
                                      + ray_dy * dVar3)
                            dVar9 = (ray_dz * dVar6 + ray_dx * dVar5
                                     + ray_dy * in_ST2)
                            best_dist = C_47AB40                    # local_94
                            iVar37 = 2
                            iVar34 = 4
                            k = 0
                            while True:
                                iVar33 = 1
                                if iVar37 != 5:
                                    iVar33 = iVar37
                                # native index arithmetic verified asm 330-338
                                fVar39 = (dVar4 * t[E650 + k + 4]
                                          + dVar2 * t[E650 + k + 8]
                                          + dVar3 * t[E650 + k + 0])
                                fVar40 = (dVar6 * t[E650 + k + 4]
                                          + dVar5 * t[E650 + k + 8]
                                          + in_ST2 * t[E650 + k + 0])
                                in_ST6 = t[E688 + iVar33] - t[E650 + k + 8]
                                in_ST1 = ((t[E668 + iVar33] - t[E650 + k + 4])
                                          * dVar4
                                          + in_ST6 * dVar2
                                          + (t[E648 + iVar33] - t[E650 + k + 0])
                                          * dVar3)
                                fVar38 = ((t[E668 + iVar33] - t[E650 + k + 4])
                                          * dVar6
                                          + in_ST6 * dVar5
                                          + in_ST2 * (t[E648 + iVar33]
                                                      - t[E650 + k + 0]))
                                # SUSPECTED DIVERGENCE S1 (see header):
                                # native sign = (dVar8-fVar40)*in_ST1 -
                                #               (dVar7-fVar39)*fVar38
                                in_ST3 = ((dVar7 - fVar39) * fVar38
                                          - (dVar8 - fVar40) * in_ST1)
                                in_ST5 = (dVar8 - fVar40) * dVar17
                                in_ST4 = ((dVar7 - fVar39) * dVar9 - in_ST5)
                                # SUSPECTED DIVERGENCE S2 (see header):
                                # native order = dVar9*fVar38 - dVar17*in_ST1
                                in_ST0 = dVar9 * in_ST1 - dVar17 * fVar38
                                if (abs(in_ST0) >= C_47AB48
                                        or in_ST0 != in_ST0):
                                    in_ST1 = in_ST4 / in_ST0
                                    if (not (in_ST1 < C_47AB50)
                                            and not (in_ST1 > C_47AB40)):
                                        fVar38 = in_ST3 / in_ST0
                                        in_ST0 = fVar38
                                        if (not (fVar38 < C_47AB50)
                                                and not (fVar38 > C_47AB40)):
                                            # goto LAB_004445a9
                                            fVar39 = best_dist
                                            hit_found = True
                                            in_ST1 = fVar38
                                            if (not (fVar38 != fVar38)
                                                    and not (fVar39 != fVar39)
                                                    and (fVar38 < fVar39)
                                                    != (fVar38 == fVar39)):
                                                best_dist = fVar38
                                elif abs(in_ST3) <= C_47AB48:
                                    if abs(in_ST4) <= C_47AB48:
                                        fVar38 = C_47AB40
                                        # LAB_004445a9:
                                        fVar39 = best_dist
                                        hit_found = True
                                        in_ST1 = fVar38
                                        if (not (fVar38 != fVar38)
                                                and not (fVar39 != fVar39)
                                                and (fVar38 < fVar39)
                                                != (fVar38 == fVar39)):
                                            best_dist = fVar38
                                iVar37 = iVar37 + 1
                                iVar34 = iVar34 + -1
                                k = k + 1
                                if iVar34 <= 0:
                                    break
                            if hit_found:
                                DAT_024E47F8[0] = 1
                                G675520[0] = best_dist * ray_dx + F24E4800[0]
                                G675520[1] = best_dist * ray_dy + F24E4800[1]
                                G675520[2] = best_dist * ray_dz + F24E4800[2]
                                return
                if goto_t:
                    # ---- LAB_004445ee: t = plane_offset / denom (asm 452-465)
                    # native: body iff NOT(t > C_47AB50) and NOT(t > C_47AB40)
                    t_hit = plane_offset / denom
                    dVar2 = t_hit
                    if not (t_hit < C_47AB50):
                        if not (t_hit > C_47AB40):
                            # 4 vertex distances ref=G607980[row+0/1200/2400]
                            # vs V0..V3 (asm 466-590; [EBP-x] last-writer):
                            ref_x = g6[row + 0]
                            ref_y = g6[row + 1200]
                            ref_z = g6[row + 2400]
                            dA = ((ref_y - g8[row + 4800]) ** 2
                                  + (ref_x - g8[row + 0]) ** 2
                                  + (ref_z - g8[row + 6000]) ** 2)
                            dB = ((ref_y - g8[row + 6000]) ** 2
                                  + (ref_x - g8[row + 1200]) ** 2
                                  + (ref_z - g8[row + 10800]) ** 2)
                            dC = ((ref_y - g8[row + 7200]) ** 2
                                  + (ref_x - g8[row + 2400]) ** 2
                                  + (ref_z - g8[row + 9600]) ** 2)
                            dD = ((ref_y - g8[row + 8400]) ** 2
                                  + (ref_x - g8[row + 3600]) ** 2
                                  + (ref_z - g8[row + 13200]) ** 2)
                            t[EDIST + 0] = sqrt_wait_stub(dA)   # 0x5fe6b0
                            t[EDIST + 1] = sqrt_wait_stub(dB)   # 0x5fe6b8
                            t[EDIST + 2] = sqrt_wait_stub(dC)   # 0x5fe6c0
                            t[EDIST + 3] = sqrt_wait_stub(dD)   # 0x5fe6c8
                            vertex_min = t[EDIST + 0]           # local_b4
                            iVar34 = 3
                            m = 1
                            while True:
                                # ordered < (FCOMP/AND 0x5/JP fall-through)
                                if vertex_min < t[EDIST + m]:
                                    vertex_min = t[EDIST + m]
                                iVar34 = iVar34 + -1
                                m = m + 1
                                if iVar34 <= 0:
                                    break
                            G675520[0] = dVar2 * ray_dx + F24E4800[0]
                            G675520[1] = dVar2 * ray_dy + F24E4800[1]
                            G675520[2] = dVar2 * ray_dz + F24E4800[2]
                            best = sqrt_wait_stub(
                                (G675520[1] - ref_y) ** 2
                                + (G675520[0] - ref_x) ** 2
                                + (G675520[2] - ref_z) ** 2)
                            # asm 651-655: refine iff NOT(best > min) [<= or NaN]
                            if not (best > vertex_min):
                                # store table (asm 656-694, per-address,
                                # last-writer slots): V_k - hit point
                                t[E610 + 0] = g8[row + 0] - G675520[0]
                                t[E5F0 + 0] = g8[row + 4800] - G675520[1]
                                t[E630 + 0] = g8[row + 6000] - G675520[2]
                                t[E610 + 1] = g8[row + 1200] - G675520[0]
                                t[E5F0 + 1] = g8[row + 6000] - G675520[1]
                                t[E630 + 1] = g8[row + 10800] - G675520[2]
                                t[E610 + 2] = g8[row + 2400] - G675520[0]
                                t[E5F0 + 2] = g8[row + 7200] - G675520[1]
                                t[E630 + 2] = g8[row + 9600] - G675520[2]
                                t[E610 + 3] = g8[row + 3600] - G675520[0]
                                t[E5F0 + 3] = g8[row + 8400] - G675520[1]
                                t[E630 + 3] = g8[row + 13200] - G675520[2]
                                acc_field = C_47AB50                 # local_2c
                                iVar34 = 2
                                iStack_30 = 4
                                kk = 0
                                while True:
                                    iVar37 = 1
                                    if iVar34 != 5:
                                        iVar37 = iVar34
                                    # native formulas verified asm 703-720
                                    fVar38 = (t[E5F0 + kk] * t[E628 + iVar37]
                                              - t[iVar37] * t[E630 + kk])
                                    fVar39 = (t[E608i + iVar37]
                                              * t[E630 + kk]
                                              - t[E610 + kk] * t[E628 + iVar37])
                                    in_ST2 = (t[E610 + kk] * t[iVar37]
                                              - t[E608i + iVar37]
                                              * t[E5F0 + kk])
                                    in_ST1 = fVar39 * fVar39
                                    fVar38 = sqrt_wait_stub(
                                        fVar38 * fVar38 + in_ST1
                                        + in_ST2 * in_ST2)
                                    kk = kk + 1
                                    iVar34 = iVar34 + 1
                                    iStack_30 = iStack_30 + -1
                                    acc_field = fVar38 * C_47AB38 + acc_field
                                    if iStack_30 <= 0:
                                        break
                                # asm 749-755: found iff NOT(diff > C_47AB30)
                                if not (acc_field - g6[row + 7200]
                                        > C_47AB30):
                                    DAT_024E47F8[0] = 1
                                    return
            # continue outer loop (asm 756-764)
            rows_left = rows_left + -1
            row = row + 1
            if rows_left <= 0:
                break
    DAT_024E47F8[0] = 0
    return


FUN_0044400f = ray_block_intersect_scan  # legacy alias
