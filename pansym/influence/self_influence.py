"""self_influence (panel_self_influence_f5, FUN_004137c3) — readable translation of Pansym98.exe code at 0x4137c3.

Native address range: 0x4137c3 .. 0x4152ea (exclusive end), 6951 addresses,
43 basic blocks (Ghidra 12.2, body range 0x4137c3-0x4152ea).
Native signature:  undefined FUN_004137c3(void)  [unknown; no args,
                  no stack args cleaned]
Frame:            PUSH EBP; MOV EBP,ESP; SUB ESP,0x254; PUSH EBX/ESI/EDI;
                  ... POP EDI/ESI/EBX; MOV ESP,EBP; POP EBP; RET
                  bool/flag stack slots: bVar63 @ EBP-0x14, bVar58 @ EBP-0x18,
                  bVar59 @ EBP-0x1c, bVar64 @ EBP-0x20, bVar65 @ EBP-0x24,
                  bVar66 @ EBP-0x28, bVar30 in EDI, bVar70 @ EBP-0x84,
                  (mirror_config_a != 1) @ EBP-0x88
Callers:          FUN_00406af4 (0x406af4, apply_gunpack_transform)
Callees:          FUN_0044c058 (0x44c058)

Globals touched (native address in comment; all float64 unless noted):
  int32 scalars:
    scratch_init_flag @ 0x24e2de0  init flag (set to 2 after one-time setup)
    mirror_config_b @ 0x24e2dec  read (compared to mirror_config_a)
    mirror_config_a @ 0x24e2de8  read
    sign_flip_flag @ 0x24e2de4  read (compared to 1)
    center_correction_count @ 0x24e2df0  counter (incremented per outer pass)
    mirror_pass_selector_a @ 0x26c5dc0  read (tail branch selector)
    mirror_pass_selector_b @ 0x26c5dc4  read (tail branch selector)
  float64 scalars:
    eval_point_c @ 0x24e2d50  read/write (mirrored to +-dVar68 in tail)
    eval_point_b @ 0x24e2d48  read/write (branch 2 of tail)
    eval_point_a @ 0x24e2d40  read
    f5_quad_corners[0..11] @ 0x24e2ce0..  corner coordinate groups
    mirror_plane_offset @ 0x2673538  read (tail branch 2)
    f5_acc_01..f5_acc_15 @ 0x24e2d58..0x24e2dc8  result accumulators (rw)
  float64 scratch block (read/write, one-time setup then per pass):
    f5_scratch[0..19] @ 0x4b32c0 .. 0x4b3358 (element k at 0x4b32c0 + 8k)
  .data constants (initial values NOT captured by the deterministic export —
  modelled as zero-initialised cells; UNRESOLVED: exact constant values):
    _DAT_0047a7c8 @ 0x47a7c8   _DAT_0047a7c0 @ 0x47a7c0
    _DAT_0047a7b0 @ 0x47a7b0   _DAT_0047a758 @ 0x47a758
    _DAT_0047a6b0 @ 0x47a6b0   _DAT_0047a6a8 @ 0x47a6a8
                               (f64 constant whose dword halves Ghidra renders
                               as CONCAT44(DAT_0047a6ac, DAT_0047a6a8);
                               hi dword at 0x47a6ac, lo dword at 0x47a6a8)

Calls:
  FUN_0044c058(x) — sole float10 argument in ST0 (the value computed just
                before the call; Ghidra renders the setup as `ffree(<expr>)`),
                result in ST0; modelled FUN_0044c058(arg). Called 12 times.

Translation notes:
- VERIFY cycle-25: the function runs under fpcw=0x027F (x87 PC=53) —
  captured live at the entry and at every accumulator store
  (validation/debug/f5_self_20261126/).  All arithmetic therefore uses
  the x87fpu PC=53 op family (strict binary64 per op in the native op
  order); f64 rounding at native FSTP points is then exact by
  construction.  (Supersedes the iteration-32 80-bit/PC=64 model, which
  native evidence disproved: 0/15 first-call accumulators bit-exact.)
- Semantics fixed this iteration (all native-verified against the trace):
    * fs[3]/fs[4] setup ssq association: e2^2+(e1^2+e0^2) order per 0x41396e.
    * fVar72 (iVar69-compare value) association: (t_ec6^2+(x76^2+sq33))/fs3,
      computed per outer iteration; the FCOMP consumes the 80-bit register.
    * ebx (iVar69): `mov ebx, 2` at 0x413ac4 sits AFTER the outer-loop head
      0x413abe (inside the body) — EBX resets every outer pass (the port's
      original semantics).  `dec ebx` at 0x413f5b + `mov esi, ebx` (0x413f62)
      + entry `jle` (0x414278, flags from `test ebx` 0x413f64) + mid-body
      `dec esi` (0x4144a1) + `jg` back edge (0x41467c) => the inner body runs
      max(0, EBX-1) times.
    * local_1a4 (slot [ebp-0x1a0]): fVar72c's spill there (0x413fac) is
      overwritten with the dword-pair constant 1.0 by MOVs at 0x4140e6/
      0x4140f8 (FPU-invisible) — the loop marches 1.0 + 2.0k.
    * Accumulator-case shapes per the 0x41477a dispatch (asm-verified; the
      symbolic trace MIS-ATTRIBUTED the acc_10/11/12 multiplier by tracing
      through the dispatch jump — disasm 0x414756-0x4148b8/0x414a6b/
      0x414c79/0x414e74 is authoritative): the multiplier is the COMMON
      writeback value fVar76 = ((dVar1_new/sqrt2)+dVar2)*(dVar45*const),
      computed ONCE at 0x414756-0x414778 (before the dispatch) and consumed
      via `fld st(0)` in every case.  Per-case signs:
        - bVar63 (fall-through, plain stores) + jmp 0x414f32: acc_14 = PLAIN
          dVar62*dVar42 (the jmp lands ON the fstp; the 0x414f2c fsubr is
          skipped).  The OLD PORT was correct here; an earlier iter32 draft
          applied the fsubr to this path and the preinv planes exploded
          (maxabs 30) — bisected and reverted.
        - bVar58 (set1 0x414961): acc_10 += fVar76*dVar43; acc_12 -=
          fVar76*dVar40; acc_11 += fVar76*dVar44; acc_13 += dVar60*dVar42;
          acc_15 -= dVar61*dVar42 (0x414b13 fsubr); acc_14 += dVar62*dVar42
          (0x414b2b fadd).
        - bVar30 (set2 0x414b6d): acc_10 += fVar76*dVar43; acc_12 +=
          fVar76*dVar40; acc_11 -= fVar76*dVar44; acc_13 += dVar60*dVar42;
          then jmp 0x414f1a: acc_15 = old - dVar61*dVar42 (0x414f14 fsubr)
          and fall-through 0x414f2c: acc_14 = old - dVar62*dVar42.
        - bVar59 (set3 0x414d62): acc_10 += fVar76*dVar43; acc_12 -=
          fVar76*dVar40 (old port ADDED — latent bug, unreachable for the
          smoke input); acc_11 -= fVar76*dVar44; acc_13 += dVar60*dVar42;
          then the same 0x414f1a/0x414f32 fall-through subtracts.
    * Correction block (bVar63 && bVar70, 0x414f78-0x4151d9):
        - FUN_0044c058 argument = dVar41c^2 + (dVar23c^2 + dVar18c^2)
          (0x41506a; the previous port used (dVar23^2+dVar22^2)+dVar41^2).
        - combo_b (acc_03/acc_06 second term) = dVar41c*fVar72c -
          in_ST2c*dVar18c (0x41519b; the previous port used dVar18c*fVar75c).
        - DEN = (in_ST2c^2 + fVar72c^2) + fVar75c^2 (0x41510f-0x41511b;
          resolves the old UNRESOLVED note).
    * Inner-loop six += stores are cross*(Q2*weight)+old (0x41456e-0x4145da:
      the Q2*weight product is formed first and reused), and the dVar60/61/62
      tails divide Q2/R2 and (dVar9-dVar8)/R2 ONCE, reusing the quotients.
    * dVar19/dVar24 march as FST (no-pop) register+memory pairs: the marching
      addend is the 80-bit register value; memory holds the FST-rounded copy
      reloaded at the next iteration's FLD (0x414333/0x413f82 patterns).
- x87: all arithmetic executes at PC=53 (fpcw=0x027F, cycle-25 capture):
  each op rounds to a 53-bit significand, so register values stay
  f64-clean and the Python float ops reproduce them bit-exactly; the
  operation ORDER of the pseudocode is preserved. (double) casts in the
  pseudo (FSTP double stores) are modelled as float() no-ops.
- The inner do-while that doubles iVar69 (0x413b68-0x413b9d) decodes as:
  fVar73 = (float10)(int)(0x100 IDIV (iVar69*iVar69)) (signed 64-bit IDIV,
  truncation toward zero; operands are positive powers of two); FCOMP;
  FNSTSW; AND AH,0x41; JNP 0x413b98 breaks iff fVar73 <= fVar72 (ordered,
  non-NaN) — Ghidra's `fVar73 < fVar72 != (fVar73 == fVar72)` is the same
  condition. The loop keeps doubling iVar69 while iVar69 < 0x20 otherwise.
  VERIFY iter32: EBX is NOT reset per outer pass (see above).
- Tail flag update verified against asm 0x4151e7-0x4152d5: the three branch
  bodies and the return condition (bVar66 || mirror_pass_selector_b == 0 ||
  mirror_pass_selector_a < 1) match the pseudocode; slot assignments per
  the frame note above.
- The eval_point_c = -dVar68 stores write a full qword via FSTP double;
  the eval_point_c = dVar68 store in tail branch 2 is a dword-pair copy
  ([0x24e2d50] = lo, [0x24e2d54] = hi). Both modelled as one f64 store.
- f5_quad_corners / f5_scratch are indexed so index k is the native
  element at base + 8k; raw DAT names are kept in comments.


Moved from the flat ``port_sync/FUN_004137c3.py`` to
``pansym/influence/self_influence.py`` (deep-refactor step 24,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004137c3.py``
is now a module-alias transition shim resolving to this
module object."""

import math

from pansym.native.x87 import X as _X, xload as _xl, xstore as _xs, \
    xadd53 as _xadd, xsub53 as _xsub, xmul53 as _xmul, xdiv53 as _xdiv0, \
    xsqrt53 as _xsqrt0, xneg as _xneg, xiszero as _xiszero, xcmp as _xcmp
# VERIFY cycle-25: FUN_004137c3 runs under fpcw=0x027F (x87 PC=53) — native
# cdb captured fpcw=0x027F at the function entry and at every accumulator
# store (validation/debug/f5_self_20261126/native/f5_cap.log), and strict
# binary64 replay of the captured op chains reproduces the native stores
# bit-exactly (replay_f5.py).  The module therefore uses the PC=53 op
# family (xadd53/...): each op rounds to a 53-bit significand, i.e. plain
# IEEE binary64 arithmetic in the native op order.  The earlier 80-bit
# (PC=64) modelling mis-rounded the whole function (0/15 accumulators
# bit-exact vs the captured first call; PC=53 + the correction-block
# cross-product fix below: 15/15).
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One int32 slot; models a dword global."""
    __slots__ = ("value",)

    def __init__(self, value=0):
        self.value = _i32(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _F64:
    """One float64 cell; models a qword global or stack local."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
# --- int32 scalars -------------------------------------------------------------
scratch_init_flag = _SI32(0x24E2DE0)      # @ 0x24e2de0 (arena-backed: shared native cell)
sign_flip_flag = _SI32(0x24E2DE4)         # @ 0x24e2de4 (arena-backed: shared native cell)
mirror_config_a = _SI32(0x24E2DE8)        # @ 0x24e2de8 (arena-backed: shared native cell)
mirror_config_b = _SI32(0x24E2DEC)        # @ 0x24e2dec (arena-backed: shared native cell)
center_correction_count = _SI32(0x24E2DF0)  # @ 0x24e2df0 (arena-backed: shared native cell)
mirror_pass_selector_a = _SI32(0x26C5DC0)  # @ 0x26c5dc0 (arena-backed: shared 0x26c5d block)
mirror_pass_selector_b = _SI32(0x26C5DC4)  # @ 0x26c5dc4 (arena-backed: shared 0x26c5d block)

# --- float64 scalars -----------------------------------------------------------
eval_point_c = _SF64(0x24E2D50)   # @ 0x24e2d50 (arena-backed: shared native cell)
eval_point_b = _SF64(0x24E2D48)   # @ 0x24e2d48 (arena-backed: shared native cell)
eval_point_a = _SF64(0x24E2D40)   # @ 0x24e2d40 (arena-backed: shared native cell)
mirror_plane_offset = _SF64(0x2673538)   # @ 0x2673538 (arena-backed: shared native cell)

# Quad corner coordinates, element k at 0x24e2ce0 + 8k (same layout as
# reduced_quadrilateral_influence; this module owns its own cells):
#   [0..3]  = 0x24e2ce0..  corner group 0 (raw _DAT_024e2ce0/ce8/cf0/cf8)
#   [4..7]  = 0x24e2d00..  corner group 1 (raw _DAT_024e2d00/08/10/18)
#   [8..11] = 0x24e2d20..  corner group 2 (raw _DAT_024e2d20/28/30/38)
# VERIFY iteration-11 aliasing fix: these cells MUST be arena-backed — the
# caller (FUN_00406af4) stages the quad corners through its own arena-backed
# _DAT_024e2ce0.. cells; the earlier private _F64 objects never observed the
# writes, leaving fs[3] == 0 and producing inf/NaN across every accumulator.
f5_quad_corners = [_SF64(0x24E2CE0 + 8 * k) for k in range(12)]

# --- result accumulators -------------------------------------------------------
f5_acc_01 = _SF64(0x24E2D58)   # @ 0x24e2d58  (raw _DAT_024e2d58) (arena-backed: shared native cell)
f5_acc_02 = _SF64(0x24E2D60)   # @ 0x24e2d60 (arena-backed: shared native cell)
f5_acc_03 = _SF64(0x24E2D68)   # @ 0x24e2d68 (arena-backed: shared native cell)
f5_acc_04 = _SF64(0x24E2D70)   # @ 0x24e2d70 (arena-backed: shared native cell)
f5_acc_05 = _SF64(0x24E2D78)   # @ 0x24e2d78 (arena-backed: shared native cell)
f5_acc_06 = _SF64(0x24E2D80)   # @ 0x24e2d80 (arena-backed: shared native cell)
f5_acc_07 = _SF64(0x24E2D88)   # @ 0x24e2d88 (arena-backed: shared native cell)
f5_acc_08 = _SF64(0x24E2D90)   # @ 0x24e2d90 (arena-backed: shared native cell)
f5_acc_09 = _SF64(0x24E2D98)   # @ 0x24e2d98 (arena-backed: shared native cell)
f5_acc_10 = _SF64(0x24E2DA0)   # @ 0x24e2da0 (arena-backed: shared native cell)
f5_acc_11 = _SF64(0x24E2DA8)   # @ 0x24e2da8 (arena-backed: shared native cell)
f5_acc_12 = _SF64(0x24E2DB0)   # @ 0x24e2db0 (arena-backed: shared native cell)
f5_acc_13 = _SF64(0x24E2DB8)   # @ 0x24e2db8 (arena-backed: shared native cell)
f5_acc_14 = _SF64(0x24E2DC0)   # @ 0x24e2dc0 (arena-backed: shared native cell)
f5_acc_15 = _SF64(0x24E2DC8)   # @ 0x24e2dc8 (arena-backed: shared native cell)

# --- float64 scratch block -----------------------------------------------------
# Derived quad constants, element k at 0x4b32c0 + 8k (raw names in
# comments; set up once by the scratch_init_flag < 2 block):
#   [0] 0x4b32c0 = edge2_len * _DAT_0047a7b0        (raw _DAT_004b32c0)
#   [1] 0x4b32c8 = edge2_len * _DAT_0047a7c0        (raw _DAT_004b32c8)
#   [2] 0x4b32d0 = x87_sqrt(edge2_ssq) "edge2_len"  (raw _DAT_004b32d0)
#   [3] 0x4b32d8 = edge2_ssq                        (raw _DAT_004b32d8)
#   [4] 0x4b32e0 = edge3_ssq                        (raw _DAT_004b32e0)
#   [5] 0x4b32e8 = mean(corner group 1) "center_1"  (raw _DAT_004b32e8)
#   [6] 0x4b32f0 = mean(corner group 2) "center_2"  (raw _DAT_004b32f0)
#   [7] 0x4b32f8 = mean(corner group 0) "center_0"  (raw _DAT_004b32f8)
#   [8] 0x4b3300 = edge_c2 + edge_c3   "c_sum"      (raw _DAT_004b3300)
#   [9] 0x4b3308 = edge_b2 + edge_b3   "b_sum"      (raw _DAT_004b3308)
#  [10] 0x4b3310 = edge_a2 + edge_a3   "a_sum"      (raw _DAT_004b3310)
#  [11] 0x4b3318 = corner_c3 - corner_c1 "edge_c3"  (raw _DAT_004b3318)
#  [12] 0x4b3320 = corner_b3 - corner_b1 "edge_b3"  (raw _DAT_004b3320)
#  [13] 0x4b3328 = corner_a3 - corner_a1 "edge_a3"  (raw _DAT_004b3328)
#  [14] 0x4b3330 = corner_c0 - corner_c2 "edge_c2"  (raw _DAT_004b3330)
#  [15] 0x4b3338 = corner_b0 - corner_b2 "edge_b2"  (raw _DAT_004b3338)
#  [16] 0x4b3340 = corner_a0 - corner_a2 "edge_a2"  (raw _DAT_004b3340)
#  [17] 0x4b3348 = corner_c3 - corner_c2 "edge_c1"  (raw _DAT_004b3348)
#  [18] 0x4b3350 = corner_b3 - corner_b2 "edge_b1"  (raw _DAT_004b3350)
#  [19] 0x4b3358 = corner_a3 - corner_a2 "edge_a1"  (raw _DAT_004b3358)
f5_scratch = [_SF64(0x4B32C0 + 8 * k) for k in range(20)]

# --- .data constants (values banked from the PE image in VERIFY iteration 11;
#     the zero placeholders produced 0/0 NaNs throughout the panel influence
#     accumulators, leaving the Gauss-Jordan matrix all-NaN) -------------------
_DAT_0047a7c8 = _F64(0.25)        # @ 0x47a7c8 (image double 0.25)
_DAT_0047a7c0 = _F64(0.1591549)   # @ 0x47a7c0 (1/(2*pi))
_DAT_0047a7b0 = _F64(0.0397887)   # @ 0x47a7b0 (1/(8*pi))
_DAT_0047a758 = _F64(0.5)         # @ 0x47a758
_DAT_0047a6b0 = _F64(2.0)         # @ 0x47a6b0
_DAT_0047a6a8 = _F64(1.0)         # @ 0x47a6a8  (f64 constant; CONCAT44(0x47a6ac, 0x47a6a8))


def _fdiv(a: float, b: float) -> float:
    """x87 FDIV semantics: division never traps.  x/0 -> signed INF
    (0/0 or INF/INF -> NaN), matching the native FPU flag-only behavior."""
    import math as _m
    a = float(a); b = float(b)
    if b != 0.0:
        return a / b
    if a != a or b != b:
        return float('nan')
    if a == 0.0:
        return float('nan')
    neg = (_m.copysign(1.0, a) < 0.0) != (_m.copysign(1.0, b) < 0.0)
    return -float('inf') if neg else float('inf')


def _xdiv(a, b):
    """FDIV on X values; falls back to trap-free _fdiv on a zero divisor
    (native FDIV flags rather than traps)."""
    if _xiszero(b):
        return _xl(_fdiv(_xs(a), _xs(b)))
    return _xdiv0(a, b)


def _xsqrt(a):
    """FSQRT on X values; native FSQRT of a negative yields QNaN."""
    if a.hi != a.hi or a.hi < 0.0:
        return _xl(float('nan'))
    return _xsqrt0(a)



def panel_self_influence_f5() -> None:
    """Mirror of 0x4137c3..0x4152d5. No arguments; no return value.

    VERIFY iteration 32: full x87 semantics (see module docstring)."""
    xl = _xl; xs = _xs; xa = _xadd; xsub = _xsub; xm = _xmul
    xsq = _xsqrt; xneg = _xneg; xdv = _xdiv; xcmp = _xcmp
    qc = f5_quad_corners     # local aliases (no behaviour change)
    fs = f5_scratch
    # Entry: save eval_point_c / eval_point_b into stack slots (0x4137c6-0x4137d5).
    dVar68 = eval_point_c.value
    dVar67 = eval_point_b.value

    # 0x4139d3-0x4139d9: CMP dword ptr [0x24e2de0], 1; JG 0x4139d9
    # (body runs when scratch_init_flag <= 1, i.e. pseudo `scratch_init_flag < 2`)
    if scratch_init_flag.value < 2:
        # One-time setup block 0x4137db-0x4139d3 (all double stores, x87 ops
        # per the iter32 trace lines 2-22).
        fs[19].value = xs(xsub(xl(qc[3].value), xl(qc[2].value)))    # _DAT_004b3358
        fs[18].value = xs(xsub(xl(qc[11].value), xl(qc[10].value)))  # _DAT_004b3350
        fs[17].value = xs(xsub(xl(qc[7].value), xl(qc[6].value)))    # _DAT_004b3348
        fs[16].value = xs(xsub(xl(qc[0].value), xl(qc[2].value)))    # _DAT_004b3340
        fs[15].value = xs(xsub(xl(qc[8].value), xl(qc[10].value)))   # _DAT_004b3338
        fs[14].value = xs(xsub(xl(qc[4].value), xl(qc[6].value)))    # _DAT_004b3330
        fs[13].value = xs(xsub(xl(qc[3].value), xl(qc[1].value)))    # _DAT_004b3328
        fs[12].value = xs(xsub(xl(qc[11].value), xl(qc[9].value)))   # _DAT_004b3320
        fs[11].value = xs(xsub(xl(qc[7].value), xl(qc[5].value)))    # _DAT_004b3318
        fs[10].value = xs(xa(xl(fs[16].value), xl(fs[13].value)))    # _DAT_004b3310
        fs[9].value = xs(xa(xl(fs[15].value), xl(fs[12].value)))     # _DAT_004b3308
        fs[8].value = xs(xa(xl(fs[14].value), xl(fs[11].value)))     # _DAT_004b3300
        # 0x4138f6-0x41393e: (((c0+c1)+c2)+c3)*0.25 (left-assoc fadd chain).
        fs[7].value = xs(xm(xa(xa(xa(xl(qc[0].value), xl(qc[1].value)),
                                   xl(qc[2].value)), xl(qc[3].value)),
                            xl(_DAT_0047a7c8.value)))                # _DAT_004b32f8
        fs[6].value = xs(xm(xa(xa(xa(xl(qc[8].value), xl(qc[9].value)),
                                   xl(qc[10].value)), xl(qc[11].value)),
                            xl(_DAT_0047a7c8.value)))                # _DAT_004b32f0
        fs[5].value = xs(xm(xa(xa(xa(xl(qc[4].value), xl(qc[5].value)),
                                   xl(qc[6].value)), xl(qc[7].value)),
                            xl(_DAT_0047a7c8.value)))                # _DAT_004b32e8
        # 0x41396e: edge3_ssq = fs11^2 + (fs12^2 + fs13^2) (native order).
        fs[4].value = xs(xa(xm(xl(fs[11].value), xl(fs[11].value)),
                            xa(xm(xl(fs[12].value), xl(fs[12].value)),
                               xm(xl(fs[13].value), xl(fs[13].value)))))  # _DAT_004b32e0
        # 0x41399e-0x4139ab: edge2_ssq via FST (kept in register for the
        # SQRT call), stored to fs[3]; sqrt result stored to fs[2].
        _e2ssq = xa(xm(xl(fs[14].value), xl(fs[14].value)),
                    xa(xm(xl(fs[15].value), xl(fs[15].value)),
                       xm(xl(fs[16].value), xl(fs[16].value))))
        fs[3].value = xs(_e2ssq)                                     # _DAT_004b32d8
        fs[2].value = xs(xsq(_e2ssq))                                # _DAT_004b32d0
        scratch_init_flag.value = 2
        fs[1].value = xs(xm(xl(fs[2].value), xl(_DAT_0047a7c0.value)))  # _DAT_004b32c8
        fs[0].value = xs(xm(xl(fs[2].value), xl(_DAT_0047a7b0.value)))  # _DAT_004b32c0

    # 0x4139d9-0x413a06: flags (once per call) + invariant differences
    # (slots [ebp-0x30]..[ebp-0x80] computed ONCE per call; the outer do-loop
    # head is 0x413abe, after these stores).
    bVar70 = mirror_config_b.value == mirror_config_a.value
    bVar30 = False
    # 0x4139e4-0x4139ef: CMP dword ptr [0x24e2de4], 1; SETNZ; the negation
    # sites test this slot with JNZ-over-FCHS, so the effective condition is
    # sign_flip_flag == 1 (pseudo bVar71).
    bVar71 = sign_flip_flag.value == 1
    bVar63 = True
    # [ebp-0x30] = dVar31, [ebp-0x38] = dVar32 (0x413a0a/0x413a3e).
    dVar31 = xs(xsub(xl(eval_point_a.value), xl(qc[2].value)))
    dVar32 = xs(xsub(xl(eval_point_a.value), xl(qc[3].value)))
    bVar58 = False
    bVar59 = False
    bVar64 = False
    bVar65 = False
    bVar66 = False
    # 0x413a66-0x413abb: head products (once per call).
    dVar34 = xs(xm(xl(fs[11].value), xl(dVar32)))
    dVar35 = xs(xm(xl(fs[14].value), xl(dVar31)))
    # 0x413a79: (eval_a - fs7)^2 with the difference kept 80-bit inside the
    # square, then FSTP-rounded ([ebp-0x50]).
    _t33 = xsub(xl(eval_point_a.value), xl(fs[7].value))
    sq33 = xs(xm(_t33, _t33))
    sq32 = xs(xm(xl(dVar32), xl(dVar32)))            # [ebp-0x58]
    dVar38 = xs(xm(xl(fs[13].value), xl(dVar32)))    # [ebp-0x60]
    sq31 = xs(xm(xl(dVar31), xl(dVar31)))            # [ebp-0x68]
    dVar37 = xs(xm(xl(fs[16].value), xl(dVar31)))    # [ebp-0x70]
    dVar36 = xs(xm(xl(fs[12].value), xl(dVar32)))    # [ebp-0x78]
    dVar39 = xs(xm(xl(fs[15].value), xl(dVar31)))    # [ebp-0x80]
    # NOTE: `mov ebx, 2` (0x413ac4) sits AFTER the outer-loop head 0x413abe
    # — INSIDE the loop body — so EBX IS reset to 2 every outer pass (the
    # port's original semantics, confirmed against the listing).
    # ============================ outer do-loop ============================
    # Loop head at 0x413abe (JMP target of all three tail branches).
    while True:
        ebx = 2
        # 0x413abe-0x413b4b: per-iteration geometry from the CURRENT
        # eval_point_c / eval_point_b (the tail negates them).
        dVar13 = xs(xsub(xl(eval_point_c.value), xl(qc[10].value)))   # [ebp-0x90]
        dVar22 = xs(xsub(xl(eval_point_c.value), xl(qc[11].value)))   # [ebp-0x98]
        dVar18 = xs(xsub(xl(eval_point_b.value), xl(qc[6].value)))    # [ebp-0xa0]
        dVar23 = xs(xsub(xl(eval_point_b.value), xl(qc[7].value)))    # [ebp-0xa8]
        dVar40 = xs(xsub(xl(dVar34), xm(xl(fs[13].value), xl(dVar23))))  # [ebp-0xb0]
        dVar41 = xs(xsub(xl(dVar35), xm(xl(fs[16].value), xl(dVar18))))  # [ebp-0xb8]

        # 0x413b51-0x413b66: fVar72 = (t_ec6^2 + (x76^2 + sq33)) / fs3,
        # kept in a register for the FCOMP below (VERIFY iter32 order).
        _x76 = xsub(xl(eval_point_b.value), xl(fs[5].value))
        _tec6 = xsub(xl(eval_point_c.value), xl(fs[6].value))
        fVar72x = xdv(xa(xm(_tec6, _tec6), xa(xm(_x76, _x76), xl(sq33))),
                      xl(fs[3].value))
        fVar72 = xs(fVar72x)

        # 0x413b68-0x413b9d: iVar69 doubling loop (EBX NOT reset per outer
        # iteration — see module docstring).
        while True:
            # 0x100 IDIV (ebx*ebx) as signed 32-bit, then FILD (int -> float10).
            fVar73 = float(int(256 / (ebx * ebx)))
            # FCOMP st(1) against the 80-bit register fVar72; FNSTSW; AND
            # AH,0x41; JNP 0x413b98 -> break iff fVar73 <= fVar72 (ordered).
            if (not math.isnan(fVar73) and not (fVar72x.hi != fVar72x.hi)
                    and xcmp(xl(fVar73), fVar72x) <= 0):
                break
            ebx = ebx * 2
            if not (ebx < 0x20):
                break

        # 0x413b98-0x413bc8: dVar10/dVar16/dVar42.
        dVar10 = float(ebx)
        dVar16 = xs(xdv(xl(_DAT_0047a758.value), xl(dVar10)))
        dVar42 = xs(xm(xl(fs[1].value), xl(dVar16)))

        # ---------------- 0x413bed-0x413c9c: ssq/dVar1/dVar2/ssq4/dVar3/dVar4
        # [ebp-0xd8] STALE loop-head ssq (dVar23^2 + (dVar22^2 + sq32)) —
        # reused by the writeback sqrt at 0x41474f (VERIFY iter31/iter32).
        ssq_head_d2 = xs(xa(xm(xl(dVar23), xl(dVar23)),
                            xa(xm(xl(dVar22), xl(dVar22)), xl(sq32))))
        # dVar1 = fs11*dVar23 + (fs12*dVar22 + dVar38) (0x413c12).
        dVar1 = xs(xa(xm(xl(fs[11].value), xl(dVar23)),
                      xa(xm(xl(fs[12].value), xl(dVar22)), xl(dVar38))))
        # dVar2 = -(dVar1 / sqrt(ssq_head_d2)) (0x413c2c-0x413c39).
        dVar2 = xs(xneg(xdv(xl(dVar1), xsq(xl(ssq_head_d2)))))
        # [ebp-0xf0] STALE loop-head ssq (dVar18^2 + (dVar13^2 + sq31)) —
        # reused by the writeback sqrt at 0x4146fc.
        ssq_head_d4 = xs(xa(xm(xl(dVar18), xl(dVar18)),
                            xa(xm(xl(dVar13), xl(dVar13)), xl(sq31))))
        # dVar3 = fs14*dVar18 + (fs15*dVar13 + dVar37) (0x413c83).
        dVar3 = xs(xa(xm(xl(fs[14].value), xl(dVar18)),
                      xa(xm(xl(fs[15].value), xl(dVar13)), xl(dVar37))))
        # dVar4 = dVar3 / sqrt(ssq_head_d4) (0x413c91-0x413c9c).
        dVar4 = xs(xdv(xl(dVar3), xsq(xl(ssq_head_d4))))
        # dVar43/dVar44 and the two 1/ssq quotients (0x413cbe-0x413d76).
        dVar43 = xs(xsub(xm(xl(fs[12].value), xl(dVar23)),
                         xm(xl(fs[11].value), xl(dVar22))))
        dVar44 = xs(xsub(xm(xl(fs[13].value), xl(dVar22)), xl(dVar36)))
        dVar45 = xs(xdv(xl(_DAT_0047a6a8.value),
                        xa(xm(xl(dVar44), xl(dVar44)),
                           xa(xm(xl(dVar40), xl(dVar40)),
                              xm(xl(dVar43), xl(dVar43))))))
        dVar46 = xs(xsub(xm(xl(fs[15].value), xl(dVar18)),
                         xm(xl(fs[14].value), xl(dVar13))))
        dVar47 = xs(xsub(xm(xl(fs[16].value), xl(dVar13)), xl(dVar39)))
        dVar48 = xs(xdv(xl(_DAT_0047a6a8.value),
                        xa(xm(xl(dVar47), xl(dVar47)),
                           xa(xm(xl(dVar41), xl(dVar41)),
                              xm(xl(dVar46), xl(dVar46))))))

        # ---------------- 0x413d8b-0x413e0e: marched dVar17/13/18, dVar5
        dVar17 = xs(xsub(xl(dVar31), xm(xl(dVar16), xl(fs[16].value))))
        dVar13 = xs(xsub(xl(dVar13), xm(xl(dVar16), xl(fs[15].value))))
        dVar18 = xs(xsub(xl(dVar18), xm(xl(dVar16), xl(fs[14].value))))
        # dVar5 = 1/sqrt(dVar18^2 + (dVar13^2 + dVar17^2)) (0x413ded-0x413df8).
        dVar5 = xs(xdv(xl(_DAT_0047a6a8.value),
                       xsq(xa(xm(xl(dVar18), xl(dVar18)),
                              xa(xm(xl(dVar13), xl(dVar13)),
                                 xm(xl(dVar17), xl(dVar17)))))))

        # ---------------- 0x413e10-0x413f16: dVar19/20/21/22/23, dVar6,
        # dVar24/26, dVar27/28/29
        # dVar19: FST (no pop) — the 80-bit register value is used below and
        # reloaded-from-memory at each inner-loop FLD (iter32 asm 0x414333).
        dVar19x = xsub(xl(dVar3), xm(xl(dVar16), xl(fs[3].value)))
        dVar19 = xs(dVar19x)
        # dVar20 = dVar4 - dVar19_reg*dVar5 (0x413e22, register operand).
        dVar20 = xs(xsub(xl(dVar4), xm(dVar19x, xl(dVar5))))
        dVar21 = xs(xa(xm(xl(dVar16), xl(fs[13].value)), xl(dVar32)))
        dVar22 = xs(xa(xm(xl(dVar16), xl(fs[12].value)), xl(dVar22)))
        dVar23 = xs(xa(xm(xl(dVar16), xl(fs[11].value)), xl(dVar23)))
        # dVar6 = 1/sqrt(dVar23^2 + (dVar22^2 + dVar21^2)) (0x413e99-0x413ea4).
        dVar6 = xs(xdv(xl(_DAT_0047a6a8.value),
                       xsq(xa(xm(xl(dVar23), xl(dVar23)),
                              xa(xm(xl(dVar22), xl(dVar22)),
                                 xm(xl(dVar21), xl(dVar21)))))))
        # dVar24: same FST (no pop) register/memory pattern as dVar19.
        dVar24x = xa(xm(xl(dVar16), xl(fs[4].value)), xl(dVar1))
        dVar24 = xs(dVar24x)
        dVar26 = xs(xa(xm(dVar24x, xl(dVar6)), xl(dVar2)))
        dVar27 = xs(xsub(xl(fs[19].value), xm(xl(dVar16), xl(fs[10].value))))
        dVar28 = xs(xsub(xl(fs[18].value), xm(xl(dVar16), xl(fs[9].value))))
        dVar29 = xs(xsub(xl(fs[17].value), xm(xl(dVar16), xl(fs[8].value))))

        # ---------------- 0x413f48-0x414108: cross products, Q1, dVar60-62
        # R1 = sqrt(dVar29^2 + (dVar28^2 + dVar27^2)) — register-carried.
        R1 = xsq(xa(xm(xl(dVar29), xl(dVar29)),
                    xa(xm(xl(dVar28), xl(dVar28)), xm(xl(dVar27), xl(dVar27)))))
        # ratio1 = (dVar6 - dVar5)/R1 — register-carried (reused by the
        # dVar61/dVar62 seeds below).
        ratio1 = xdv(xsub(xl(dVar6), xl(dVar5)), R1)
        # dVar61/dVar62 seeds: dVar28/dVar29 * ratio1 (0x413f7c/0x413f8a).
        dVar61 = xs(xm(xl(dVar28), ratio1))
        dVar62 = xs(xm(xl(dVar29), ratio1))
        # Cross products (0x413fb2-0x413fe8).  fVar72c is ALSO spilled to
        # [ebp-0x1a0] at 0x413fac, but that qword is overwritten with the
        # dword-pair constant 1.0 before the inner loop (0x4140e6/0x4140f8)
        # — see the local_1a4 note below.
        fVar72c = xsub(xm(xl(dVar28), xl(dVar18)), xm(xl(dVar29), xl(dVar13)))
        fVar77c = xsub(xm(xl(dVar29), xl(dVar17)), xm(xl(dVar27), xl(dVar18)))
        fVar78c = xsub(xm(xl(dVar27), xl(dVar13)), xm(xl(dVar28), xl(dVar17)))
        # in3 = (dVar28*dVar13 + dVar27*dVar17) + dVar29*dVar18 (0x414004+).
        in3 = xa(xa(xm(xl(dVar28), xl(dVar13)), xm(xl(dVar27), xl(dVar17))),
                 xm(xl(dVar29), xl(dVar18)))
        # inner2 = (dVar29*dVar23 + (dVar28*dVar22 + dVar27*dVar21))*dVar6.
        inner2 = xm(xa(xm(xl(dVar29), xl(dVar23)),
                       xa(xm(xl(dVar28), xl(dVar22)),
                          xm(xl(dVar27), xl(dVar21)))),
                    xl(dVar6))
        # DEN1 = (fVar77c^2 + fVar72c^2) + fVar78c^2 (0x413fea-0x414002).
        DEN1 = xa(xa(xm(fVar77c, fVar77c), xm(fVar72c, fVar72c)),
                  xm(fVar78c, fVar78c))
        # Q1 = (dVar5*in3 - inner2) / DEN1 — register-carried.
        Q1 = xdv(xsub(xm(xl(dVar5), in3), inner2), DEN1)
        # dVar5/6/7 = cross * Q1 (0x414074-0x414088).
        dVar5 = xs(xm(fVar72c, Q1))
        dVar6 = xs(xm(fVar77c, Q1))
        dVar7 = xs(xm(fVar78c, Q1))
        # Q1R1 = Q1/R1 computed ONCE, reused by all three tail stores.
        Q1R1 = xdv(Q1, R1)
        # dVar60 = (fVar77c*dVar29 - fVar78c*dVar28)*Q1R1 + dVar27*ratio1.
        dVar60 = xs(xa(xm(xsub(xm(fVar77c, xl(dVar29)),
                               xm(fVar78c, xl(dVar28))), Q1R1),
                       xm(xl(dVar27), ratio1)))
        # dVar61 = (fVar78c*dVar27 - fVar72c*dVar29)*Q1R1 + dVar61_seed.
        dVar61 = xs(xa(xm(xsub(xm(fVar78c, xl(dVar27)),
                               xm(fVar72c, xl(dVar29))), Q1R1),
                       xl(dVar61)))
        # dVar62 = (fVar72c*dVar28 - fVar77c*dVar27)*Q1R1 + dVar62_seed.
        dVar62 = xs(xa(xm(xsub(xm(fVar72c, xl(dVar28)),
                               xm(fVar77c, xl(dVar27))), Q1R1),
                       xl(dVar62)))

        # ---------------- 0x414120-0x41427e: dVar49/14/15/10/11/12, the
        # doubled step and the marching-increment products.
        dVar49 = xs(xsub(xa(xl(dVar10), xl(dVar10)), xl(_DAT_0047a6a8.value)))
        dVar14 = xs(xm(xl(dVar20), xl(dVar49)))
        dVar15 = xs(xm(xl(dVar26), xl(dVar49)))
        dVar10 = xs(xm(xl(dVar5), xl(dVar49)))
        dVar11 = xs(xm(xl(dVar6), xl(dVar49)))
        dVar12 = xs(xm(xl(dVar7), xl(dVar49)))
        # S(-1e0) = dVar16+dVar16; S(-1e8) = (fs0*S1e0)*S1e0 (0x41418c/0x4141a4).
        s1e0 = xs(xa(xl(dVar16), xl(dVar16)))
        dVar50 = xs(xm(xm(xl(fs[0].value), xl(s1e0)), xl(s1e0)))
        # Native negates the products AT PRODUCTION (fchs before fstp).
        s1f0 = xs(xneg(xm(xl(s1e0), xl(fs[3].value))))     # -(2*dVar16*fs3)
        s1f8 = xs(xm(xl(s1e0), xl(fs[4].value)))           # +(2*dVar16*fs4)
        s200 = xs(xneg(xm(xl(s1e0), xl(fs[16].value))))    # -(2*dVar16*fs16)
        s208 = xs(xneg(xm(xl(s1e0), xl(fs[15].value))))    # -(2*dVar16*fs15)
        s210 = xs(xneg(xm(xl(s1e0), xl(fs[14].value))))    # -(2*dVar16*fs14)
        s218 = xs(xm(xl(s1e0), xl(fs[13].value)))          # +(2*dVar16*fs13)
        s220 = xs(xm(xl(s1e0), xl(fs[12].value)))          # +(2*dVar16*fs12)
        s228 = xs(xm(xl(s1e0), xl(fs[11].value)))          # +(2*dVar16*fs11)
        s230 = xs(xsub(xl(s200), xl(s218)))                # marching combos
        s238 = xs(xsub(xl(s208), xl(s220)))
        s240 = xs(xsub(xl(s210), xl(s228)))

        # --------------------- inner countdown while (0x41427e..0x41467c)
        # Native schedule (asm 0x413f5b/0x413f62/0x414278/0x4144a1/0x41467c):
        # `dec ebx`, `mov esi, ebx`, entry check `jle 0x414682` (flags from
        # `test ebx` — skipped entirely when EBX-1 == 0), mid-body `dec esi`
        # at 0x4144a1, back edge `jg 0x41427e` while esi > 0.  Net: the body
        # runs max(0, EBX-1) times.
        _n_iter = ebx - 1
        # local_1a4 slot: the qword at [ebp-0x1a0] (fVar72c's spill) is
        # OVERWRITTEN with the dword-pair constant 1.0 by
        # `mov [ebp-0x1a0],edx / mov [ebp-0x19c],edx` (edx = _DAT_0047a6a8
        # halves) at 0x4140e6/0x4140f8 — an FPU-invisible write the symbolic
        # trace cannot see.  The loop therefore marches 1.0 + 2k (the port's
        # original semantics, now confirmed against the listing).
        s1a0 = 1.0
        for _it in range(_n_iter if _n_iter > 0 else 0):
            # 0x41428a/0x41429c: march the two weights.
            local_1a4 = xs(xa(xl(s1a0), xl(_DAT_0047a6b0.value)))
            s1a0 = local_1a4
            dVar49 = xs(xsub(xl(dVar49), xl(_DAT_0047a6b0.value)))
            # 0x4142ae: S(-c8) += S1e0 is DEAD (no reader) — skipped.
            # 0x4142c0-0x4142e4: march dVar17/13/18.
            dVar17 = xs(xa(xl(dVar17), xl(s200)))
            dVar13 = xs(xa(xl(dVar13), xl(s208)))
            dVar18 = xs(xa(xl(dVar18), xl(s210)))
            # 0x4142ea-0x41432d: dVar8 = 1/sqrt(dVar18^2+(dVar13^2+dVar17^2)).
            dVar8 = xs(xdv(xl(_DAT_0047a6a8.value),
                           xsq(xa(xm(xl(dVar18), xl(dVar18)),
                                  xa(xm(xl(dVar13), xl(dVar13)),
                                     xm(xl(dVar17), xl(dVar17)))))))
            # 0x41433f: FST (no pop): dVar19 += s1f0 (register+memory pair).
            dVar19x = xa(xl(dVar19), xl(s1f0))
            dVar19 = xs(dVar19x)
            # t = dVar4 - dVar19_reg*dVar8 (shared by the two stores).
            t = xsub(xl(dVar4), xm(dVar19x, xl(dVar8)))
            dVar14 = xs(xa(xm(t, xl(dVar49)), xl(dVar14)))
            dVar20 = xs(xa(xm(t, xl(local_1a4)), xl(dVar20)))
            # 0x414385-0x4143a9: march dVar21/22/23.
            dVar21 = xs(xa(xl(dVar21), xl(s218)))
            dVar22 = xs(xa(xl(dVar22), xl(s220)))
            dVar23 = xs(xa(xl(dVar23), xl(s228)))
            # dVar9 = 1/sqrt(dVar23^2+(dVar22^2+dVar21^2)).
            dVar9 = xs(xdv(xl(_DAT_0047a6a8.value),
                           xsq(xa(xm(xl(dVar23), xl(dVar23)),
                                  xa(xm(xl(dVar22), xl(dVar22)),
                                     xm(xl(dVar21), xl(dVar21)))))))
            # 0x4143f8: FST (no pop): dVar24 += s1f8.
            dVar24x = xa(xl(dVar24), xl(s1f8))
            dVar24 = xs(dVar24x)
            t2 = xa(xm(dVar24x, xl(dVar9)), xl(dVar2))
            dVar15 = xs(xa(xm(t2, xl(dVar49)), xl(dVar15)))
            dVar26 = xs(xa(xm(t2, xl(local_1a4)), xl(dVar26)))
            # 0x41443e-0x414462: march dVar27/28/29.
            dVar27 = xs(xa(xl(dVar27), xl(s230)))
            dVar28 = xs(xa(xl(dVar28), xl(s238)))
            dVar29 = xs(xa(xl(dVar29), xl(s240)))
            # 0x414494: R2 = sqrt(dVar29^2+(dVar28^2+dVar27^2)) (register).
            R2 = xsq(xa(xm(xl(dVar29), xl(dVar29)),
                        xa(xm(xl(dVar28), xl(dVar28)), xm(xl(dVar27), xl(dVar27)))))
            # Cross products (0x41449b-0x4144f0).
            fVar72i = xsub(xm(xl(dVar28), xl(dVar18)), xm(xl(dVar29), xl(dVar13)))
            fVar77i = xsub(xm(xl(dVar29), xl(dVar17)), xm(xl(dVar27), xl(dVar18)))
            fVar78i = xsub(xm(xl(dVar27), xl(dVar13)), xm(xl(dVar28), xl(dVar17)))
            in3i = xa(xa(xm(xl(dVar28), xl(dVar13)), xm(xl(dVar27), xl(dVar17))),
                      xm(xl(dVar29), xl(dVar18)))
            inner2i = xm(xa(xm(xl(dVar29), xl(dVar23)),
                            xa(xm(xl(dVar28), xl(dVar22)),
                               xm(xl(dVar27), xl(dVar21)))),
                         xl(dVar9))
            DEN2 = xa(xa(xm(fVar77i, fVar77i), xm(fVar72i, fVar72i)),
                      xm(fVar78i, fVar78i))
            Q2 = xdv(xsub(xm(xl(dVar8), in3i), inner2i), DEN2)
            # The six += stores are cross*(Q2*weight)+old (0x41456e-0x4145da).
            wA = xm(Q2, xl(dVar49))
            dVar10 = xs(xa(xm(fVar72i, wA), xl(dVar10)))
            dVar11 = xs(xa(xm(fVar77i, wA), xl(dVar11)))
            dVar12 = xs(xa(xm(fVar78i, wA), xl(dVar12)))
            wB = xm(Q2, xl(local_1a4))
            dVar5 = xs(xa(xm(fVar72i, wB), xl(dVar5)))
            dVar6 = xs(xa(xm(fVar77i, wB), xl(dVar6)))
            dVar7 = xs(xa(xm(fVar78i, wB), xl(dVar7)))
            # 0x4145e0-0x414676: the dVar60/61/62 tail; ratio2 and Q2R2 are
            # computed ONCE and reused.  VERIFY cycle-25: the native
            # ASSOCIATION is ratio_term + (product + old) — the fadd [old]
            # (0x41460a/0x414638/0x414664) executes BEFORE the ratio-term
            # fadd (0x41461a/0x414648/0x414674).  The pre-cycle-25 port
            # computed product + (ratio_term + old); the different rounding
            # of the (d28*ratio2 + old) partial diverged d61/d62 by 1 ULP
            # from iteration 1 on (native f5_loop.log per-iteration diff:
            # products and olds bit-exact, olds off by 1 ULP from the
            # previous store on), amplified by the loop's ~1e5x
            # cancellation into the plain acc_14/acc_15 stores.
            ratio2 = xdv(xsub(xl(dVar9), xl(dVar8)), R2)
            Q2R2 = xdv(Q2, R2)
            _p60 = xm(xsub(xm(fVar77i, xl(dVar29)),
                           xm(fVar78i, xl(dVar28))), Q2R2)
            _p61 = xm(xsub(xm(fVar78i, xl(dVar27)),
                           xm(fVar72i, xl(dVar29))), Q2R2)
            _p62 = xm(xsub(xm(fVar72i, xl(dVar28)),
                           xm(fVar77i, xl(dVar27))), Q2R2)
            from pansym import trace as _trace
            if _trace.enabled("PANSYM_TRACE_F5LOOP"):
                # cycle-25 evidence hook: per-iteration loop-tail values
                # (f72i + the d60/61/62 Q2R2-products, olds and news) for
                # the native f5_loop.log diff.
                import json as _accj5

                def _accf5(v):
                    return _xs(v) if isinstance(v, _X) else float(v)
                with open(_trace.path("PANSYM_TRACE_F5LOOP"), "a") as _acf5:
                    _acf5.write(_accj5.dumps({
                        "it": _it, "f72i": _accf5(fVar72i),
                        "p60": _accf5(_p60), "o60": _accf5(dVar60),
                        "p61": _accf5(_p61), "o61": _accf5(dVar61),
                        "p62": _accf5(_p62), "o62": _accf5(dVar62)})
                        + "\n")
            dVar60 = xs(xa(xm(xl(dVar27), ratio2), xa(_p60, xl(dVar60))))
            dVar61 = xs(xa(xm(xl(dVar28), ratio2), xa(_p61, xl(dVar61))))
            dVar62 = xs(xa(xm(xl(dVar29), ratio2), xa(_p62, xl(dVar62))))
            # (native bottom check 0x414278 jle 0x414682: esi decremented at
            # 0x4144a1 mid-body; the for-loop schedule reproduces the count)

        # --------------------- post-loop writeback (0x41468e-0x41477a)
        dVar14 = xs(xm(xl(dVar14), xl(dVar48)))
        dVar15 = xs(xm(xl(dVar15), xl(dVar45)))
        dVar20 = xs(xm(xl(dVar20), xl(dVar48)))
        dVar26 = xs(xm(xl(dVar26), xl(dVar45)))
        dVar3_old = dVar3
        dVar3 = xs(xsub(xl(dVar3), xl(fs[3].value)))
        # 0x4146fc: sqrt((ssq_head_d4 - dVar3_new) - dVar3_old) — the ssq is
        # the STALE loop-head value (VERIFY iter31 semantics, now x87).
        dVar13f = xs(xm(xsub(xl(dVar4),
                             xdv(xl(dVar3),
                                 xsq(xsub(xsub(xl(ssq_head_d4), xl(dVar3)),
                                          xl(dVar3_old))))),
                        xm(xl(dVar48), xl(_DAT_0047a7b0.value))))
        dVar1_old = dVar1
        dVar1 = xs(xa(xl(dVar1), xl(fs[4].value)))
        # 0x41474f: sqrt((ssq_head_d2 + dVar1_new) + dVar1_old).
        dVar1_sqrt = xsq(xa(xa(xl(ssq_head_d2), xl(dVar1)), xl(dVar1_old)))
        # fVar76 (first-pass acc_10/11/12 multiplier):
        # ((dVar1_new/sqrt)+dVar2) * (dVar45*const) (0x41489c-0x4148b8).
        fVar76 = xm(xa(xdv(xl(dVar1), dVar1_sqrt), xl(dVar2)),
                    xm(xl(dVar45), xl(_DAT_0047a7b0.value)))

        # Accumulate into the result globals.  Native dispatch 0x41477a:
        # fall-through = first pass (plain stores); [ebp-0x18]==1 -> set1;
        # else bVar30 -> set2; else bVar59 -> set3 (else skip shared tail).
        # VERIFY iter32: per-case native shapes (see module docstring).
        from pansym import trace as _trace
        if _trace.enabled("PANSYM_TRACE_F5CASE"):
            with open(_trace.path("PANSYM_TRACE_F5CASE"), "a") as _cf:
                _cf.write("case %s %s %s %s\n" % (
                    int(bVar63), int(bVar58), int(bVar30), int(bVar59)))
        if bVar63:
            # 0x4147a8-0x414912 plain stores + 0x414f32 acc_14 SUBTRACT.
            if _trace.enabled("PANSYM_TRACE_F5ACC"):
                # iteration-33 probe: acc_01/13/15 input cells (native
                # [ebp-0x90/0x120/0x1c8/0x98/0x108/0x1e8/0xc0/0x1b0/
                # 0x190/0xd0] per iter32_f5_full_trace2.txt) + acc_14
                # inputs (dVar62/dVar42 = the jmp-carried product terms).
                import json as _accj

                def _accf(v):
                    return _xs(v) if isinstance(v, _X) else float(v)
                with open(_trace.path("PANSYM_TRACE_F5ACC"), "a") as _acf:
                    _acf.write(_accj.dumps({
                        "d14": _accf(dVar14), "d46": _accf(dVar46),
                        "d10": _accf(dVar10), "d15": _accf(dVar15),
                        "d43": _accf(dVar43), "d50": _accf(dVar50),
                        "d13f": _accf(dVar13f), "d60": _accf(dVar60),
                        "d61": _accf(dVar61), "d62": _accf(dVar62),
                        "d42": _accf(dVar42)}) + "\n")
            f5_acc_01.value = xs(xm(xa(xa(xm(xl(dVar14), xl(dVar46)),
                                          xl(dVar10)),
                                     xm(xl(dVar15), xl(dVar43))), xl(dVar50)))
            f5_acc_03.value = xs(xm(xa(xa(xm(xl(dVar14), xl(dVar41)),
                                          xl(dVar11)),
                                     xm(xl(dVar15), xl(dVar40))), xl(dVar50)))
            f5_acc_02.value = xs(xm(xa(xa(xm(xl(dVar14), xl(dVar47)),
                                          xl(dVar12)),
                                     xm(xl(dVar15), xl(dVar44))), xl(dVar50)))
            f5_acc_04.value = xs(xm(xa(xa(xm(xl(dVar20), xl(dVar46)),
                                          xl(dVar5)),
                                     xm(xl(dVar26), xl(dVar43))), xl(dVar50)))
            f5_acc_06.value = xs(xm(xa(xa(xm(xl(dVar20), xl(dVar41)),
                                          xl(dVar6)),
                                     xm(xl(dVar26), xl(dVar40))), xl(dVar50)))
            f5_acc_05.value = xs(xm(xa(xa(xm(xl(dVar20), xl(dVar47)),
                                          xl(dVar7)),
                                     xm(xl(dVar26), xl(dVar44))), xl(dVar50)))
            f5_acc_10.value = xs(xm(fVar76, xl(dVar43)))
            f5_acc_12.value = xs(xm(fVar76, xl(dVar40)))
            f5_acc_11.value = xs(xm(fVar76, xl(dVar44)))
            f5_acc_07.value = xs(xm(xl(dVar13f), xl(dVar46)))
            f5_acc_09.value = xs(xm(xl(dVar13f), xl(dVar41)))
            f5_acc_08.value = xs(xm(xl(dVar13f), xl(dVar47)))
            f5_acc_13.value = xs(xm(xl(dVar60), xl(dVar42)))
            f5_acc_15.value = xs(xm(xl(dVar61), xl(dVar42)))
            # 0x414924 `jmp 0x414f32` lands ON the fstp with st0 =
            # dVar62*dVar42 (the block's last product): acc_14 = PLAIN
            # dVar62*dVar42 (the 0x414f2c fsubr is SKIPPED — it only
            # executes on the set2/set3 fall-through path).
            f5_acc_14.value = xs(xm(xl(dVar62), xl(dVar42)))
        elif bVar58:
            # set1 (0x414961-0x414b31 + 0x414f32).
            if _trace.enabled("PANSYM_TRACE_F5ACC2"):
                # iteration-33 probe: set1 acc_01 operands (pass-2 slots).
                import json as _accj2

                def _accf2(v):
                    return _xs(v) if isinstance(v, _X) else float(v)
                with open(_trace.path("PANSYM_TRACE_F5ACC2"), "a") as _acf2:
                    _acf2.write(_accj2.dumps({
                        "d14": _accf2(dVar14), "d46": _accf2(dVar46),
                        "d10": _accf2(dVar10), "d15": _accf2(dVar15),
                        "d43": _accf2(dVar43), "d50": _accf2(dVar50),
                        "old": _accf2(f5_acc_01.value)}) + "\n")
            combo1 = xa(xa(xm(xl(dVar14), xl(dVar46)), xl(dVar10)),
                        xm(xl(dVar15), xl(dVar43)))
            combo2 = xa(xa(xm(xl(dVar14), xl(dVar41)), xl(dVar11)),
                        xm(xl(dVar15), xl(dVar40)))
            combo3 = xa(xa(xm(xl(dVar14), xl(dVar47)), xl(dVar12)),
                        xm(xl(dVar15), xl(dVar44)))
            combo4 = xa(xa(xm(xl(dVar20), xl(dVar46)), xl(dVar5)),
                        xm(xl(dVar26), xl(dVar43)))
            combo5 = xa(xa(xm(xl(dVar20), xl(dVar41)), xl(dVar6)),
                        xm(xl(dVar26), xl(dVar40)))
            combo6 = xa(xa(xm(xl(dVar20), xl(dVar47)), xl(dVar7)),
                        xm(xl(dVar26), xl(dVar44)))
            f5_acc_01.value = xs(xa(xm(combo1, xl(dVar50)), xl(f5_acc_01.value)))
            f5_acc_03.value = xs(xsub(xl(f5_acc_03.value),
                                      xm(combo2, xl(dVar50))))
            f5_acc_02.value = xs(xa(xm(combo3, xl(dVar50)), xl(f5_acc_02.value)))
            f5_acc_04.value = xs(xa(xm(combo4, xl(dVar50)), xl(f5_acc_04.value)))
            f5_acc_06.value = xs(xsub(xl(f5_acc_06.value),
                                      xm(combo5, xl(dVar50))))
            f5_acc_05.value = xs(xa(xm(combo6, xl(dVar50)), xl(f5_acc_05.value)))
            # acc_10/11/12 use the COMMON writeback multiplier fVar76
            # (register X, 0x414756-0x414778, consumed via fld st(0) at
            # 0x414a6b) — set1 signs per asm: acc_10 +, acc_12 -, acc_11 +.
            f5_acc_10.value = xs(xa(xm(fVar76, xl(dVar43)), xl(f5_acc_10.value)))
            f5_acc_12.value = xs(xsub(xl(f5_acc_12.value),
                                      xm(fVar76, xl(dVar40))))
            f5_acc_11.value = xs(xa(xm(fVar76, xl(dVar44)), xl(f5_acc_11.value)))
            f5_acc_07.value = xs(xa(xm(xl(dVar13f), xl(dVar46)),
                                    xl(f5_acc_07.value)))
            f5_acc_09.value = xs(xsub(xl(f5_acc_09.value),
                                      xm(xl(dVar13f), xl(dVar41))))
            f5_acc_08.value = xs(xa(xm(xl(dVar13f), xl(dVar47)),
                                    xl(f5_acc_08.value)))
            f5_acc_13.value = xs(xa(xm(xl(dVar60), xl(dVar42)),
                                    xl(f5_acc_13.value)))
            f5_acc_15.value = xs(xsub(xl(f5_acc_15.value),
                                      xm(xl(dVar61), xl(dVar42))))
            # 0x414b2b `fadd [0x24e2dc0]` then jmp 0x414f32 (lands on the
            # fstp): acc_14 = old + dVar62*dVar42 (ADD).
            f5_acc_14.value = xs(xa(xm(xl(dVar62), xl(dVar42)),
                                    xl(f5_acc_14.value)))
        else:
            # 0x414e88+: two sub-branches share the tail at 0x414f38; the
            # `goto LAB_00414f38` (taken when !bVar30 && !bVar59) skips it.
            if bVar30:
                # set2 (0x414b6d-0x414d25 + 0x414f1a + 0x414f32).
                combo1 = xa(xa(xm(xl(dVar14), xl(dVar46)), xl(dVar10)),
                            xm(xl(dVar15), xl(dVar43)))
                combo2 = xa(xa(xm(xl(dVar14), xl(dVar41)), xl(dVar11)),
                            xm(xl(dVar15), xl(dVar40)))
                combo3 = xa(xa(xm(xl(dVar14), xl(dVar47)), xl(dVar12)),
                            xm(xl(dVar15), xl(dVar44)))
                combo4 = xa(xa(xm(xl(dVar20), xl(dVar46)), xl(dVar5)),
                            xm(xl(dVar26), xl(dVar43)))
                combo5 = xa(xa(xm(xl(dVar20), xl(dVar41)), xl(dVar6)),
                            xm(xl(dVar26), xl(dVar40)))
                combo6 = xa(xa(xm(xl(dVar20), xl(dVar47)), xl(dVar7)),
                            xm(xl(dVar26), xl(dVar44)))
                dVar18c = combo1
                f5_acc_03.value = xs(xa(xm(combo2, xl(dVar50)),
                                        xl(f5_acc_03.value)))
                dVar22c = combo3
                dVar23c = combo4
                f5_acc_06.value = xs(xa(xm(combo5, xl(dVar50)),
                                        xl(f5_acc_06.value)))
                fVar73c = xs(xsub(xl(f5_acc_05.value),
                                  xm(combo6, xl(dVar50))))
                # acc_10/11/12 use the common multiplier fVar76 — set2 signs
                # per asm 0x414c79-0x414cad: acc_10 +, acc_12 +, acc_11 -.
                fVar75c = xs(xa(xm(fVar76, xl(dVar43)), xl(f5_acc_10.value)))
                fVar74c = xs(xa(xm(fVar76, xl(dVar40)), xl(f5_acc_12.value)))
                fVar77c = xs(xsub(xl(f5_acc_11.value),
                                  xm(fVar76, xl(dVar44))))
                f5_acc_09.value = xs(xa(xm(xl(dVar13f), xl(dVar41)),
                                        xl(f5_acc_09.value)))
                # acc_15/acc_14 are stored by the shared tail (native
                # 0x414f1a/0x414f32, reached via jmp) — NOT here.
                _shared_tail = True
            elif bVar59:
                # set3 (0x414d62-0x414f02 + 0x414f1a + 0x414f32).
                combo1 = xa(xa(xm(xl(dVar14), xl(dVar46)), xl(dVar10)),
                            xm(xl(dVar15), xl(dVar43)))
                combo2 = xa(xa(xm(xl(dVar14), xl(dVar41)), xl(dVar11)),
                            xm(xl(dVar15), xl(dVar40)))
                combo3 = xa(xa(xm(xl(dVar14), xl(dVar47)), xl(dVar12)),
                            xm(xl(dVar15), xl(dVar44)))
                combo4 = xa(xa(xm(xl(dVar20), xl(dVar46)), xl(dVar5)),
                            xm(xl(dVar26), xl(dVar43)))
                combo5 = xa(xa(xm(xl(dVar20), xl(dVar41)), xl(dVar6)),
                            xm(xl(dVar26), xl(dVar40)))
                combo6 = xa(xa(xm(xl(dVar20), xl(dVar47)), xl(dVar7)),
                            xm(xl(dVar26), xl(dVar44)))
                dVar18c = combo1
                f5_acc_03.value = xs(xsub(xl(f5_acc_03.value),
                                          xm(combo2, xl(dVar50))))
                dVar22c = combo3
                dVar23c = combo4
                f5_acc_06.value = xs(xsub(xl(f5_acc_06.value),
                                          xm(combo5, xl(dVar50))))
                fVar73c = xs(xsub(xl(f5_acc_05.value),
                                  xm(combo6, xl(dVar50))))
                # acc_10/11/12 use the common multiplier fVar76 — set3 signs
                # per asm 0x414e74-0x414ea2: acc_10 +, acc_12 -, acc_11 -.
                fVar75c = xs(xa(xm(fVar76, xl(dVar43)), xl(f5_acc_10.value)))
                fVar74c = xs(xsub(xl(f5_acc_12.value),
                                  xm(fVar76, xl(dVar40))))
                fVar77c = xs(xsub(xl(f5_acc_11.value),
                                  xm(fVar76, xl(dVar44))))
                f5_acc_09.value = xs(xsub(xl(f5_acc_09.value),
                                          xm(xl(dVar13f), xl(dVar41))))
                # acc_15/acc_14 are stored by the shared tail (native
                # 0x414f1a/0x414f32 fall-through) — NOT here.
                _shared_tail = True
            else:
                # goto LAB_00414f38: skip the shared tail.
                _shared_tail = False
            if _shared_tail:
                # Shared tail (LAB_00414f38 fall-through): the bVar30/bVar59
                # branch bodies above already stored acc_13 via 0x414d0d /
                # 0x414f02 (old + dVar60*dVar42).
                f5_acc_13.value = xs(xa(xm(xl(dVar60), xl(dVar42)),
                                        xl(f5_acc_13.value)))
                f5_acc_08.value = xs(xsub(xl(f5_acc_08.value),
                                          xm(xl(dVar13f), xl(dVar47))))
                f5_acc_07.value = xs(xa(xm(xl(dVar13f), xl(dVar46)),
                                        xl(f5_acc_07.value)))
                f5_acc_04.value = xs(xa(xm(dVar23c, xl(dVar50)),
                                        xl(f5_acc_04.value)))
                f5_acc_02.value = xs(xsub(xl(f5_acc_02.value),
                                          xm(dVar22c, xl(dVar50))))
                f5_acc_01.value = xs(xa(xm(dVar18c, xl(dVar50)),
                                        xl(f5_acc_01.value)))
                f5_acc_12.value = xs(fVar74c)
                f5_acc_11.value = xs(fVar77c)
                f5_acc_10.value = xs(fVar75c)
                f5_acc_05.value = xs(fVar73c)
                # 0x414f1a: acc_15 = old - dVar61*dVar42.
                f5_acc_15.value = xs(xsub(xl(f5_acc_15.value),
                                          xm(xl(dVar61), xl(dVar42))))
                # 0x414f32: acc_14 = old - dVar62*dVar42.
                f5_acc_14.value = xs(xsub(xl(f5_acc_14.value),
                                          xm(xl(dVar62), xl(dVar42))))

        # 0x415091-0x4151d9: extra cross-product accumulation, first pass only
        # (bVar63 & bVar70; the AND is on the slots [EBP-0x14] and [EBP-0x84]).
        if bool(bVar63 and bVar70):
            center_correction_count.value = center_correction_count.value + 1
            if _trace.enabled("PANSYM_TRACE_F5ACC4"):
                # iteration-33 probe: qc at the TOP of the correction block
                # (the F5ACC3 dump caught qc AFTER possible mid-block writes;
                # c22 did not reproduce from it).
                import json as _accj4
                with open(_trace.path("PANSYM_TRACE_F5ACC4"), "a") as _acf4:
                    _acf4.write(_accj4.dumps({
                        "qcpre": [float(qc[i].value) for i in range(12)],
                        "b70": bool(bVar70)}) + "\n")
            # 0x414f78-0x41502c: center differences (((a+b)-c)-d)*0.5.
            dVar13c = xs(xm(xsub(xsub(xa(xl(qc[2].value), xl(qc[3].value)),
                                      xl(qc[0].value)), xl(qc[1].value)),
                            xl(_DAT_0047a758.value)))
            dVar18c = xs(xm(xsub(xsub(xa(xl(qc[1].value), xl(qc[3].value)),
                                      xl(qc[0].value)), xl(qc[2].value)),
                            xl(_DAT_0047a758.value)))
            dVar22c = xs(xm(xsub(xsub(xa(xl(qc[10].value), xl(qc[11].value)),
                                      xl(qc[8].value)), xl(qc[9].value)),
                            xl(_DAT_0047a758.value)))
            dVar23c = xs(xm(xsub(xsub(xa(xl(qc[9].value), xl(qc[11].value)),
                                      xl(qc[8].value)), xl(qc[10].value)),
                            xl(_DAT_0047a758.value)))
            dVar40c = xs(xm(xsub(xsub(xa(xl(qc[6].value), xl(qc[7].value)),
                                      xl(qc[4].value)), xl(qc[5].value)),
                            xl(_DAT_0047a758.value)))
            dVar41c = xs(xm(xsub(xsub(xa(xl(qc[5].value), xl(qc[7].value)),
                                      xl(qc[4].value)), xl(qc[6].value)),
                            xl(_DAT_0047a758.value)))
            # 0x41506a: FUN_0044c058 argument = dVar41c^2 + (dVar23c^2 +
            # dVar18c^2) (VERIFY iter32 — the previous port used different
            # terms).
            fVar73 = xs(xsq(xa(xm(xl(dVar41c), xl(dVar41c)),
                               xa(xm(xl(dVar23c), xl(dVar23c)),
                                  xm(xl(dVar18c), xl(dVar18c))))))
            # Cross products per listing (0x4150f5+).
            # VERIFY cycle-25 (native cdb operand capture + rigorous
            # symbolic x87 stack trace of 0x415071-0x4150cb,
            # validation/debug/f5_self_20261126/): the native terms are
            #   cpA = dVar22c*dVar41c - dVar40c*dVar23c   (0x415093 fsubrp)
            #   cpB = dVar40c*dVar18c - dVar13c*dVar41c   (0x4150af fsubrp)
            #   cpC = dVar13c*dVar23c - dVar22c*dVar18c   (0x4150cb fsubrp)
            # The pre-cycle-25 port had dVar18c/dVar22c swapped in cpA/cpB
            # (captured first call: cpA native 0xbf8d006b61f263f5 vs port
            # 0xbf8d006b62f23856; cpB native 0x3ee295997b76c3bf vs port
            # 0x3ee295613d3f8d3f — replay_f5.py).  All downstream
            # quantities (DEN, m1/m2, combo_a/b/c) inherit the swap.
            fVar72c = xsub(xm(xl(dVar22c), xl(dVar41c)),
                           xm(xl(dVar40c), xl(dVar23c)))
            in_ST2c = xsub(xm(xl(dVar40c), xl(dVar18c)),
                           xm(xl(dVar13c), xl(dVar41c)))
            fVar75c = xsub(xm(xl(dVar13c), xl(dVar23c)),
                           xm(xl(dVar22c), xl(dVar18c)))
            # DEN = (in_ST2c^2 + fVar72c^2) + fVar75c^2 (0x41510f-0x41511b —
            # resolves the old UNRESOLVED note).
            fVar76den = xa(xa(xm(in_ST2c, in_ST2c), xm(fVar72c, fVar72c)),
                           xm(fVar75c, fVar75c))
            # mult = ((fs2*0.5)*fVar73)/DEN, negated iff bVar71 (JNZ-over-FCHS
            # at 0x4150f1).
            fVar73m = xm(xm(xl(fs[2].value), xl(_DAT_0047a758.value)),
                         xl(fVar73))
            fVar73m = xdv(fVar73m, fVar76den)
            if bVar71:
                fVar73m = _xneg(fVar73m)
            f5_acc_13.value = xs(xa(xm(fVar72c, fVar73m), xl(f5_acc_13.value)))
            f5_acc_15.value = xs(xa(xm(in_ST2c, fVar73m), xl(f5_acc_15.value)))
            f5_acc_14.value = xs(xa(xm(fVar75c, fVar73m), xl(f5_acc_14.value)))
            # Second multiplier: (fs2*0.25)/DEN, same negation rule.
            fVar76m = xdv(xm(xl(fs[2].value), xl(_DAT_0047a7c8.value)),
                          fVar76den)
            if bVar71:
                fVar76m = _xneg(fVar76m)
            # combo_a = dVar23c*fVar75c - dVar41c*in_ST2c (0x41518d).
            in_ST4 = xsub(xm(xl(dVar23c), fVar75c), xm(xl(dVar41c), in_ST2c))
            if _trace.enabled("PANSYM_TRACE_F5ACC3"):
                # iteration-33 probe: correction-block intermediates.
                import json as _accj3

                def _accf3(v):
                    return _xs(v) if isinstance(v, _X) else float(v)
                with open(_trace.path("PANSYM_TRACE_F5ACC3"), "a") as _acf3:
                    _acf3.write(_accj3.dumps({
                        "qc": [_accf3(qc[i].value) for i in range(12)],
                        "c13": _accf3(dVar13c), "c18": _accf3(dVar18c),
                        "c22": _accf3(dVar22c), "c23": _accf3(dVar23c),
                        "c40": _accf3(dVar40c), "c41": _accf3(dVar41c),
                        "cp1": _accf3(fVar72c), "cp2": _accf3(in_ST2c),
                        "cp3": _accf3(fVar75c), "den": _accf3(fVar76den),
                        "m1": _accf3(fVar73m), "m2": _accf3(fVar76m),
                        "ca": _accf3(in_ST4), "b71": bool(bVar71)}) + "\n")
            # combo_b = dVar41c*cpA - cpC*dVar18c (0x415169 fmul st,st(2)
            # + 0x41516b fsub st,st(4)).  VERIFY cycle-25: the native
            # second term is cpC*dVar18c (fVar75c), NOT in_ST2c*dVar18c —
            # captured native combo_b 0x3f05071c5912c8c8 replays bit-
            # exactly as dVar41c*cpA - fVar75c*dVar18c from the captured
            # center diffs (replay_f5.py / f5_cr.log); the iteration-33
            # note below documented the uncertainty this capture resolves.
            in_ST3 = xsub(xm(xl(dVar41c), fVar72c), xm(fVar75c, xl(dVar18c)))
            # combo_c = dVar18c*in_ST2c - fVar72c*dVar23c (0x4151a9 —
            # same revert rationale as combo_b).
            fVar72cc = xm(xl(dVar23c), fVar72c)
            fVar76c = xsub(xm(xl(dVar18c), in_ST2c), fVar72cc)
            f5_acc_01.value = xs(xa(xm(in_ST4, fVar76m), xl(f5_acc_01.value)))
            f5_acc_03.value = xs(xa(xm(in_ST3, fVar76m), xl(f5_acc_03.value)))
            f5_acc_02.value = xs(xa(xm(fVar76c, fVar76m), xl(f5_acc_02.value)))
            f5_acc_04.value = xs(xa(xm(in_ST4, fVar76m), xl(f5_acc_04.value)))
            f5_acc_06.value = xs(xa(xm(in_ST3, fVar76m), xl(f5_acc_06.value)))
            f5_acc_05.value = xs(xa(xm(fVar76c, fVar76m), xl(f5_acc_05.value)))

        # 0x4151e7-0x4152d5: tail flag update (verified against listing).
        if bVar64 or mirror_pass_selector_a.value < 1:
            if bVar65 or mirror_pass_selector_b.value == 0:
                if (mirror_pass_selector_b.value == 0 or bVar66) or mirror_pass_selector_a.value < 1:
                    return
                bVar63 = False
                bVar30 = False
                eval_point_c.value = -dVar68
                bVar58 = False
                bVar59 = True
                bVar66 = True
            else:
                bVar30 = True
                bVar63 = False
                bVar58 = False
                bVar65 = True
                eval_point_b.value = xs(xsub(xm(xl(mirror_plane_offset.value),
                                                  xl(_DAT_0047a6b0.value)),
                                             xl(dVar67)))
                bVar59 = False
                eval_point_c.value = dVar68
        else:
            bVar63 = False
            bVar30 = False
            bVar58 = True
            bVar64 = True
            bVar59 = False
            eval_point_c.value = -dVar68
        # Loop back to 0x413abe.


# Native-name alias (registry keeps FUN_004137c3 canonical for address lookups).
FUN_004137c3 = panel_self_influence_f5
