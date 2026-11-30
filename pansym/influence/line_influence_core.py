"""line_influence_core (FUN_0040ecb9) — literal Python translation of Pansym98.exe code at 0x40ecb9.

Native address range: 0x40ecb9 .. 0x40f36c (exclusive end), 1715 addresses,
36 basic blocks (Ghidra 12.2, body range 0x40ecb9-0x40f36c).
Native signature:  void FUN_0040ecb9(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5,
                   double *param_6, double *param_7, double *param_8,
                   double *param_9, undefined4 param_10, int *param_11,
                   double *param_12, double *param_13, double *param_14,
                   int *param_15)   [stdcall, RET 0x3c: callee cleans the
                   fifteen 4-byte arguments; param_10 is passed but unused]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0xc4; PUSH EBX/ESI/EDI;
                   double/int spills EBP-0x8 .. EBP-0x198 (named per Ghidra
                   at first use). Epilogue: POP EDI/ESI/EBX; MOV ESP,EBP;
                   POP EBP; RET 0x3c.
Globals touched:   DAT_026c5d20 (double @ 0x26c5d20, BSS, read),
                   DAT_0047a7b8 (double 0.009999999776482582 @ 0x47a7b8,
                   verified from binary bytes; bit pattern is float32 0.01
                   widened to double), DAT_0047a730 (double 0.0 @ 0x47a730,
                   verified), DAT_0047a778 (double 1e-06 @ 0x47a778,
                   verified), DAT_0047a6a8 (double 1.0 @ 0x47a6a8, verified),
                   DAT_0047a7b0 (double 0.0397887 @ 0x47a7b0, verified),
                   DAT_0048ef48 (double @ 0x48ef48, BSS, written),
                   DAT_00d7f5c0 (double array @ 0xd7f5c0, walked +1 element
                   per loop step over 4 steps; elements [-0xc], [-8], [-4],
                   [0], [4] read), DAT_00d7f540 (int32 flag array @ 0xd7f540,
                   walked +1 element per loop step; *local_48 != 0 test).
Calls:             FUN_0044c058 (0x44c058) — x87-stack sole argument (ST0),
                   result in ST0; modelled FUN_0044c058(arg).
                   FUN_0044c1c9 (0x44c1c9) — x87-stack argument/result.
Caller:            0x419564 (from index.json).

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 modelling: float10 (80-bit) values/ops modelled as Python floats
  (binary64); 80-bit vs binary64 last-ulp differences possible (global note).
- Constant values verified directly from Pansym98.exe bytes (PE section
  map, image base 0x400000).
- "bVar11 = _DAT_0047a778 <= (double)*param_11" (pseudo line 92) decodes
  the FILD/FCOMP/FNSTSW/AND AH,0x5/SETNP sequence (asm lines 150-156): with
  standard FCOM condition codes the SETNP/JZ routing sends *param_11 >=
  _DAT_0047a778 straight to the then-block, matching Ghidra's printed
  condition. NaN input would diverge (native: then-block; printed
  condition: else) — edge flagged, pseudo reading translated.
- The guard "fVar26 < fVar23 == (fVar26 == fVar23)" (pseudo lines 115/183)
  decodes the FCOMP/FNSTSW/AND AH,0x41/JNP sequence (asm lines 217-220 and
  381-384): the body runs iff fVar26 > _DAT_0047a778 (ordered) or unordered;
  Ghidra's rendering is equivalent for non-NaN inputs. Translated literally.
- The LAB_0040f08b else-block is modelled as a nested function because the
  then-block can goto it (pseudo lines 149-151); it only reads enclosing
  locals and mutates *param_12/13/14 and DAT_0048ef48, so a closure is an
  exact control-flow mirror.
- RESOLVED iteration 20 (a): BOTH in-loop FUN_0044c058 arguments decoded
  from native frame spills (hook at 0x40ee33, scratch/native_iter20_spills.
  json, 696 records): arg1 (dVar4^2) = dVar15^2 + dVar2^2 + dVar3^2 and
  arg2 (fVar24^2) = dVar18^2 + dVar2^2 + dVar3^2 — [EBP-0x70]=dVar2^2 and
  [EBP-0x78]=dVar3^2 feed BOTH calls.  Ghidra's ffree materialisation
  duplicated the register-resident twins (dVar3b/dVar2b) into the
  arguments; those terms were phantom.  ALSO RESOLVED iteration 20: the
  then-block dVar7 = sqrt(dVar6^2 + fVar25^2) ([EBP-0x90] fits bit-exact,
  scratch/native_iter20_pathb.json); the Ghidra 2-term rendering dropped
  fVar25^2.  dVar5^2 kept (zero in the tail; likely part of the native
  3-term sum, indistinguishable for tail inputs).
  (b) RESOLVED iteration 20 (capstone 0x40f04e-0x40f312): after the isf
      store, a 4-way gate (fVar22>0 AND dVar8>0 AND ecx AND ebx) selects
      Path A (0x40f08b prologue: recomputed cross products, alternate isf
      formula, alternate accumulation) vs Path B (0x40f2a8: accumulate
      [EBP-0x70/78/88]/[EBP-0x90] with the stored isf).  Every tail call
      has dVar8<0 hence takes Path B, which the port's then-accumulate
      mirrors exactly (standalone recompute matches native bit-for-bit).
- Arrays modelled as sparse float64/int32 keyed by native element index;
  unwritten cells read 0.0 / 0 (BSS). Native extents unknown (UNRESOLVED,
  same convention as FUN_0040d657.py).


Moved from the flat ``port_sync/FUN_0040ecb9.py`` to
``pansym/influence/line_influence_core.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040ecb9.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058 (exported separately)
from pansym.native.crtmath import FUN_0044c1c9 as math_wait_stub_op22  # native 0x44c1c9 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global."""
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
    """One double slot; models an 8-byte global."""
    __slots__ = ("value",)

    def __init__(self, value=0.0):
        self.value = float(value)

    # pointer-deref interop: callees modelled with the [0] cell
    # convention read/write *param through subscript.
    def __getitem__(self, idx):
        return self.value

    def __setitem__(self, idx, v):
        self.value = v
class _I32Arr:
    """Sparse int32 array; index 0 is the native base address."""
    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = _i32(v)


class _F64Arr:
    """Sparse float64 array; index 0 is the native base address.

    Unwritten elements read as 0.0 (the binary zero-initialises its BSS).
    """

    __slots__ = ("name", "cells")

    def __init__(self, name):
        self.name = name
        self.cells = {}

    def get(self, idx):
        return self.cells.get(_i32(idx), 0.0)

    def set(self, idx, v):
        self.cells[_i32(idx)] = float(v)


# Globals at their native addresses (constants verified from binary bytes).
DAT_026c5d20 = _SF64(0x26C5D20)                       # @ 0x26c5d20 double (BSS) (arena-backed: shared 0x26c5d block)
DAT_0047a7b8 = _F64(0.009999999776482582)   # @ 0x47a7b8 (verified; f32 0.01)
DAT_0047a730 = _F64(0.0)                    # @ 0x47a730 (verified 0.0)
DAT_0047a778 = _F64(1e-06)                  # @ 0x47a778 (verified)
DAT_0047a6a8 = _F64(1.0)                    # @ 0x47a6a8 (verified)
DAT_0047a7b0 = _F64(0.0397887)              # @ 0x47a7b0 (verified)
influence_scale_factor = _F64()                       # @ 0x48ef48 double (BSS, written)
line_node_coords = _SF64Arr(0xD7F5C0)      # @ 0xd7f5c0 double array (arena-backed: shared native array)
line_segment_flags = _SI32Arr(0xD7F540)      # @ 0xd7f540 int32 flag array (arena-backed: shared native array)


def line_influence_core(param_1, param_2, param_3, param_4, param_5, param_6,
                 param_7, param_8, param_9, param_10, param_11, param_12,
                 param_13, param_14, param_15) -> None:
    """Mirror of 0x40ecb9..0x40f369.

    param_1..param_9: _F64 — native input value pointers.
    param_10: unused (undefined4 in the native signature).
    param_11: _I32 — native int* control flag.
    param_12/13/14: _F64 — native double* accumulators (in/out).
    param_15: _I32 — native int* mode flag (== 1 special case).
    """
    from pansym import trace as _trace
    _lic_trace = _trace.path("PANSYM_TRACE_GEO_LIC")
    _lic_tl = open(_lic_trace, "a") if _lic_trace else None

    def _lic_log(msg):
        if _lic_tl is not None:
            _lic_tl.write(msg + "\n")
            _lic_tl.flush()

    # ---- prologue (asm lines 15-40) ----
    # 0x40ecc2-0x40ecc8: dVar16 = [0x26c5d20] * [0x47a7b8]
    dVar16 = DAT_026c5d20.value * DAT_0047a7b8.value
    _lic_log("lic-entry d16=%r mode=%r p11=%r p15=%r p1=%r p2=%r p3=%r "
             "p4=%r p5=%r p6=%r p7=%r p8=%r p9=%r"
             % (dVar16, getattr(param_15, "value", None),
                getattr(param_11, "value", None),
                getattr(param_15, "value", None),
                param_1.value, param_2.value, param_3.value,
                param_4.value, param_5.value, param_6.value,
                param_7.value, param_8.value, param_9.value))
    # 0x40ecce-0x40ecda: *param_12 = *param_13 = *param_14 = [0x47a730]
    param_12.value = DAT_0047a730.value
    param_13.value = DAT_0047a730.value
    param_14.value = DAT_0047a730.value
    # 0x40ecdb-0x40ecf1: dVar12/13/14 = *param_4/5/6 - *param_1/2/3
    dVar12 = param_4.value - param_1.value
    dVar13 = param_5.value - param_2.value
    dVar14 = param_6.value - param_3.value
    # 0x40ecf2-0x40ed08: dVar1 = c058(dVar12^2 + dVar13^2 + dVar14^2)
    # (asm lines 41-56: three squares, FADD ST0,ST1 / FADD ST0,ST3 chain)
    dVar1 = x87_sqrt(dVar12 * dVar12 + dVar13 * dVar13
                         + dVar14 * dVar14)
    # 0x40ed0a-0x40ed1e: FCOMP [0x47a778]; AND AH,0x5; JNP 0x40f327 —
    # enter the main block iff NOT(dVar1 < _DAT_0047a778) (ordered)
    if DAT_0047a778.value <= dVar1:
        # 0x40ed20-0x40ed54: loop setup
        iVar20 = 4
        dVar15 = param_7.value - param_1.value          # EBP-0x30
        pdVar19_idx = 0                                  # line_node_coords elem
        fVar24 = param_7.value - param_4.value          # EBP-0x40 base
        local_48_idx = 0                                 # line_segment_flags elem
        dVar18_sq = fVar24 * fVar24                     # EBP-0x40 (dVar18^2)
        _lic_log("lic-main d1=%r flags=[%r,%r,%r,%r]"
                 % (dVar1,
                    line_segment_flags.get(0), line_segment_flags.get(1),
                    line_segment_flags.get(2), line_segment_flags.get(3)))

        def _line_influence_alt_block():
            # LAB_0040f08b (0x40f08b, asm lines 335-540): the alt block.
            # Reads enclosing locals; mutates *param_12/13/14 and
            # influence_scale_factor only, so a closure mirrors the goto exactly.
            fVar21 = dVar14 * dVar2
            fVar22 = dVar14 * dVar15
            in_ST3 = dVar12 * dVar3
            in_ST4 = dVar12 * dVar2
            in_ST5 = dVar13 * dVar15
            dVar9 = dVar13 * dVar3 - fVar21
            dVar10 = fVar22 - in_ST3
            fVar25 = in_ST4 - in_ST5
            # dVar5 = c058(dVar9^2 + dVar10^2)
            dVar5 = x87_sqrt(dVar9 * dVar9 + dVar10 * dVar10)
            fVar26 = dVar5 / dVar1
            fVar23 = DAT_0047a778.value
            if (fVar26 != fVar26 or fVar23 != fVar23
                    or (fVar26 < fVar23) == (fVar26 == fVar23)):
                fVar21 = dVar2 * dVar13
                fVar22 = dVar3 * dVar14
                fVar23 = fVar21 + dVar15 * dVar12 + fVar22
                # fVar26 = c058(|1.0 - (fVar23/(dVar1*dVar4))^2|) — asm
                # memory chain lines 398-408 (FDIVR/FMUL/FSUBR/FABS)
                _q = fVar23 / (dVar1 * dVar4)
                fVar26 = x87_sqrt(
                    abs(DAT_0047a6a8.value - _q * _q))
                if DAT_0047a778.value <= fVar26:
                    fVar24 = dVar12 - dVar15
                    fVar21 = dVar13 - dVar2
                    fVar22 = dVar14 - dVar3
                    if param_15.value == 1:
                        fVar24 = 1.0
                    else:
                        in_ST3 = dVar13 * fVar21 + dVar12 * fVar24
                        fVar27 = dVar14 * fVar22 + in_ST3
                        fVar24 = x87_sqrt(fVar21 * fVar21
                                              + fVar24 * fVar24)
                        fVar24 = fVar27 / (fVar24 * dVar1)
                    # fVar21(c1c9) = c1c9(-(((dVar4*fVar26)/dVar16)^2 * 1.0))
                    # — asm memory chain lines 456-467 (FMUL ST1 /
                    # FMUL [0x47a6a8] / FCHS)
                    _w = (dVar4 * fVar26) / dVar16
                    fVar21 = math_wait_stub_op22(-(_w * _w) * DAT_0047a6a8.value)
                    # 0x40f1f5+: _DAT_0048ef48 =
                    #   ((1.0 - fVar21) * (fVar24 + fVar23/(dVar1*dVar4)))
                    #   / (dVar4*fVar26)
                    influence_scale_factor.value = (
                        (DAT_0047a6a8.value - fVar21)
                        * (fVar24 + fVar23 / (dVar1 * dVar4))
                        / (dVar4 * fVar26))
                    fVar24 = influence_scale_factor.value * (dVar9 / dVar5)
                    fVar21 = dVar17 * influence_scale_factor.value * (dVar10 / dVar5)
                    fVar22 = dVar18 * influence_scale_factor.value * (fVar25 / dVar5)
                    param_12.value = fVar24 + param_12.value
                    param_13.value = fVar21 + param_13.value
                    param_14.value = fVar22 + param_14.value

        while True:  # do-while loop head 0x40ed96
            # 0x40ed96: CMP dword ptr [local_48],0x0; JZ step
            if line_segment_flags.get(local_48_idx) != 0:
                # 0x40eda2-0x40edd2: element loads + the two differences
                dVar9 = line_node_coords.get(pdVar19_idx - 8)    # EBP-0x50
                dVar17 = line_node_coords.get(pdVar19_idx - 8)
                dVar10 = line_node_coords.get(pdVar19_idx - 0xc)  # EBP-0x58
                dVar18 = line_node_coords.get(pdVar19_idx - 0xc)
                # dVar2 = (pdVar19[-4]*param_8 - param_2) - pdVar19[4]
                dVar2 = (line_node_coords.get(pdVar19_idx - 4)
                         * param_8.value - param_2.value) \
                    - line_node_coords.get(pdVar19_idx + 4)
                # dVar3 = pdVar19[0]*param_9 - param_3
                dVar3 = line_node_coords.get(pdVar19_idx) \
                    * param_9.value - param_3.value
                # register-resident twin terms (Ghidra ffree materialisation,
                # pseudo lines 87-88) — RESOLVED iteration 20: phantom for
                # the sqrt compositions (see docstring note (a)); retained
                # for the env-gated lic-iter trace only.
                dVar3b = line_node_coords.get(pdVar19_idx) \
                    * param_9.value - param_6.value
                dVar2b = (line_node_coords.get(pdVar19_idx - 4)
                          * param_8.value - param_5.value) \
                    - line_node_coords.get(pdVar19_idx + 4)
                # 0x40edd4-0x40ee43: two normalisers. RESOLVED iteration 20
                # (native 17-digit fit, scratch/fit_lic_dvar4.py): the
                # first is exactly c058(dVar15^2 + dVar2^2 + dVar3^2) —
                # the Ghidra ffree materialisation's register-resident
                # twins (dVar3b/dVar2b) are NOT part of this argument
                # (variant 3 matched all three native isf targets to the
                # bit; the 5-term composition was 25% off).  The second is
                # c058(dVar18^2 + dVar2^2 + dVar3^2) — DIRECT native frame-
                # spill evidence (scratch/native_iter20_spills.json, hook at
                # 0x40ee33): arg2 = [EBP-0x40] + [EBP-0x70] + [EBP-0x78]
                # with [EBP-0x70]=[EBP-0x60]^2=dVar2^2 and
                # [EBP-0x78]=[EBP-0x68]^2=dVar3^2 — the same two spilled
                # squares feed BOTH c058 calls (identical for the tail,
                # where dVar2b==dVar2 / dVar3b==dVar3, but the phantom
                # terms are removed for faithfulness).
                dVar4 = x87_sqrt(
                    dVar15 * dVar15 + dVar2 * dVar2 + dVar3 * dVar3)
                fVar24 = x87_sqrt(
                    dVar18_sq + dVar2 * dVar2 + dVar3 * dVar3)
                # 0x40ee45-0x40ee5c: bVar11 via FILD/FCOMP/SETNP (see
                # docstring); JZ routing verified against asm lines 150-170
                bVar11 = 1 if DAT_0047a778.value <= float(param_11.value) \
                    else 0
                _lic_log("lic-iter i=%r flag=%r d2=%r d3=%r d2b=%r d3b=%r "
                         "d4=%r f24=%r b11=%r route=%s"
                         % (local_48_idx,
                            line_segment_flags.get(local_48_idx),
                            dVar2, dVar3, dVar2b, dVar3b, dVar4, fVar24,
                            bVar11,
                            "then" if (bVar11 or (dVar16 - DAT_0047a778.value
                                                  <= dVar4
                                                  and dVar16
                                                  - DAT_0047a778.value
                                                  <= fVar24)) else "alt"))
                # 0x40ee5e-0x40ee98: route to then/else
                if bVar11 or (dVar16 - DAT_0047a778.value <= dVar4
                              and dVar16 - DAT_0047a778.value <= fVar24):
                    # ===== then block (0x40ee9a+) =====
                    fVar21 = dVar14 * dVar2
                    fVar22 = dVar14 * dVar15
                    in_ST3 = dVar12 * dVar3
                    in_ST4 = dVar12 * dVar2
                    in_ST5 = dVar13 * dVar15
                    dVar5 = dVar13 * dVar3 - fVar21
                    dVar6 = fVar22 - in_ST3
                    fVar25 = in_ST4 - in_ST5
                    # dVar7 = c058(dVar6^2 + fVar25^2) — RESOLVED iteration 20
                    # (native frame-spill probe, scratch/native_iter20_pathb.
                    # json: [EBP-0x90] fits sqrt(d6^2+f25^2) bit-exact on
                    # both flag iterations of tail calls; the Ghidra 2-term
                    # dVar5^2+dVar6^2 rendering dropped the fVar25^2 term,
                    # same class as the dVar4 composition).  dVar5^2 kept
                    # (zero in the tail; likely part of the native 3-term
                    # sum, indistinguishable here).
                    dVar7 = x87_sqrt(dVar5 * dVar5 + dVar6 * dVar6
                                     + fVar25 * fVar25)
                    fVar26 = dVar7 / dVar1
                    fVar23 = DAT_0047a778.value
                    # 0x40ef4c-0x40ef58: body runs iff fVar26 >
                    #   _DAT_0047a778 (or unordered; see docstring)
                    _lic_log("lic-then1 i=%r d7=%r f26=%r gate1=%r"
                             % (local_48_idx, dVar7, fVar26,
                                (fVar26 != fVar26 or fVar23 != fVar23
                                 or (fVar26 < fVar23)
                                 == (fVar26 == fVar23))))
                    if (fVar26 != fVar26 or fVar23 != fVar23
                            or (fVar26 < fVar23) == (fVar26 == fVar23)):
                        fVar21 = dVar2 * dVar13
                        fVar22 = dVar3 * dVar14
                        fVar24 = fVar21 + dVar15 * dVar12 + fVar22
                        dVar8 = fVar24 / (dVar1 * dVar4)
                        # fVar23 = c058(|1.0 - dVar8^2|) — asm memory chain
                        # lines 234-244 (FMUL ST1 / FSUBR / FABS)
                        fVar23 = x87_sqrt(
                            abs(DAT_0047a6a8.value - dVar8 * dVar8))
                        _lic_log("lic-then2 i=%r dot=%r d8=%r f23=%r gate2=%r"
                                 % (local_48_idx, fVar24, dVar8, fVar23,
                                    DAT_0047a778.value <= fVar23))
                        if DAT_0047a778.value <= fVar23:
                            fVar24 = dVar12 - dVar15
                            fVar21 = dVar13 - dVar2
                            if param_15.value == 1:
                                fVar24 = 1.0
                            else:
                                in_ST3 = dVar13 * fVar21 + dVar12 * fVar24
                                fVar22 = dVar14 * (dVar14 - dVar3) + in_ST3
                                fVar24 = x87_sqrt(fVar21 * fVar21
                                                      + fVar24 * fVar24)
                                fVar24 = fVar22 / (fVar24 * dVar1)
                            fVar21 = dVar8 + fVar24
                            fVar22 = dVar4 * fVar23
                            if dVar16 <= fVar22:
                                influence_scale_factor.value = fVar21 / fVar22
                            if fVar22 < dVar16:
                                influence_scale_factor.value = (fVar21 / dVar16) \
                                    * (fVar22 / dVar16)
                            _lic_log("lic-then3 i=%r f21=%r f22=%r d16=%r isf=%r "
                                     "gotogate=%r"
                                     % (local_48_idx, fVar21, fVar22, dVar16,
                                        influence_scale_factor.value,
                                        (DAT_0047a730.value < fVar24
                                         and (DAT_0047a730.value < dVar8
                                              and fVar22 < dVar16)
                                         and not bVar11)))
                            # 0x40f008-0x40f04e: goto target RESOLVED
                            # iteration 20 (Path B 0x40f2a8 — see docstring
                            # note (b)); dVar8<0 on every tail call so the
                            # port's then-accumulate is the exact mirror.
                            if (DAT_0047a730.value < fVar24
                                    and (DAT_0047a730.value < dVar8
                                         and fVar22 < dVar16)
                                    and not bVar11):
                                _line_influence_alt_block()   # goto LAB_0040f08b
                            else:
                                fVar24 = influence_scale_factor.value * (dVar5 / dVar7)
                                fVar21 = dVar9 * influence_scale_factor.value \
                                    * (dVar6 / dVar7)
                                fVar22 = dVar10 * influence_scale_factor.value \
                                    * (fVar25 / dVar7)
                                param_12.value = fVar24 + param_12.value
                                param_13.value = fVar21 + param_13.value
                                param_14.value = fVar22 + param_14.value
                else:
                    _line_influence_alt_block()
            # ---- loop step 0x40f312 (asm lines 541-547) ----
            iVar20 = _i32(iVar20 - 1)
            pdVar19_idx = _i32(pdVar19_idx + 1)
            local_48_idx = _i32(local_48_idx + 1)
            if not (0 < iVar20):
                break

    # ---- tail 0x40f327-0x40f33d: scale the three accumulators ----
    _lic_log("lic-exit pre=(%r,%r,%r) post=(%r,%r,%r)"
             % (param_12.value, param_13.value, param_14.value,
                param_12.value * DAT_0047a7b0.value,
                param_13.value * DAT_0047a7b0.value,
                param_14.value * DAT_0047a7b0.value))
    if _lic_tl is not None:
        _lic_tl.close()
    param_12.value = param_12.value * DAT_0047a7b0.value
    param_13.value = param_13.value * DAT_0047a7b0.value
    param_14.value = param_14.value * DAT_0047a7b0.value
    return


# Native-name alias (registry keeps FUN_0040ecb9 canonical for address lookups).
FUN_0040ecb9 = line_influence_core
