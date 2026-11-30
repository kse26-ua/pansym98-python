"""compute_influence_c (FUN_0040e012) — literal Python translation of Pansym98.exe code at 0x40e012.

Native address range: 0x40e012 .. 0x40ecb9 (exclusive end), 3239 addresses,
58 basic blocks (Ghidra 12.2, body range 0x40e012-0x40ecb9).
Native signature:  void FUN_0040e012(double *param_1, double *param_2,
                   double *param_3, double *param_4, double *param_5,
                   double *param_6)   [stdcall, RET 0x18: callee cleans the
                   six 4-byte arguments]
Frame:             PUSH EBP; MOV EBP,ESP; SUB ESP,0x1dc; PUSH EBX/ESI/EDI;
                   ~40 double/int spills EBP-0x8 .. EBP-0x1c8 (named per
                   Ghidra below at first use). Epilogue: POP EDI/ESI/EBX;
                   MOV ESP,EBP; POP EBP; RET 0x18.
Globals touched:   DAT_0047a730 (double 0.0 @ 0x47a730, read — value verified
                   from binary bytes), DAT_0047a7f8 (double
                   0.07957747543642278 @ 0x47a7f8, verified), DAT_0047a7c8
                   (double 0.25 @ 0x47a7c8, verified), DAT_0047a6a8 (double
                   1.0 @ 0x47a6a8, verified), DAT_0047a690 (double 0.0001 @
                   0x47a690, verified), DAT_0047a6b0 (double 2.0 @ 0x47a6b0,
                   verified), DAT_02673508 (double @ 0x2673508, read),
                   _DAT_026735c0 (double c @ 0x26735c0, read),
                   _DAT_02673538 (double @ 0x2673538, read), DAT_026c5da0
                   (int32 outer count @ 0x26c5da0), DAT_026c5dc0 (int32 flag
                   @ 0x26c5dc0), DAT_026c5dc4 (int32 flag @ 0x26c5dc4),
                   DAT_0265382c (int32 struct array @ 0x265382c, walked +1
                   element per outer step; fields [0] middle count, [3]
                   inner step), DAT_02608018 (double array @ 0x2608018,
                   walked +1 element per outer step), DAT_02673478 (double
                   array @ 0x2673478, walked +1 element per outer step;
                   [-3] and [3] also read), DAT_00d83490 (double array @
                   0xd83490, walked +0x130 bytes = +38 elements per outer
                   step, +1 per middle step), DAT_00d81038 (double array @
                   0xd81038, walked +0x960 bytes = +300 elements per outer
                   step then +local_14[3] per middle step), DAT_02662db8
                   (double array @ 0x2662db8, same walk as DAT_00d81038;
                   elements +900, +1800(0x708), +3600(0xe10), +4500(0x1194)
                   read).
Calls:             FUN_0044c058 (0x44c058) — x87-stack sole argument (ST0),
                   result in ST0; modelled FUN_0044c058(arg).
                   FUN_0044c133 (0x44c133) — x87-stack argument/result; see
                   UNRESOLVED notes.
                   FUN_0044c076 (0x44c076) — x87-stack argument/result; see
                   UNRESOLVED notes.
Callers:           0x416c05, 0x40598f (from index.json).

Translation notes:
- All integer arithmetic is signed 32-bit (x86 register semantics); _i32 wraps.
- x87 modelling: float10 (80-bit) values/ops modelled as Python floats
  (binary64). All products/sums here are evaluated in 80-bit on the x87;
  last-ulp differences vs binary64 are possible (flagged globally here).
- Constant values verified directly from Pansym98.exe bytes (PE section
  map, image base 0x400000): 0x47a730=0.0, 0x47a7f8=0.07957747543642278,
  0x47a7c8=0.25, 0x47a6a8=1.0, 0x47a690=0.0001, 0x47a6b0=2.0.
- The compare at pseudo "if (_DAT_02673508 < _DAT_0047a690)" decodes the
  FCOMP/FNSTSW/AND AH,0x5/JP sequence at the middle-loop head: the guarded
  local_84 update runs iff the ordered less-than holds (JP skips on
  unordered OR >= ; verified against FUN_0040e012.asm.txt lines 239-250).
- EBP-0x90 slot double use: it first holds dVar30 = c * *local_4c
  (asm line 135), then fVar47 = dVar26 - dVar30 is computed from it
  (asm line 259), then the slot is OVERWRITTEN with dVar3 * fVar47
  (asm line 270). The inner-loop-head dVar12 term reads the slot AFTER the
  overwrite (asm line 312), which is why pseudo line 202 shows
  dVar3 * fVar47. Verified; no substitution made.
- pseudo `ffree(...)` lines are x87 register-stack admin; the expression
  inside the ffree is Ghidra's materialisation of the FUN_0044c058 argument
  sitting in ST0. Where the materialisation matches the asm memory-operand
  chain, the argument is passed explicitly below. The lone pseudo
  `fVar48 = FUN_0044c058()` (line 190) takes its argument from the asm
  memory chain c058(dVar21*dVar21 + 1.0) (asm lines 277-285) — passed
  explicitly.
- UNRESOLVED (x87 register-stack idiom, same class as FUN_0040d657.py):
  (a) the four FUN_0044c133 calls (pseudo lines 241-244) and the five
      FUN_0044c076 calls (pseudo lines 251, 254, 255, 261, 264) take their
      argument implicitly in ST0; Ghidra prints no argument expression.
      Asm evidence for the surrounding dataflow (FUN_0040e012.asm.txt):
      lines 429-431 fe90 = dVar14 * r6; lines 482-490 fe90 = (dVar14*r6)^2
      * (dVar21^2+1.0); lines 496-517 fe98 = r3 * c076(x + c058(x^2+1.0))
      with x = (dVar12*dVar21 + dVar13)/c058(dVar12^2+dVar15); lines
      518-532 fea0 = fe98 - dVar21*c076(dVar12/c058(dVar15) +
      c058((dVar12/c058(dVar15))^2+1.0)) - dVar21*c076(c058(dVar15));
      lines 547-573 the dVar24/dVar25 twin chain. Hand re-simulation of
      the FSTP STn/FFREE idiom diverges from the decompiler dataflow at
      several slots (same deterministic-export caveat documented in
      FUN_0040d657.py), so the call arguments are left UNRESOLVED here and
      the Ghidra variable flow is translated literally.
  (b) the c058 argument for pseudo line 230 (fVar52 = FUN_0044c058()) is
      materialised by Ghidra as fVar49 (the dVar12 angle, line 220);
      the asm stores fe68 from an FADD ST0,ST2 chain (asm lines 353-360).
      Decompiler reading used, per convention.
- The pass-1..pass-4 sign selection (pseudo bVar38..bVar44) matches the asm
  flag tests at FUN_0040e012.asm.txt lines 577-697: pass1 all-add,
  pass2 param_6 subtract, pass3 param_5 subtract, pass4 param_5/param_6
  subtract; every pass adds in_ST2 into *param_4.
- Arrays modelled as sparse float64/int32 keyed by native element index;
  unwritten cells read 0.0 / 0 (BSS). Native extents unknown (UNRESOLVED,
  same convention as FUN_0040d657.py).


Moved from the flat ``port_sync/FUN_0040e012.py`` to
``pansym/influence/compute_influence_c.py`` (deep-refactor step 25,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0040e012.py``
is now a module-alias transition shim resolving to this
module object."""

from pansym.native.crtmath import FUN_0044c058 as x87_sqrt  # native 0x44c058 (exported separately)
from pansym.native.crtmath import FUN_0044c133 as math_wait_stub_op20  # native 0x44c133 (exported separately)
from pansym.native.crtmath import FUN_0044c076 as x87_atan  # native 0x44c076 (exported separately)
from pansym.native.cells import SharedI32 as _SI32, SharedF64 as _SF64, SharedI32Arr as _SI32Arr, SharedF64Arr as _SF64Arr, SharedF32Arr as _SF32Arr  # VERIFY-stage shared native-cell store


def _i32(x):
    """Wrap to signed 32-bit, modelling x86 32-bit register arithmetic."""
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


class _I32:
    """One signed 32-bit slot; models a dword global.

    When `addr` (a native address) is given the slot is arena-backed:
    the dword lives at `addr` in the image arena, so all modules holding
    this native cell observe the same value (same pattern as
    FUN_004018c8._I32 / FUN_00427070._I32)."""
    __slots__ = ("_value", "_addr")

    def __init__(self, value=0, addr=None):
        self._value = _i32(value)
        self._addr = addr

    @staticmethod
    def _arena():
        from pansym.native.arena import image_arena
        return image_arena()

    @property
    def value(self):
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v = 0
            for k in range(4):
                v |= (a.get((off + k) & 0xFFFFFFFF, 0) & 0xFF) << (8 * k)
            return _i32(v)
        return self._value

    @value.setter
    def value(self, v):
        v = _i32(v)
        if self._addr is not None:
            a = self._arena()
            off = self._addr & 0xFFFFFFFF
            v &= 0xFFFFFFFF
            for k in range(4):
                a[(off + k) & 0xFFFFFFFF] = (v >> (8 * k)) & 0xFF
            return
        self._value = v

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
DAT_0047a730 = _F64(0.0)                    # @ 0x47a730 (verified 0.0)
DAT_0047a7f8 = _F64(0.07957747543642278)    # @ 0x47a7f8 (verified)
DAT_0047a7c8 = _F64(0.25)                   # @ 0x47a7c8 (verified)
DAT_0047a6a8 = _F64(1.0)                    # @ 0x47a6a8 (verified)
DAT_0047a690 = _F64(0.0001)                 # @ 0x47a690 (verified)
DAT_0047a6b0 = _F64(2.0)                    # @ 0x47a6b0 (verified)
DAT_02673508 = _SF64(0x2673508)      # @ 0x2673508 double flag (BSS default 0.0) (arena-backed: shared native cell)
inv_beta_compressibility = _SF64(0x26735C0)      # @ 0x26735c0 double multiplier c (arena-backed: shared native cell)
DAT_02673538 = _SF64(0x2673538)      # @ 0x2673538 double (arena-backed: shared native cell)
group_count = _I32(addr=0x26C5DA0)      # @ 0x26c5da0 outer loop count (arena-backed: shared 0x26c5d block)
mirror_pass_selector_a = _I32(addr=0x26C5DC0)      # @ 0x26c5dc0 int32 flag (bVar18 = value < 1; arena-backed: shared native cell)
mirror_pass_selector_b = _I32(addr=0x26C5DC4)      # @ 0x26c5dc4 int32 flag (bVar45 = value == 0; arena-backed: shared native cell)
element_records = _SI32Arr(0x265382C)   # @ 0x265382c int32 struct array (arena-backed: shared native array)
DAT_02608018 = _SF64Arr(0x2608018)   # @ 0x2608018 double array (arena-backed: shared native array)
DAT_02673478 = _SF64Arr(0x2673478)   # @ 0x2673478 double array (arena-backed: shared native array)
DAT_00d83490 = _SF64Arr(0xD83490)   # @ 0xd83490 double array (local_50) (arena-backed: shared native array)
DAT_00d81038 = _SF64Arr(0xD81038)   # @ 0xd81038 double array (local_48) (arena-backed: shared native array)
DAT_02662db8 = _SF64Arr(0x2662DB8)   # @ 0x2662db8 double array (local_4c) (arena-backed: shared native array)


def compute_influence_c(param_1, param_2, param_3, param_4, param_5, param_6) -> None:
    """Mirror of 0x40e012..0x40ecb6.

    param_1/2/3: _F64 — native input value pointers.
    param_4/5/6: _F64 — native double* accumulators (in/out).
    """
    # ---- prologue (asm lines 15-29) ----
    # 0x40e018/0x40e021/0x40e026: *param_4 = *param_5 = *param_6 = [0x47a730]
    param_4.value = DAT_0047a730.value
    iVar17 = group_count.value            # asm line 20
    local_10 = group_count.value          # asm line 22
    param_5.value = DAT_0047a730.value
    param_6.value = DAT_0047a730.value
    # 0x40e02c-0x40e035: dVar26 (EBP-0x8) = c * *param_1
    dVar26 = inv_beta_compressibility.value * param_1.value

    # 0x40e036: JLE 0x40ec98 — skip everything if outer count <= 0
    if 0 < iVar17:
        # 0x40e03c-0x40e051: pointer/flag setup
        local_14_idx = 0                   # element idx into element_records
        local_24_idx = 0                   # element idx into DAT_02608018
        # bVar18 = (mirror_pass_selector_a <= 0) via SETLE
        bVar18 = 1 if mirror_pass_selector_a.value < 1 else 0
        local_1c_idx = 0                   # element idx into DAT_02673478
        # bVar45 = (mirror_pass_selector_b == 0) via SETNZ + XOR 1
        bVar45 = 1 if mirror_pass_selector_b.value == 0 else 0
        local_18 = 0x130                   # byte offset, += 0x130 per outer
        local_20 = 0x960                   # byte offset, += 0x960 per outer

        while True:  # outer loop head 0x40e0b0
            # 0x40e0b0-0x40e0c2: dVar1 = *local_1c; local_34 = *local_14;
            #   dVar2 = local_1c[3]
            dVar1 = DAT_02673478.get(local_1c_idx)
            local_34 = element_records.get(local_14_idx)
            dVar2 = DAT_02673478.get(local_1c_idx + 3)
            # 0x40e0c2: JLE 0x40ec56 — skip middle loop if local_34 <= 0
            if 0 < local_34:
                # 0x40e0c8-0x40e0f0: pointer setup + first normaliser
                local_50_k = _i32(local_18 // 8)      # DAT_00d83490 elem
                local_48_k = _i32(local_20 // 8)      # DAT_00d81038 elem
                iVar17 = element_records.get(local_14_idx + 3)  # asm [ECX+0xc]
                local_4c_k = _i32(local_20 // 8)      # DAT_02662db8 elem
                # dVar3 = c * local_1c[-3]
                dVar3 = inv_beta_compressibility.value * DAT_02673478.get(local_1c_idx - 3)
                # 0x40e0cc-0x40e0e8: ssq = dVar1^2 + dVar2^2 + dVar3^2
                # (Ghidra's ffree materialisation shows only dVar2^2 +
                # dVar3^2; the asm FLD/FMUL chain at lines 84-86 adds
                # dVar1^2 — asm-verified, full sum used)
                r0 = x87_sqrt(dVar1 * dVar1 + dVar2 * dVar2
                                  + dVar3 * dVar3)
                # 0x40e0ea-0x40e107: normalise the three direction cosines
                dVar3 = dVar3 / r0
                dVar2 = dVar2 / r0
                dVar4 = dVar1 / r0
                fVar19 = DAT_0047a730.value        # 0.0
                dVar27 = dVar2 * DAT_0047a730.value
                dVar28 = dVar3 * DAT_0047a730.value
                dVar5 = param_3.value              # asm line 114
                while True:  # middle loop head LAB_0040e17b (0x40e17b)
                    # 0x40e17b-0x40e183: advance the two walked pointers
                    local_48_k = _i32(local_48_k + iVar17)
                    local_4c_k = _i32(local_4c_k + iVar17)
                    # 0x40e185-0x40e1a8: locals from the walked arrays
                    local_84 = DAT_00d81038.get(local_48_k) * DAT_0047a7f8.value
                    dVar29 = DAT_00d83490.get(local_50_k) * DAT_0047a7f8.value
                    dVar30 = inv_beta_compressibility.value * DAT_02662db8.get(local_4c_k)
                    dVar6 = DAT_02662db8.get(local_4c_k + 0x708)   # +1800
                    dVar7 = DAT_02662db8.get(local_4c_k + 900)
                    dVar20 = DAT_02662db8.get(local_4c_k + 0xe10) - dVar7
                    dVar21 = DAT_02662db8.get(local_4c_k + 0x1194) - dVar6
                    # 0x40e1aa-0x40e1d8: cross-product components
                    dVar8 = dVar21 * dVar4 - dVar20 * dVar2
                    dVar9 = dVar20 * dVar3 - (dVar1 / r0) * fVar19
                    fVar47_pre = dVar27 - dVar21 * dVar3
                    # 0x40e1da-0x40e1f1: r1 = c058(dVar8^2 + dVar9^2 +
                    #   fVar47_pre^2)  (asm lines 161-177)
                    r1 = x87_sqrt(dVar8 * dVar8 + dVar9 * dVar9
                                      + fVar47_pre * fVar47_pre)
                    dVar8 = dVar8 / r1
                    dVar9 = dVar9 / r1
                    fVar47 = fVar47_pre / r1
                    dVar10 = fVar47
                    # 0x40e1f3-0x40e29d: dVar11, dVar22, dVar23, dVar33,
                    #   dVar31, dVar32, dVar20 update
                    dVar11 = dVar9 * dVar4 - fVar47 * dVar2
                    dVar22 = dVar10 * dVar3 - dVar8 * dVar4
                    dVar23 = dVar8 * dVar2 - dVar9 * dVar3
                    dVar33 = dVar11 * DAT_0047a730.value
                    dVar31 = dVar20 * dVar23 + dVar21 * dVar22 + dVar33
                    dVar32 = dVar31 * DAT_0047a7c8.value * dVar31
                    dVar20 = dVar20 * dVar4 + dVar21 * dVar2 + dVar28
                    # 0x40e29f-0x40e2b4: r2 = c058(dVar31^2)
                    r2 = x87_sqrt(dVar31 * dVar31)
                    # 0x40e2b6-0x40e3b2: conditional local_84 overwrite
                    # (FCOMP/FNSTSW/AND AH,0x5/JP — runs iff ordered
                    #  _DAT_02673508 < _DAT_0047a690)
                    if DAT_02673508.value < DAT_0047a690.value:
                        local_84 = (DAT_02608018.get(local_24_idx) / dVar31) \
                            * r2 * DAT_0047a7f8.value
                    # 0x40e3b4-0x40e3e2: pass-1 initialisation
                    local_b4 = param_2.value           # EBP-0xb0
                    fVar47 = dVar26 - dVar30           # EBP-0x90 slot reuse
                    bVar38 = True
                    bVar39 = False
                    bVar40 = False
                    bVar41 = False
                    bVar42 = False
                    bVar43 = False
                    bVar44 = False
                    dVar21 = dVar20 / dVar31
                    # 0x40e3f3-0x40e3fc: fVar48 = c058(dVar21^2 + 1.0)
                    # (asm memory chain lines 277-285; passed explicitly)
                    fVar48 = x87_sqrt(dVar21 * dVar21
                                          + DAT_0047a6a8.value)
                    dVar30 = dVar8 * DAT_0047a730.value    # EBP-0x90 reuse
                    dVar34 = dVar22 * DAT_0047a730.value
                    dVar35 = dVar9 * DAT_0047a730.value
                    dVar36 = dVar23 * DAT_0047a730.value
                    dVar37 = dVar10 * DAT_0047a730.value
                    local_104 = dVar5                  # EBP-0x100

                    while True:  # inner pass loop head LAB_0040e4d6
                        # 0x40e4d6-0x40e51d: fVar49/fVar50 deltas and the
                        #   three projection components
                        fVar49 = local_104 - dVar6
                        fVar50 = local_b4 - dVar7
                        dVar12 = fVar50 * dVar4 + fVar49 * dVar2 \
                            + dVar3 * fVar47
                        fVar51 = dVar22 * fVar49 + dVar11 * fVar47
                        dVar13 = dVar23 * fVar50 + fVar51
                        dVar14 = dVar10 * fVar50 + dVar9 * fVar49 \
                            + dVar8 * fVar47
                        dVar24 = dVar12 - dVar20
                        dVar25 = dVar13 - dVar31
                        fVar49 = dVar14 * dVar14
                        dVar15 = dVar13 * dVar13 + fVar49
                        dVar16 = dVar25 * dVar25 + fVar49
                        # 0x40e51f-0x40e542: r4 = c058(dVar12^2 + dVar15)
                        r4 = x87_sqrt(dVar12 * dVar12 + dVar15)
                        fVar49 = dVar12 / r4 + DAT_0047a6a8.value
                        fVar50 = dVar15
                        if fVar50 < dVar32:
                            fVar50 = dVar32
                        fVar51 = dVar15
                        if fVar51 < dVar32:
                            fVar51 = dVar32
                        # 0x40e544-0x40e553: r5 = c058(arg); fVar52 angle.
                        # UNRESOLVED: Ghidra materialises the r5 argument as
                        # fVar49 (the dVar12 angle); asm stores fe68 from an
                        # FADD ST0,ST2 chain (asm lines 353-360). Decompiler
                        # reading used, per repo convention.
                        r5 = x87_sqrt(fVar49)
                        fVar52 = dVar24 / r5 + DAT_0047a6a8.value
                        fVar53 = dVar16
                        if fVar53 < dVar32:
                            fVar53 = dVar32
                        fVar54 = dVar16
                        if fVar54 < dVar32:
                            fVar54 = dVar32
                        # ---- c133/c076 block (0x40e6f0-0x40e8c0) ----
                        # UNRESOLVED: all nine call arguments are implicit
                        # in ST0 (see docstring); Ghidra prints no argument
                        # expression, so none is passed.
                        fVar55 = math_wait_stub_op20()
                        fVar56 = math_wait_stub_op20()
                        fVar57 = math_wait_stub_op20()
                        fVar58 = math_wait_stub_op20()
                        fVar59 = dVar12 - dVar13 * dVar21
                        # (Ghidra materialises fVar59^2 as the next c058
                        # argument; kept as an explicit local)
                        _ssq_a = fVar59 * fVar59
                        _r_a = x87_sqrt(_ssq_a)
                        x87_sqrt()
                        x87_sqrt()
                        fVar59 = x87_atan()
                        x87_sqrt()
                        fVar61 = x87_atan()
                        fVar62 = x87_atan()
                        _diff_b = dVar24 - dVar25 * dVar21
                        _ssq_b = _diff_b * _diff_b
                        _r_b = x87_sqrt(_ssq_b)
                        x87_sqrt()
                        x87_sqrt()
                        fVar63 = x87_atan()
                        x87_sqrt()
                        fVar64 = x87_atan()
                        fVar65 = x87_atan()
                        # 0x40e8c0-0x40e8ff: combine
                        fVar66 = -((fVar56 - fVar55) * dVar21) \
                            - -((fVar58 - fVar57) * dVar21)
                        fVar55 = (fVar56 - fVar55) - (fVar58 - fVar57)
                        fVar56 = ((fVar48 * fVar59) - fVar61 * dVar21) \
                            - fVar62 * dVar21 \
                            - ((fVar48 * fVar63) - fVar64 * dVar21
                               - fVar65 * dVar21)
                        in_ST4 = dVar9 * fVar56 + fVar55 * dVar2 \
                            + dVar22 * fVar66
                        fVar50 = -((dVar13 / fVar50) * fVar49) \
                            - -((dVar25 / fVar54) * fVar52)
                        in_ST5 = ((dVar14 / fVar51) * fVar49) \
                            - ((dVar14 / fVar53) * fVar52)
                        in_ST6 = dVar22 * in_ST5 + dVar9 * fVar50
                        in_ST3 = dVar29 * (dVar11 * in_ST5 + dVar8 * fVar50)
                        in_ST2 = (dVar8 * fVar56 + fVar55 * dVar3
                                  + dVar11 * fVar66
                                  + (dVar30 + dVar33)) * local_84 + in_ST3
                        in_ST0 = (dVar10 * fVar56 + fVar55 * dVar4
                                  + dVar23 * fVar66
                                  + (dVar37 + dVar36)) * local_84 \
                            + dVar29 * (dVar23 * in_ST5 + dVar10 * fVar50)
                        in_ST1 = (in_ST4 + (dVar35 + dVar34)) * local_84 \
                            + dVar29 * in_ST6
                        # ---- sign-select accumulation (0x40eac7-0x40eb68) ----
                        if bVar38:
                            param_4.value = in_ST2 + param_4.value
                            param_5.value = in_ST0 + param_5.value
                            fVar49 = in_ST1 + param_6.value
                            param_6.value = fVar49
                        else:
                            if bVar39:
                                param_4.value = in_ST2 + param_4.value
                                fVar49 = in_ST0 + param_5.value
                                param_5.value = fVar49
                                fVar49 = param_6.value - in_ST1
                                param_6.value = fVar49
                            else:
                                if bVar40:
                                    param_4.value = in_ST2 + param_4.value
                                    param_5.value = param_5.value - in_ST0
                                    fVar49 = in_ST1 + param_6.value
                                    param_6.value = fVar49
                                else:
                                    if bVar41:
                                        param_4.value = in_ST2 + param_4.value
                                        fVar49 = param_5.value - in_ST0
                                        param_5.value = fVar49
                                        fVar49 = param_6.value - in_ST1
                                        param_6.value = fVar49
                        # ---- pass control (0x40eb6a-0x40ebef) ----
                        if not bVar42 and not bVar18:
                            # -> pass 2: negate local_104 (x-mirror)
                            bVar38 = False
                            bVar39 = True
                            bVar42 = True
                            bVar40 = False
                            bVar41 = False
                            local_104 = -dVar5
                            continue
                        if not bVar43 and not bVar45:
                            # -> pass 3: y-mirror about
                            # _DAT_02673538 * _DAT_0047a6b0
                            bVar38 = False
                            bVar39 = False
                            bVar40 = True
                            bVar43 = True
                            bVar41 = False
                            local_b4 = DAT_02673538.value * DAT_0047a6b0.value \
                                - param_2.value
                            local_104 = dVar5
                            continue
                        # pass 4 entry condition: bVar44 || bVar45 || bVar18
                        # exits the inner pass loop
                        if bVar44 or bVar45 or bVar18:
                            break  # -> LAB_0040ec3e
                        bVar38 = False
                        local_104 = -dVar5
                        bVar39 = False
                        bVar40 = False
                        bVar41 = True
                        bVar44 = True
                    # ---- LAB_0040ec3e: middle loop step ----
                    local_34 = _i32(local_34 - 1)
                    local_50_k = _i32(local_50_k + 1)
                    if local_34 < 1:
                        break  # -> LAB_0040ec56
                    continue  # -> LAB_0040e17b
            # ---- LAB_0040ec56: outer loop step ----
            local_18 = _i32(local_18 + 0x130)
            local_14_idx = _i32(local_14_idx + 1)
            local_1c_idx = _i32(local_1c_idx + 1)
            local_20 = _i32(local_20 + 0x960)
            local_24_idx = _i32(local_24_idx + 1)
            local_10 = _i32(local_10 - 1)
            if not (0 < local_10):
                break

    # ---- tail 0x40ec98-0x40eca1: *param_4 = c * *param_4 ----
    param_4.value = inv_beta_compressibility.value * param_4.value
    return


# Native-name alias (registry keeps FUN_0040e012 canonical for address lookups).
FUN_0040e012 = compute_influence_c
