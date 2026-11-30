"""crt_fpow — two-argument power/log wrapper at 0x46f4b2 (Pansym98.exe).

Native address range: 0x46f4b2 .. 0x472b4b (exclusive end), 480 addresses,
48 basic blocks (Ghidra 12.2).  The range is large because the function's
tail shares the restore-CW / clean-exit code up to 0x472b4b.
Native signature:  undefined FUN_0046f4b2()  [unknown]; Ghidra's recovered
                  body signature:
                  uint FUN_0046f4b2(int param_1,uint param_2,uint param_3,
                                    uint param_4)
Callers:          pow_entry_thunk (0x46f490)
Callees:          FUN_00472aa0 (0x472aa0, pending), FUN_00472ab5 (0x472ab5,
                  pending), FUN_00472b89 (0x472b89, pending),
                  pow_exponent_integrality_probe (0x46f685, polished in
                  this batch), __fload_withFB (0x472ae5, clean helper),
                  FUN_00472c30 (0x472c30, pending), FUN_0047402b (0x47402b,
                  pending)

Naming note: identified as the two-argument power wrapper on structural
evidence — two spilled binary64 args, the FLDLG2/FXCH/FYL2X
exponentiation chain, exponent integrality classification via the
*0.5-rescale probe 0x46f685, zero/negative/inf-nan base special cases,
matherr EDX=0x1d/ECX=0x48a7b8.  The Ghidra compute rendering is kept
literally (see below); no formula substitution.

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0047d4d8 (x87 control word constant loaded by FLDCW)
  0x0048abf0 (80-bit extended negative quiet NaN, bytes
              00000000000000c0ffff — REA-verified; NOT 1.0)
  0x0048ac20 (80-bit extended +inf, bytes 0000000000000080ff7f
              — REA-verified)
  0x48a7b8   (dword pointer, LEA into ECX for error dispatch)

Translation notes (facts preserved from the literal translation):
- Entry register EAX (high dword of the first spilled double, set by the
  caller pow_entry_thunk) is modelled as `in_eax`.  Params: param_1 =
  dword [ESP+0x8], param_2 = dword [ESP+0xc], param_3 = dword [ESP+0x10],
  param_4 = dword [ESP+0x14] (the two spilled binary64 arguments).
- Entry CW handling: PUSH EAX ; FSTCW [ESP] ; CMP word [ESP],0x27f ;
  JZ 0x46f4c6 ; CALL 0x472ab5.  `in_fpu_cw` models the saved word.
- auStack_e._6_4_ = <addr> lines in the pseudocode are return addresses the
  native code pushes for the FB-loading trampolines (CALL 0x472ae5 with
  LEA EDX,[ESP+0x8]); they carry no Python state and are kept as comments.
- __fload_withFB (0x472ae5) loads the two spilled doubles onto the FPU
  and returns status in EAX/ECX plus ST0/ST1 — clean helper in this tree;
  its 5-tuple (uVar1, st0, st1, ecx, zf) convention is used verbatim.
- Compute branch: log2(fVar4) is Ghidra's rendering of the FLDLG2/FXCH/
  FYL2X sequence; the FLDLG2/FXCH instructions at 0x46f4f2-0x46f4fe are NOT
  present in the exported asm listing excerpt (FYL2X at 0x46f4ff is) —
  UNRESOLVED; the rendering is kept literally (no formula substitution).
- The FYL2X is followed by CALL 0x472aa0 (= FUN_00472aa0), then
  CMP CL,0x1 ; JNZ 0x46f50d ; FCHS.  CL there is FUN_00472aa0's extraout_CL
  (the CALL clobbers the entry CL).  The FCHS does not appear in the
  pseudocode; ASM followed.
- Shared tails: LAB_0046f52a (error tail) = CMP [0x607780],0 ;
  JNZ 0x472b3e ; LEA ECX,[0x48a7b8] ; MOV EDX,0x1d ; CALL 0x472c30 ;
  POP EDX ; RET (shown at 0x46f50d).  Its JMP-variant counterpart uses
  JMP 0x472b89 (= FUN_00472b89(edx, ecx) tail call).  The clean-exit
  target 0x472b3e IS in this function's range: CMP word [ESP],0x27f ;
  JZ 0x472b49 ; FLDCW word [ESP] ; POP EDX ; RET (shown at end of listing).
- Blocks absent from the exported asm listing (0x46f579, 0x46f549 head,
  0x46f5ad) are rendered from the pseudocode and marked UNRESOLVED at
  their annotations.
- Pseudocode-vs-asm discrepancy: the `return param_4 & 0xfffff | param_3`
  / `return uVar1` statements correspond to asm at 0x46f634/0x46f645/
  0x46f659 (FSTP ST0 ; AND/OR EAX masks ; FLD1/FLDZ ; JMP 0x472b3e);
  ASM followed (EAX holds the masked value; FLD1/FLDZ sets ST0).


Moved from the flat ``port_sync/FUN_0046f4b2.py`` to
``pansym/runtime/crt/crt_fpow.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f4b2.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from math import log2 as _log2

U32: int = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag: int = 0          # @ 0x607780, matherr-enable flag
_X87_CW_CONSTANT: int = 0x027F  # @ 0x47d4d8, x87 CW constant (FLDCW source)
# @ 0x48abf0, 80-bit negative quiet NaN (bytes 00000000000000c0ffff,
# REA-verified batch 2).  CPython float negation flips the sign bit, giving
# the negative NaN.
_X87_NEG_QNAN: float = -float('nan')
_X87_POS_INF: float = float('inf')  # @ 0x48ac20, 80-bit +inf

_POW_ERROR_CODE: int = 0x1D       # EDX for the pow matherr tails
_POW_ERROR_STRING: int = 0x48A7B8  # ECX for the pow matherr tails


def _clean_exit(saved_cw: int) -> None:
    """Clean-exit tail at 0x472b3e (shown at end of asm listing).

    ASM: CMP word [ESP],0x27f ; JZ 0x472b49 ; FLDCW word [ESP] ;
    POP EDX ; RET.  Target of every `JNZ 0x472b3e` (matherr-skip jump).
    """
    if saved_cw != 0x27F:
        pass                                # FLDCW restore: no Python effect
    return


def _err_tail_0x46f52a(edx: int, ecx: int, uVar1: int) -> int:
    """Shared error tail LAB_0046f52a (asm shown at 0x46f50d).

    ASM: CMP [0x607780],0 ; JNZ 0x472b3e ; LEA ECX,[0x48a7b8] ;
    MOV EDX,0x1d ; CALL 0x472c30 ; POP EDX ; RET.
    Pseudocode: if (matherr_flag == 0) uVar1 = FUN_00472c30(); return uVar1.
    """
    if matherr_flag == 0:
        from pansym.native.start_one_arg_error_handling_ext import FUN_00472c30  # native 0x472c30 (pending)
        return FUN_00472c30(edx, ecx)
    return uVar1


def _math_tail_jmp_b89(edx: int, ecx: int):
    """JMP-variant of LAB_0046f52a: JMP 0x472b89 (tail call).

    ASM: CMP [0x607780],0 ; JNZ 0x472b3e ; LEA ECX,[0x48a7b8] ;
    MOV EDX,0x1d ; JMP 0x472b89.
    Pseudocode: if (matherr_flag == 0) uVar1 = FUN_00472b89(); return uVar1.
    """
    if matherr_flag == 0:
        from pansym.native.fp_result_rescale_dispatch import FUN_00472b89  # native 0x472b89 (pending)
        return FUN_00472b89(edx, ecx)
    return None


def _fload_withFB() -> tuple[int, float, float, int, int]:
    """Deferred model of CALL 0x472ae5 (__fload_withFB, clean helper).

    Loads the two spilled binary64 arguments onto the FPU; returns
    (uVar1, st0, st1, ecx, zf).  The helper's 5-tuple convenience wrapper
    matches this convention exactly.
    """
    from pansym.native.crt_fload_with_fb import __fload_withFB  # native 0x472ae5
    return __fload_withFB()


def _compute_tail(fVar4: float, uVar1: int):
    """Shared compute tail from 0x46f4f2/0x46f4ff (FYL2X region).

    ASM: (FLDLG2 ; FXCH at 0x46f4f2 — absent from listing, UNRESOLVED) ;
    FYL2X @0x46f4ff ; CALL 0x472aa0 @0x46f501 (ret 0x46f506) ;
    CMP CL,0x1 ; JNZ 0x46f50d ; FCHS ; then the math tail:
    CMP [0x607780],0 ; JNZ 0x472b3e ; LEA ECX,[0x48a7b8] ; MOV EDX,0x1d ;
    JMP 0x472b89.
    Pseudocode: log2(fVar4); uVar1 = FUN_00472aa0(); if (matherr_flag == 0)
    { uVar1 = FUN_00472b89(); return uVar1; } return uVar1.
    """
    fVar4 = _log2(fVar4)                    # Ghidra rendering kept literally
    from pansym.native.x87_pow2_split_exp import FUN_00472aa0   # native 0x472aa0 (pending)
    uVar1, cl = FUN_00472aa0(uVar1)         # extraout_CL in CL
    # 0x46f506-0x46f50c: CMP CL,0x1 ; JNZ 0x46f50d ; FCHS
    if cl == 1:
        pass                                # FCHS: sign flip, no Python state
    # 0x46f50d tail (JMP variant): CMP [0x607780],0 ; JNZ 0x472b3e ;
    # LEA ECX,[0x48a7b8] ; MOV EDX,0x1d ; JMP 0x472b89
    return _math_tail_jmp_b89(_POW_ERROR_CODE, _POW_ERROR_STRING)


def crt_fpow(in_eax: int, param_1: int, param_2: int, param_3: int,
             param_4: int, in_fpu_cw: int = 0x27F) -> int:
    """Mirror of 0x46f4b2..0x472b4a (two-argument math wrapper).

    in_eax: EAX at entry (high dword of arg1); param_1/param_2: low/high
    dwords of arg1; param_3/param_4: low/high dwords of arg2; in_fpu_cw:
    saved x87 control word.  Returns uint per the pseudocode.
    """
    global matherr_flag
    in_eax &= U32
    param_1 &= U32
    param_2 &= U32
    param_3 &= U32
    param_4 &= U32

    # 0x46f4b2-0x46f4b6: MOV ECX,EAX ; PUSH EAX ; FSTCW word ptr [ESP]
    ecx = in_eax
    saved_cw = in_fpu_cw & 0xFFFF
    # 0x46f4bb-0x46f4c1: CMP word [ESP],0x27f ; JZ 0x46f4c6 ; CALL 0x472ab5
    if saved_cw != 0x27F:
        from pansym.native.x87_ctrl_word_mask_load import FUN_00472ab5  # native 0x472ab5 (pending)
        in_eax = FUN_00472ab5(in_eax)
        uVar1 = in_eax                        # pseudocode: uVar1 = extraout_ECX
                                              # (ECX after the call; modelled
                                              # as the callee's return)
    else:
        uVar1 = in_eax

    # 0x46f4c6-0x46f4cc: AND ECX,0x7ff00000 ; LEA EDX,[ESP+0x8] ;
    #                   CMP ECX,0x7ff00000 ; JZ 0x46f579
    bVar3 = (uVar1 & 0x7FF00000) == 0x7FF00000   # arg1 inf/nan

    if bVar3:
        return _block_0x46f579(in_eax, uVar1, param_1, param_2, param_3,
                               param_4, saved_cw)

    # ---- ZF-clear continuation at 0x46f4e1 ----
    # auStack_e._6_4_ = 0x46f4e1 ; uVar1 = __fload_withFB()
    uVar1, st0, st1, ecx, zf = _fload_withFB()
    # 0x46f4e4-0x46f4e9: JZ 0x46f575 (callee ZF -> arg1 zero/denormal block)
    if zf:
        return _block_0x46f575(uVar1, param_1, param_2, param_3, saved_cw)
    # 0x46f4ea-0x46f4ef: TEST EAX,0x7ff00000 ; JZ 0x46f5e8
    if (uVar1 & 0x7FF00000) == 0:
        return _block_0x46f5e8(param_1, param_2, param_3, param_4, saved_cw)
    # 0x46f4f0-0x46f4f7: MOV CL,byte [ESP+0xf] ; AND CL,0x80 ;
    #                   JNZ 0x46f660 (arg1 negative)
    cl = (param_2 >> 24) & 0x80                # sign byte of arg1 high dword
    if cl != 0:
        return _block_0x46f660(cl, saved_cw)
    # 0x46f4f2-0x46f4fe (FLDLG2/FXCH absent from listing — UNRESOLVED) ;
    # 0x46f4ff: FYL2X ; shared compute tail
    fVar4 = st0                             # extraout_ST0
    return _compute_tail(fVar4, uVar1)


def _block_0x46f579(in_eax: int, uVar1: int, param_1: int, param_2: int,
                    param_3: int, param_4: int, saved_cw: int) -> int:
    """Block 0x46f579 (asm absent from listing; pseudocode followed).

    Pseudocode: if ((in_EAX & 0xfffff) == 0 && param_3 == 0) {
    auStack_e._6_4_ = 0x46f58f; fVar4 = __fload_withFB(); iVar2 =
    extraout_ECX_01; fVar5 = extraout_ST1_01; goto LAB_0046f58f; }
    auStack_e._6_4_ = 0x46f552; fVar4 = __fload_withFB(); if ((param_4 &
    0x80000) == 0) { iVar2 = extraout_ECX_00 + 1; fVar5 = extraout_ST1_00;
    goto LAB_0046f58f; } LAB_0046f55c: uVar1 = 1.
    """
    if (in_eax & 0xFFFFF) == 0 and param_3 == 0:
        # arg1 pure inf:
        # auStack_e._6_4_ = 0x46f58f ; fVar4 = __fload_withFB()
        uVar1, fVar4, fVar5, iVar2, _zf = _fload_withFB()
        # iVar2 = extraout_ECX_01 ; fVar5 = extraout_ST1_01
        return _lab_0046f58f(param_1, param_2, iVar2, fVar4, fVar5, saved_cw)
    # auStack_e._6_4_ = 0x46f552 ; fVar4 = __fload_withFB()
    # block 0x46f552 (in listing): LEA EDX,[ESP+0x8] ; CALL 0x472ae5 ;
    # TEST byte [ESP+0x16],0x8 (param_4 bit 0x80000) ; JNZ 0x46f55c ;
    # INC ECX ; JMP 0x46f58f
    uVar1, fVar4, fVar5, extra_ecx, _zf = _fload_withFB()
    if (param_4 & 0x80000) != 0:
        # LAB_0046f55c (0x46f55c, in listing): FADDP ; MOV EAX,0x1 ;
        # JMP 0x46f52a
        uVar1 = 1
        return _err_tail_0x46f52a(_POW_ERROR_CODE, _POW_ERROR_STRING, uVar1)
    iVar2 = extra_ecx + 1                      # INC ECX (pseudocode)
    # fVar5 = extraout_ST1_00 ; goto LAB_0046f58f
    return _lab_0046f58f(param_1, param_2, iVar2, fVar4, fVar5, saved_cw)


def _lab_0046f58f(param_1: int, param_2: int, iVar2: int, fVar4: float,
                  fVar5: float, saved_cw: int) -> int:
    """LAB_0046f58f — arg2 classification + FUN_0047402b hard path.

    ASM (0x46f58f onward, in listing): MOV EAX,[ESP+0xc] ; MOV EDX,EAX ;
    AND EAX,0x7ff00000 ; AND EDX,0xfffff ; CMP EAX,0x7ff00000 ;
    JNZ 0x46f5ad ; OR EDX,[ESP+0x8] ; JNZ 0x46f565 ; TEST ECX,ECX ;
    JNZ 0x46f56c ; SUB ESP,0x74 ; MOV ECX,ESP ; PUSH ECX ; SUB ESP,0x10 ;
    FSTP double [ESP] ; FSTP double [ESP+8] ; FSAVE [ECX+8] ;
    CALL 0x47402b ; ADD ESP,0x10 ; POP ECX ; FRSTOR [ECX+8] ;
    FLD double [ECX] ; ADD ESP,0x74 ; TEST EAX,EAX ; JZ 0x472b3e ;
    MOV EAX,0x1 ; JMP 0x46f52a.
    Pseudocode: if ((param_2 exp == 0x7ff) && (mantissa != 0 || param_1 !=
    0)) { if ((param_2 & 0x80000) != 0) goto LAB_0046f55c; } else if
    (iVar2 == 0) { uStack_64 = 0x46f5bd; auStack_e = in_ST7; iVar2 =
    FUN_0047402b((double)fVar4, (double)fVar5, local_78); if (iVar2 == 0)
    return 0; uVar1 = 1; goto LAB_0046f52a; } uVar1 = 7.
    """
    if ((param_2 & 0x7FF00000) == 0x7FF00000
            and ((param_2 & 0xFFFFF) != 0 or param_1 != 0)):
        # arg2 nan -> block 0x46f565 (in listing): TEST byte [ESP+0xe],0x8
        # (param_2 bit 0x80000) ; JNZ 0x46f55c ; FADDP ; MOV EAX,0x7 ;
        # JMP 0x46f52a
        if (param_2 & 0x80000) != 0:
            uVar1 = 1
        else:
            uVar1 = 7
        return _err_tail_0x46f52a(_POW_ERROR_CODE, _POW_ERROR_STRING, uVar1)
    # JNZ 0x46f5ad (block absent from listing): the else-branch of the
    # pseudocode — `else if (iVar2 == 0) { FUN_0047402b path } uVar1 = 7`.
    # The in-listing TEST ECX,ECX ; JNZ 0x46f56c (XOR ECX,ECX ;
    # JMP 0x46f58f) zeroes iVar2 and re-enters this block; modelled by
    # using iVar2 directly (UNRESOLVED: native re-entry side effects).
    if iVar2 == 0:
        # uStack_64 = 0x46f5bd ; auStack_e = in_ST7 ;
        # iVar2 = FUN_0047402b((double)fVar4, (double)fVar5, local_78)
        from pansym.native.crt_pow_special_cases import FUN_0047402b  # native 0x47402b (pending)
        iVar2 = FUN_0047402b(float(fVar4), float(fVar5), None)
        if iVar2 == 0:
            _clean_exit(saved_cw)
            return 0
        uVar1 = 1
        return _err_tail_0x46f52a(_POW_ERROR_CODE, _POW_ERROR_STRING, uVar1)
    uVar1 = 7
    return _err_tail_0x46f52a(_POW_ERROR_CODE, _POW_ERROR_STRING, uVar1)


def _block_0x46f575(uVar1: int, param_1: int, param_2: int, param_3: int,
                    saved_cw: int) -> int:
    """Block 0x46f575 (in listing) — arg1 zero/denormal handling.

    ASM: XOR ECX,ECX ; AND EAX,0xfffff ; OR EAX,[ESP+0x10] ; JNZ 0x46f549 ;
    LEA EDX,[ESP+0x8] ; CALL 0x472ae5 ; then falls into LAB_0046f58f.
    Pseudocode: iVar2 = 0; if ((uVar1 & 0xfffff) != 0 || param_3 != 0)
    -> compute branch (0x46f549); else reload and goto LAB_0046f58f.
    """
    iVar2 = 0                               # XOR ECX,ECX
    if (uVar1 & 0xFFFFF) != 0 or param_3 != 0:
        return _block_0x46f549(param_1, param_2, param_3, saved_cw)
    # LEA EDX,[ESP+0x8] ; CALL 0x472ae5 (reload args onto FPU)
    uVar1, fVar4, fVar5, iVar2, _zf = _fload_withFB()
    return _lab_0046f58f(param_1, param_2, iVar2, fVar4, fVar5, saved_cw)


def _block_0x46f549(param_1: int, param_2: int, param_3: int,
                    saved_cw: int):
    """Block 0x46f549 head (asm absent from listing; pseudocode followed).

    Pseudocode: fVar4 = extraout_ST0 ; if ((param_2 & 0x80000000) != 0)
    { auStack_e._6_4_ = 0x46f667; fVar4 = FUN_0046f685(); fVar4 = -fVar4;
    if (extraout_CL == 0) { uVar1 = 1; goto LAB_0046f52a; } } then the
    shared compute tail (log2(fVar4); FUN_00472aa0(); math tail).
    The negative-arg1 sub-block 0x46f667 IS in the listing (see
    _block_0x46f660).
    """
    # UNRESOLVED: exact asm layout of this block's head absent from the
    # listing; control flow per pseudocode.  extraout_ST0 (arg1 reloaded)
    # modelled as a parameter-free deferred value.
    fVar4 = _reload_st0()                   # extraout_ST0 — UNRESOLVED value
    if (param_2 & 0x80000000) != 0:
        return _block_0x46f660(None, saved_cw, fVar4)
    return _compute_tail(fVar4, 0)


def _reload_st0() -> float:
    """Model of extraout_ST0 for blocks absent from the listing.

    UNRESOLVED: the FPU state at these block entries depends on
    __fload_withFB's behaviour; modelled as 0.0.
    """
    return 0.0


def _block_0x46f660(cl: int, saved_cw: int, fVar4: float | None = None):
    """Block 0x46f660 (in listing) — negative arg1 (0x46f667 region).

    ASM: FLD ST1 ; CALL 0x46f685 ; FCHS ; TEST CL,CL ; JNZ 0x46f4ff ;
    FSTP ST0 ; FSTP ST0 ; FLD extended [0x48abf0] ; MOV EAX,0x1 ;
    JMP 0x46f52a.
    Pseudocode: fVar4 = FUN_0046f685(); fVar4 = -fVar4; if (extraout_CL ==
    0) { uVar1 = 1; goto LAB_0046f52a; } then log2(fVar4) ...
    JNZ 0x46f4ff targets the FYL2X of the shared compute tail.
    """
    from pansym.runtime.crt.math import pow_exponent_integrality_probe  # native 0x46f685
    if fVar4 is None:
        fVar4 = _reload_st0()
    extraout_cl, fVar4 = pow_exponent_integrality_probe()  # CALL 0x46f685 (FLD ST1 setup)
    fVar4 = -fVar4                            # FCHS
    if extraout_cl == 0:
        # FSTP ST0 ; FSTP ST0 ; FLD extended [0x48abf0] ; MOV EAX,0x1 ;
        # JMP 0x46f52a
        uVar1 = 1
        return _err_tail_0x46f52a(_POW_ERROR_CODE, _POW_ERROR_STRING, uVar1)
    # TEST CL,CL nonzero -> JNZ 0x46f4ff: FYL2X ; shared compute tail
    return _compute_tail(fVar4, 0)


def _block_0x46f5e8(param_1: int, param_2: int, param_3: int, param_4: int,
                    saved_cw: int) -> int:
    """Block 0x46f5e8 (in listing) — arg1 exactly zero.

    ASM: MOV EAX,[ESP+0xc] ; AND EAX,0xfffff ; OR EAX,[ESP+0x8] ;
    JNZ 0x46f4f2 ; FSTP ST0 ; MOV EAX,[ESP+0x14] ; TEST EAX,0x7ff00000 ;
    JZ 0x46f645 ; CALL 0x46f685 (ret 0x46f60d) ; MOV CH,byte [ESP+0xf] ;
    SHR CH,0x7 ; TEST dword [ESP+0x17],0x80 ; JZ 0x46f634 ;
    FLD extended [0x48ac20] ; TEST CH,CL ; JZ 0x46f62a ; FCHS ;
    MOV EAX,0x2 ; JMP 0x46f52a.
    """
    if (param_2 & 0xFFFFF) != 0 or param_1 != 0:
        # JNZ 0x46f4f2 — denormal arg1: rejoins the compute branch.
        return _block_0x46f549(param_1, param_2, param_3, saved_cw)
    # FSTP ST0 ; MOV EAX,[ESP+0x14] (param_4)
    if (param_4 & 0x7FF00000) == 0:
        # 0x46f645: FLDZ ; JMP 0x472b3e
        _clean_exit(saved_cw)
        return param_4                        # EAX = param_4 at exit
    # auStack_e._6_4_ = 0x46f60d ; uVar1 = FUN_0046f685()
    from pansym.runtime.crt.math import pow_exponent_integrality_probe  # native 0x46f685
    _cl, _st = pow_exponent_integrality_probe()
    uVar1 = 0       # UNRESOLVED: EAX after the void callee is not modelled;
                    # pseudocode renders `uVar1 = FUN_0046f685()`
    ch = (param_2 >> 24) & 1                   # SHR CH,0x7: sign of arg1
    if (param_4 & 0x80000000) == 0:
        # 0x46f634 (return-uVar1 region): FSTP ST0 ; AND EAX,0xfffff ;
        # OR EAX,[ESP+0x10] ; JNZ 0x46f659 ; FLD1 ; JMP 0x472b3e ;
        # 0x46f659: FLDZ ; JMP 0x472b3e.
        # Pseudocode renders this as `return uVar1`; ASM followed.
        eax = (uVar1 & 0xFFFFF) | param_3
        if eax != 0:
            pass                            # 0x46f659: FLDZ
        else:
            pass                            # FLD1
        _clean_exit(saved_cw)
        return eax
    # FLD extended [0x48ac20] ; TEST CH,CL ; JZ 0x46f62a ; FCHS ;
    # MOV EAX,0x2 ; JMP 0x46f52a.
    # CL = 0 on this route (low byte of ECX after AND ECX,0x7ff00000).
    cl = 0
    if ch & cl:
        pass                                # FCHS
        uVar1 = 2
        return _err_tail_0x46f52a(_POW_ERROR_CODE, _POW_ERROR_STRING, uVar1)
    # 0x46f62a: FLDZ ; TEST CH,CL ; JZ 0x472b3e ; FCHS ; JMP 0x472b3e
    _clean_exit(saved_cw)
    return uVar1
