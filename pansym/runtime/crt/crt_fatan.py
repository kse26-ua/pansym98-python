"""crt_fatan — FLD1/FPATAN atan wrapper at 0x46f1cd (Pansym98.exe).

Native address range: 0x46f1cd .. 0x46f24f (exclusive end), 125 addresses,
15 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f1cd()  [unknown]; Ghidra's recovered
                  body signature: float10 FUN_0046f1cd(int param_1)
Callers:          atan_entry_thunk (0x46f1b0)
Callees:          __math_exit (0x472b4b), FUN_00472acc (0x472acc, pending),
                  __startOneArgErrorHandling (0x472c47)
                  [0x472acc pending: artifact-missing, later in this slice]

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0047d4d8 (x87 control word constant loaded by FLDCW)
  0x0048abfa (80-bit extended constant, FLD on pure +-inf/nan input;
              UNRESOLVED bytes — not in the exported artifacts)

Translation notes (facts preserved from the literal translation):
- Entry flags: the first asm instruction `JZ 0x46f20a` consumes ZF left
  by the caller chain (FSTSW AX / SAHF after FST).  Modelled as the
  explicit parameter `in_zf`; `in_eax` models EAX at entry; the saved
  x87 control word is modelled as `in_fpu_control_word` (FSTCW word
  [ESP] at 0x46f1ce).
- `param_1` models the dword at [ESP+0x8] (the high half of the spilled
  double pushed by the caller, atan_entry_thunk).  `param_2` is not used
  by this function (Ghidra recovered only param_1).
- Compute path asm (0x46f1e3-0x46f1e5): FLD1 ; FPATAN.  Ghidra renders
  this as fpatan(in_ST0,(float10)1) (pseudocode line 34); kept literally
  (no formula substitution) — i.e. atan2(x, 1).  Python floats are
  binary64; the binary computes in 80-bit float10 — UNRESOLVED rounding
  differences are inherent.
- FLDCW [0x47d4d8] is skipped when the saved CW is already 0x27f
  (CMP word [ESP],0x27f ; JZ 0x46f1e2); branch preserved, no
  Python-visible effect.
- Tails: EDX=0xf, ECX=0x48a730 throughout this function.  The
  compute-path tail (after FPATAN) is fully shown: CMP [0x607780],0 ;
  JNZ 0x472b3e ; MOV EDX,0xf ; LEA ECX,[0x48a730] ; JMP 0x472b4b
  (via_call=False).  The in_zf pure-case path (FLD [0x48abfa] /
  TEST EAX,0x80000000 / FCHS) reaches the shared bottom tail shown at
  the end of the listing, which ends with CALL 0x472c47 (via_call=True)
  — NOTE: the pseudocode renders that shared bottom block as
  __math_exit while the exported asm shows the CALL 0x472c47 form;
  ASM followed, discrepancy documented.  The FUN_00472acc error path
  jumps to 0x46f230 (`JMP 0x46f230`), whose block is NOT present in the
  exported asm listing; the pseudocode renders it as
  __startOneArgErrorHandling — UNRESOLVED: EDX/ECX of that tail are
  unknown, modelled by _error_tail_0x46f230().


Moved from the flat ``port_sync/FUN_0046f1cd.py`` to
``pansym/runtime/crt/crt_fatan.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f1cd.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from math import atan2 as _fpatan

U32 = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag = 0            # @ 0x607780, matherr-enable flag
_X87_CW_CONSTANT = 0x027F   # @ 0x47d4d8, x87 CW constant (FLDCW source)
# @ 0x48abfa, 80-bit extended constant loaded on pure +-inf/nan input
# (UNRESOLVED bytes — not in the exported artifacts; likely +-pi/2 for
# atan(+-inf), but never invented: kept as None with the FCHS negation
# structural).
_X87_CONST_0x48ABFA = None

_ATAN_ERROR_CODE = 0x0F     # EDX for the atan matherr tails
_ATAN_ERROR_STRING = 0x48A730  # ECX for the atan matherr tails


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Exit tails (EDX/ECX set up with the operation's code/string).

    ASM: CMP [0x607780],0 ; JNZ 0x472b3e (mid-function tail of
    FUN_00472b28's region — modelled as no-op fallthrough) ;
    MOV EDX,0xf ; LEA ECX,[0x48a730] ; then either
    JMP 0x472b4b -> __math_exit(edx, ecx)  or
    CALL 0x472c47 -> __startOneArgErrorHandling(edx, ecx).
    __math_exit is clean in this tree; imports deferred to call time.
    """
    if matherr_flag == 0:
        if via_call:
            from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (export index name __startOneArgErrorHandling)
            return FUN_00472C47(operation_code, message_addr)
        from pansym.native.crt_math_exit import __math_exit  # native 0x472b4b (export index name __math_exit)
        return __math_exit(operation_code, message_addr)
    return None


def _error_tail_0x46f230(fVar1: float) -> float:
    """Error tail at 0x46f230 (UNRESOLVED: block not in asm listing).

    Pseudocode (in_zf FUN_00472acc path): if (matherr_flag == 0) fVar1 =
    __startOneArgErrorHandling(); return fVar1.  EDX/ECX setup of the
    native tail is UNRESOLVED.
    """
    if matherr_flag == 0:
        # __startOneArgErrorHandling() rendering — helper identity/args
        # UNRESOLVED (tail block absent from exported asm listing).
        return fVar1
    return fVar1


def crt_fatan(in_zf: bool, in_eax: int, param_1: int, st0: float = 0.0,
              in_fpu_control_word: int = 0x027F) -> float:
    """Mirror of 0x46f1cd..0x46f24e (FPATAN(x,1) wrapper with matherr
    dispatch).

    in_zf: caller's ZF; in_eax: caller's EAX; param_1: dword [ESP+0x8];
    st0: x87 ST0 at entry (binary64 model of the 80-bit value);
    in_fpu_control_word: the CW saved by FSTCW.
    Returns the resulting ST0 value per the pseudocode (float10 model).
    """
    in_eax &= U32
    param_1 &= U32

    # 0x46f1cd-0x46f1ce: PUSH EDX ; FSTCW word ptr [ESP]
    saved_cw = in_fpu_control_word & 0xFFFF  # word at [ESP]

    if in_zf:
        # 0x46f20a-0x46f20f: TEST EAX,0xfffff ; JNZ 0x46f203
        if (in_eax & 0xFFFFF) != 0 or param_1 != 0:
            # 0x46f203-0x46f208: CALL 0x472acc ; JMP 0x46f230
            from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
            fVar1 = FUN_00472acc()
            return _error_tail_0x46f230(fVar1)
        # pure +-inf/nan case:
        # 0x46f217-0x46f21e: FSTP ST0 ; FLD extended [0x48abfa]
        fVar1 = _X87_CONST_0x48ABFA
        # 0x46f21f-0x46f224: TEST EAX,0x80000000 ; JZ 0x46f1e6
        if (in_eax & 0x80000000) != 0:
            # 0x46f226-0x46f229: FCHS ; JMP 0x46f1e6
            # FCHS — negate; UNRESOLVED constant modelled as None,
            # negation kept structural (hardware would negate the 80-bit
            # constant).
            fVar1 = -fVar1 if fVar1 is not None else None
        # shared bottom tail (listing end): CMP [0x607780],0 ;
        #   JNZ 0x472b3e ; MOV EDX,0xf ; LEA ECX,[0x48a730] ;
        #   CALL 0x472c47 ; POP EDX ; RET
        # (pseudocode renders this block as __math_exit; the exported asm
        #  shows the CALL 0x472c47 form — ASM followed)
        _math_tail(_ATAN_ERROR_CODE, _ATAN_ERROR_STRING, via_call=True)
        return fVar1

    # ---- ZF clear: compute ----
    # 0x46f1d7-0x46f1dd: CMP word [ESP],0x27f ; JZ 0x46f1e2 ;
    #                    FLDCW [0x47d4d8]
    if saved_cw != 0x27F:
        pass                                # FLDCW: no Python-visible effect
    # 0x46f1e3-0x46f1e5: FLD1 ; FPATAN
    fVar1 = _fpatan(st0, 1.0)               # binary64 model of 80-bit op;
                                            # pseudocode line 34 kept
                                            # literally: fpatan(in_ST0,(float10)1)
    # 0x46f1e7-0x46f1fe: CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0xf ;
    #                    LEA ECX,[0x48a730] ; JMP 0x472b4b
    _math_tail(_ATAN_ERROR_CODE, _ATAN_ERROR_STRING, via_call=False)
    return fVar1
