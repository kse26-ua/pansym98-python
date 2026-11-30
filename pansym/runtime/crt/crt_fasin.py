"""crt_fasin — FPATAN-based asin wrapper at 0x46f0fd (Pansym98.exe).

Native address range: 0x46f0fd .. 0x46f1ab (exclusive end), 174 addresses,
19 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f0fd()  [unknown]; Ghidra's recovered
                  body signature: float10 FUN_0046f0fd(int param_1,
                  uint param_2)
Callers:          asin_entry_thunk (0x46f0e0)
Callees:          __math_exit (0x472b4b), FUN_00472acc (0x472acc, pending),
                  FUN_00472ab5 (0x472ab5, pending),
                  __startOneArgErrorHandling (0x472c47)

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0048abf0 (80-bit extended negative quiet NaN, bytes
              00000000000000c0ffff — REA-verified; the literal translation
              labelled this cell 1.0, corrected here per batch-2 evidence)
  0x0048abfa (80-bit extended constant, FLD on |x|==1.0 input;
              UNRESOLVED bytes — not in the exported artifacts)

Translation notes (facts preserved from the literal translation):
- Entry flags: the first asm instruction `JZ 0x46f171` consumes ZF left by
  the caller chain (FSTSW AX / SAHF after FST).  Modelled as the explicit
  parameter `in_zf`; `in_eax` models EAX at entry; the saved x87 control
  word is modelled as `in_fpu_control_word` (FSTCW word [ESP] at
  0x46f0fe).
- `param_1` models the dword at [ESP+0x8]; `param_2` models the dword at
  [ESP+0xc] (low/high halves of the spilled double pushed by the caller,
  asin_entry_thunk).
- CW != 0x27f path calls FUN_00472ab5 (0x46f10a): Ghidra models it as
  returning in_EAX with extraout_ST0 — i.e. the helper sets the CW and
  returns the high dword of ST0.  Helper artifact-missing; import
  deferred.
- Compute path asm (0x46f116-0x46f11d): FLD1 ; FADD ST0,ST1 (1+x) ;
  FLD1 ; FSUB ST0,ST2 (1-x) ; FMULP ; FSQRT ; FPATAN.  Ghidra renders
  this as fpatan(in_ST0,SQRT((1-in_ST0)*(1+in_ST0))) (line 40 of the
  pseudocode); kept literally (no formula substitution) — the operand
  order is the inverse of crt_facos.  Python floats are binary64; the
  binary computes in 80-bit float10 — UNRESOLVED rounding differences
  are inherent.
- Tails: EDX=0xe, ECX=0x48a720 throughout this function (the literal
  translation's header note says 0x48a710 in one place; the exported asm
  shows LEA ECX,[0x48a720] and that is what the code models).  The
  __math_exit-style tail (after FPATAN and after the FLD [0x48abfa] /
  FCHS +- path, JMP target 0x46f126) is modelled by _math_tail() with
  via_call=False (JMP 0x472b4b).  The __startOneArgErrorHandling-style
  tail at 0x46f18c (target of `JMP 0x46f18c` after CALL 0x472acc at
  0x46f16a, and of the out-of-range branches via LAB_0046f17f) is NOT
  present in the exported asm listing excerpt; UNRESOLVED: its EDX/ECX
  setup is unknown — modelled by _error_tail_0x46f18c() which keeps the
  matherr gate explicit.
- The shared label LAB_0046f17f (fVar1 = 0x48abf0 constant) is the
  target of `JA 0x46f17f` (EAX > 0x3ff00000, out of range) and of the two
  `JNZ 0x46f17f` (mantissa or low half nonzero at EAX == 0x3ff00000) in
  the not-in_zf path, and of the pure-case fallthrough in the in_zf
  path (pseudocode line 23); in the asm the in_zf pure case falls into
  the FLD extended [0x48abf0] / MOV EAX,1 block directly.


Moved from the flat ``port_sync/FUN_0046f0fd.py`` to
``pansym/runtime/crt/crt_fasin.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f0fd.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from math import atan2 as _fpatan
from math import sqrt as _fsqrt

U32 = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag = 0            # @ 0x607780, matherr-enable flag
# @ 0x48abf0, 80-bit negative quiet NaN (bytes 00000000000000c0ffff,
# REA-verified; the literal translation labelled this cell 1.0 — corrected
# per batch-2 evidence).  CPython float negation flips the sign bit, giving
# the negative NaN.
_X87_NEG_QNAN = -float('nan')
# @ 0x48abfa, 80-bit extended constant loaded on |x|==1.0 (UNRESOLVED
# bytes — not in the exported artifacts; likely +-pi/2 for asin(+-1), but
# never invented: kept as None with the FCHS negation structural).
_X87_CONST_0x48ABFA = None

_ASIN_ERROR_CODE = 0x0E     # EDX for the asin matherr tails
_ASIN_ERROR_STRING = 0x48A720  # ECX for the asin matherr tails


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Error/exit tails (EDX/ECX set up with the operation's code/string).

    ASM (compute path): CMP [0x607780],0 ; JNZ 0x472b3e (mid-function
    tail of FUN_00472b28's region — modelled as no-op fallthrough) ;
    MOV EDX,0xe ; LEA ECX,[0x48a720] ; then either
    JMP 0x472b4b -> __math_exit(edx, ecx)  or
    CALL 0x472c47 -> __startOneArgErrorHandling(edx, ecx).
    Helpers: __math_exit is clean in this tree, __startOneArgErrorHandling
    clean too; imports deferred to call time.
    The pseudocode renders the JMP form as __math_exit.
    """
    if matherr_flag == 0:
        if via_call:
            from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (export index name __startOneArgErrorHandling)
            return FUN_00472C47(operation_code, message_addr)
        from pansym.native.crt_math_exit import __math_exit  # native 0x472b4b (export index name __math_exit)
        return __math_exit(operation_code, message_addr)
    return None


def _error_tail_0x46f18c(fVar1: float) -> float:
    """Shared error tail at 0x46f18c (UNRESOLVED: block not in asm listing).

    Pseudocode (in_zf branch): if (matherr_flag == 0) fVar1 =
    __startOneArgErrorHandling(); return fVar1.  EDX/ECX setup of the
    native tail is UNRESOLVED.
    """
    if matherr_flag == 0:
        # __startOneArgErrorHandling() rendering — helper identity/args
        # UNRESOLVED (tail block absent from exported asm listing).
        return fVar1
    return fVar1


def crt_fasin(in_zf: bool, in_eax: int, param_1: int, param_2: int,
              st0: float = 0.0, in_fpu_control_word: int = 0x027F) -> float:
    """Mirror of 0x46f0fd..0x46f1aa (asin wrapper with matherr dispatch).

    in_zf: caller's ZF; in_eax: caller's EAX; param_1: dword [ESP+0x8];
    param_2: dword [ESP+0xc]; st0: x87 ST0 at entry (binary64 model of
    the 80-bit value); in_fpu_control_word: the CW saved by FSTCW.
    Returns the resulting ST0 value per the pseudocode (float10 model).
    """
    in_eax &= U32
    param_1 &= U32
    param_2 &= U32

    # 0x46f0fd-0x46f0fe: PUSH EDX ; FSTCW word ptr [ESP]
    saved_cw = in_fpu_control_word & 0xFFFF  # word at [ESP]

    if in_zf:
        # 0x46f171-0x46f176: TEST EAX,0xfffff ; JNZ 0x46f16a
        if (in_eax & 0xFFFFF) == 0 and param_1 == 0:
            # pure case: LAB_0046f17f -> NaN constant on the FPU
            # 0x46f186-0x46f18d: FSTP ST0 ; FLD extended [0x48abf0] ;
            #                    MOV EAX,0x1
            fVar1 = _X87_NEG_QNAN
            # tail: CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0xe ;
            #       LEA ECX,[0x48a720] ; CALL 0x472c47 ; POP EDX ; RET
            _math_tail(_ASIN_ERROR_CODE, _ASIN_ERROR_STRING, via_call=True)
            return fVar1
        # 0x46f16a-0x46f16f: CALL 0x472acc ; JMP 0x46f18c
        from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
        fVar1 = FUN_00472acc()
        return _error_tail_0x46f18c(fVar1)

    # ---- ZF clear: compute ----
    # 0x46f104-0x46f10f: CMP word [ESP],0x27f ; JZ 0x46f111 ;
    #                    CALL 0x472ab5
    if saved_cw != 0x27F:
        from pansym.native.x87_ctrl_word_mask_load import FUN_00472ab5  # native 0x472ab5 (pending)
        in_eax, st0 = FUN_00472ab5(st0)       # extraout_ST0 model
    eax = in_eax
    # 0x46f111-0x46f116: CMP EAX,0x3ff00000 ; JNC 0x46f143
    if eax < 0x3FF00000:
        # 0x46f116-0x46f11d: FLD1 ; FADD ST0,ST1 ; FLD1 ; FSUB ST0,ST2 ;
        #                    FMULP ; FSQRT ; FPATAN
        fVar1 = _fpatan(st0, _fsqrt((1.0 - st0) * (1.0 + st0)))
        # binary64 model of the 80-bit sequence; pseudocode line 40 kept
        # literally: fpatan(in_ST0,SQRT(((float10)1-in_ST0)*((float10)1+in_ST0)))
        # 0x46f11e-0x46f129: CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0xe ;
        #                    LEA ECX,[0x48a720] ; JMP 0x472b4b
        _math_tail(_ASIN_ERROR_CODE, _ASIN_ERROR_STRING, via_call=False)
        return fVar1
    # 0x46f143-0x46f148: JA 0x46f17f   (EAX > 0x3ff00000: out of range)
    if eax > 0x3FF00000:
        fVar1 = _X87_NEG_QNAN               # LAB_0046f17f
        return _error_tail_0x46f18c(fVar1)
    # EAX == 0x3ff00000 (|x| == 1.0 exactly):
    # 0x46f14a-0x46f159: MOV EAX,[ESP+0xc] ; MOV ECX,EAX ; AND EAX,0xfffff ;
    #                    OR EAX,[ESP+0x8] ; JNZ 0x46f17f
    if (param_2 & 0xFFFFF) != 0 or param_1 != 0:
        fVar1 = _X87_NEG_QNAN               # LAB_0046f17f
        return _error_tail_0x46f18c(fVar1)
    # 0x46f15b-0x46f169: AND ECX,0x80000000 ; FSTP ST0 ;
    #                    FLD extended [0x48abfa] ; JZ 0x46f126 ; FCHS ;
    #                    JMP 0x46f126
    fVar1 = _X87_CONST_0x48ABFA
    if (param_2 & 0x80000000) != 0:
        # FCHS — negate; UNRESOLVED constant modelled as None, negation
        # kept structural (hardware would negate the 80-bit constant).
        fVar1 = -fVar1 if fVar1 is not None else None
    # 0x46f126 (shared math-exit tail): CMP [0x607780],0 ; JNZ 0x472b3e ;
    # MOV EDX,0xe ; LEA ECX,[0x48a720] ; JMP 0x472b4b
    _math_tail(_ASIN_ERROR_CODE, _ASIN_ERROR_STRING, via_call=False)
    return fVar1


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046f0fd = crt_fasin  # legacy alias for raw importers
