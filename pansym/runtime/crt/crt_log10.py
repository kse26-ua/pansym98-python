"""crt_log10 — FLDLG2/FYL2X log10 wrapper at 0x46f02d (Pansym98.exe).

Native address range: 0x46f02d .. 0x46f0dc (exclusive end), 175 addresses,
20 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f02d()  [unknown]; Ghidra's recovered
                  body signature: uint FUN_0046f02d(int param_1,uint param_2)
Callers:          log10_entry_thunk (0x46f010)
Callees:          FUN_00472B4B (0x472b4b), FUN_00472acc (0x472acc),
                  FUN_00472C47 (0x472c47)   [all pending: artifact-missing,
                  later in this slice]

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0047d4d8 (x87 control word constant loaded by FLDCW)
  0x0048abf0 (80-bit extended negative quiet NaN, bytes
              00000000000000c0ffff — REA-verified; earlier batches
              mislabelled it 1.0, now corrected)
  0x0048ac2a (80-bit extended -inf, bytes 0000000000000080ffff
              — REA-verified)

Translation notes (facts preserved from the literal translation):
- Entry flags: the first asm instruction `JZ 0x46f077` consumes ZF left by
  the caller chain (FSTSW AX / SAHF after FST).  Modelled as the explicit
  parameter `in_zf`; `in_eax` models EAX at entry.
- `param_1` models the dword at [ESP+0x8]; `param_2` models the dword at
  [ESP+0xc] (the low/high halves of the spilled double pushed by the
  caller, log10_entry_thunk).
- Naming evidence: the compute path loads FLDLG2 (log10(2)) and executes
  FYL2X (0x46f054-0x46f058, REA-verified this batch), i.e. the classic
  CRT log10 sequence log10(2)*log2(x).  Ghidra's pseudocode instead
  renders the stack op as `log2(in_ST0)`; that rendering is kept
  literally below (no formula substitution) — the two disagree by the
  constant factor log10(2), an UNRESOLVED pseudocode-vs-asm discrepancy
  flagged rather than silently "fixed".
- FLDCW [0x47d4d8] is skipped when the saved CW is already 0x27f
  (CMP word [ESP],0x27f ; JZ 0x46f046); branch preserved, no
  Python-visible effect.
- Tails: the zero-input block (0x46f0a2 region) is fully shown in the asm
  (FSTP ST0 ; FLD ext [0x48ac2a] ; MOV EAX,0x2 ; CMP [0x607780],0 ;
  JNZ 0x472b3e ; LEA ECX,[0x48a710] ; MOV EDX,0x1b ; CALL 0x472c47 ;
  POP EDX ; RET).  The shared error tail at 0x46f0bd (target of
  `JMP 0x46f0bd` from the in_zf sign-set path and from the
  FUN_00472acc paths) was marked UNRESOLVED in the literal translation
  (block absent from its asm excerpt); REA instruction read this batch
  resolves it: CMP [0x607780],0 ; JNZ 0x472b3e ; LEA ECX,[0x48a710] ;
  MOV EDX,0x1b ; CALL 0x472c47 — modelled by _error_tail_0x46f0bd() with
  the matherr gate kept explicit.
- The pseudocode's uVar1==2 block (zero input, (param_2&0x7ff00000)==0 &&
  (param_2&0xfffff)==0 && param_1==0) matches the 0x46f0a2 asm block.
- Python floats are binary64; the binary computes in 80-bit float10 —
  UNRESOLVED rounding differences are inherent.


Moved from the flat ``port_sync/FUN_0046f02d.py`` to
``pansym/runtime/crt/crt_log10.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f02d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from math import log2 as _log2

U32 = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag = 0            # @ 0x607780, matherr-enable flag
_X87_CW_CONSTANT = 0x027F   # @ 0x47d4d8, x87 CW constant (FLDCW source)
# @ 0x48abf0, 80-bit negative quiet NaN (bytes 00000000000000c0ffff,
# REA-verified; earlier batches mislabelled it 1.0).  CPython float
# negation flips the sign bit, giving the negative NaN.
_X87_NEG_QNAN = -float('nan')
_X87_NEG_INF = float('-inf')  # @ 0x48ac2a, 80-bit -inf

# Pseudocode built-in placeholder bound by the literal translation.
ROUND = round

_LOG10_ERROR_CODE = 0x1B    # EDX for the log10 matherr tails
_LOG10_ERROR_STRING = 0x48A710  # ECX for the log10 matherr tails


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Error-exit tails (EDX/ECX set up with the operation's code/string).

    ASM (0x46f0a2 zero-input block): CMP [0x607780],0 ; JNZ 0x472b3e
    (mid-function tail of FUN_00472b28's region — modelled as no-op
    fallthrough) ; LEA ECX,[0x48a710] ; MOV EDX,0x1b ; then either
    JMP 0x472b4b -> FUN_00472B4B(edx, ecx)  or
    CALL 0x472c47 -> FUN_00472C47(edx, ecx).
    Helpers are artifact-missing (later in this slice); imports deferred.
    """
    if matherr_flag == 0:
        if via_call:
            from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (export index name __startOneArgErrorHandling)
            return FUN_00472C47(operation_code, message_addr)
        from pansym.native.crt_math_exit import FUN_00472B4B  # native 0x472b4b (export index name __math_exit)
        return FUN_00472B4B(operation_code, message_addr)
    return None


def _error_tail_0x46f0bd(status_word: int) -> int:
    """Shared error tail at 0x46f0bd.

    Resolved via REA instruction read this batch (block was absent from
    the literal translation's asm excerpt): CMP [0x607780],0 ;
    JNZ 0x472b3e (modelled as no-op fallthrough) ; LEA ECX,[0x48a710] ;
    MOV EDX,0x1b ; CALL 0x472c47 -> FUN_00472C47(edx, ecx).  Returns the
    incoming status word per the pseudocode's `return uVar1`.
    """
    if matherr_flag == 0:
        from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (pending)
        FUN_00472C47(_LOG10_ERROR_CODE, _LOG10_ERROR_STRING)
    return status_word


def crt_log10(in_zf: bool, in_eax: int, param_1: int, param_2: int,
              st0: float = 0.0) -> int:
    """Mirror of 0x46f02d..0x46f0db (log10 wrapper with matherr dispatch).

    in_zf: caller's ZF; in_eax: caller's EAX; param_1: dword [ESP+0x8];
    param_2: dword [ESP+0xc]; st0: x87 ST0 at entry (binary64 model of
    the 80-bit value).  Returns uint per the pseudocode.
    """
    in_eax &= U32
    param_1 &= U32
    param_2 &= U32

    # 0x46f02d-0x46f02e: PUSH EDX ; FSTCW word ptr [ESP]
    saved_cw = _X87_CW_CONSTANT & 0xFFFF    # word at [ESP]; runtime CW
    # UNRESOLVED: actual runtime control word; the 0x27f compare below
    # decides whether FLDCW [0x47d4d8] executes.

    if in_zf:
        # 0x46f077-0x46f07c: TEST EAX,0xfffff ; JNZ 0x46f09b
        if (in_eax & 0xFFFFF) == 0 and param_1 == 0:
            # 0x46f084-0x46f089: AND EAX,0x80000000 ; JZ -> LAB_0046f05a
            if (in_eax & 0x80000000) == 0:
                # sign clear: success path; param_2 := 0 (pseudocode)
                param_2 = 0
                # LAB_0046f05a: CMP [0x607780],0 ; JNZ 0x472b3e ;
                #               LEA ECX,[0x48a710] ; MOV EDX,0x1b ;
                #               JMP 0x472b4b
                _math_tail(_LOG10_ERROR_CODE, _LOG10_ERROR_STRING,
                           via_call=False)
                return param_2
            # 0x46f08c-0x46f093: FSTP ST0 ; FLD extended [0x48abf0] ;
            #                    MOV EAX,0x1 ; JMP 0x46f0bd
            status_word = 1
            return _error_tail_0x46f0bd(status_word)
        # 0x46f09b-0x46f0a0: CALL 0x472acc ; JMP 0x46f0bd
        from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
        status_word = FUN_00472acc()
        return _error_tail_0x46f0bd(status_word)

    # ---- ZF clear: compute ----
    # 0x46f033-0x46f03d: MOV EAX,[ESP+0xc] ; CMP word [ESP],0x27f ;
    #                    JZ 0x46f046 ; FLDCW [0x47d4d8]
    eax = param_2
    if saved_cw != 0x27F:
        pass                                # FLDCW: no Python-visible effect
    # 0x46f046-0x46f04b: TEST EAX,0x7ff00000 ; JZ 0x46f0a2
    if (eax & 0x7FF00000) == 0:
        # 0x46f0a2 block: exponent field zero (zero / denormal input)
        # 0x46f0a2-0x46f0a7: TEST EAX,0xfffff ; JNZ 0x46f054
        # 0x46f0a9-0x46f0ae: CMP [ESP+0x8],0 ; JNZ 0x46f054
        if (eax & 0xFFFFF) == 0 and param_1 == 0:
            # pure zero input:
            # 0x46f0b0-0x46f0b9: FSTP ST0 ; FLD extended [0x48ac2a] ;
            #                  MOV EAX,0x2
            status_word = 2
            # 0x46f0ba-0x46f0d6: CMP [0x607780],0 ; JNZ 0x472b3e ;
            #                  LEA ECX,[0x48a710] ; MOV EDX,0x1b ;
            #                  CALL 0x472c47 ; POP EDX ; RET
            _math_tail(_LOG10_ERROR_CODE, _LOG10_ERROR_STRING,
                       via_call=True)
            return status_word
        # 0x46f054: denormal path
        # 0x46f054-0x46f056: CALL 0x472acc ; JMP 0x46f0bd
        from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
        status_word = FUN_00472acc()
        return _error_tail_0x46f0bd(status_word)
    # 0x46f04d-0x46f052: TEST EAX,0x80000000 ; JNZ 0x46f08c
    if (eax & 0x80000000) != 0:
        # negative input: error path, status = 1
        # (0x46f08c label shared with the in_zf sign-set tail above)
        status_word = 1
        return _error_tail_0x46f0bd(status_word)
    # 0x46f054-0x46f058: FLDLG2 ; FXCH ; FYL2X
    # ASM computes log10(2)*log2(x) (the log10 sequence); Ghidra's
    # pseudocode rendering `log2(in_ST0)` is kept literally — see the
    # module docstring discrepancy note.
    st0 = _log2(st0)                        # binary64 model of 80-bit op;
                                            # pseudocode: log2(in_ST0)
    # LAB_0046f05a: 0x46f05a-0x46f061: CMP [0x607780],0 ; JNZ 0x472b3e ;
    #               LEA ECX,[0x48a710] ; MOV EDX,0x1b ; JMP 0x472b4b
    _math_tail(_LOG10_ERROR_CODE, _LOG10_ERROR_STRING, via_call=False)
    return param_2
