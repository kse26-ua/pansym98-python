"""crt_fsqrt — FSQRT wrapper at 0x46ee9d (Pansym98.exe).

Native address range: 0x46ee9d .. 0x46ef3a (exclusive end), 157 addresses,
20 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046ee9d(void)  [unknown]; Ghidra's
                  recovered body signature:
                  uint FUN_0046ee9d(uint param_1, uint param_2)
Callers:          fsqrt_entry_thunk (0x46ee80)
Callees:          FUN_00472B4B (0x472b4b), FUN_00472acc (0x472acc),
                  FUN_00472ab5 (0x472ab5), FUN_00472C47 (0x472c47)
                  [all pending: artifact-missing, later in this slice]

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0048abf0 (80-bit extended negative quiet NaN — REA-verified this batch:
              bytes 00000000000000c0ffff; earlier literal batches mislabelled
              this address "1.0"; the corrected value is used below)

Translation notes (facts preserved from the literal translation):
- Register model: EAX = `param_2` (MOV EAX,[ESP+0xc] — high dword of the
  caller-spilled double); `param_1` = dword [ESP+0x8] (low dword).  The
  entry JZ consumes the caller's ZF (modelled as `in_zf`).
- `in_fpu_control_word` models the word saved by FSTCW [ESP]; the 0x27f
  compare (0x46eeac) gates CALL FUN_00472ab5 (a CW-fixup + high-dword
  fetch helper, pending artifact).
- Two distinct error-exit tails exist in the asm (both EDX=5 /
  ECX=0x48a6f0):
    0x46eebe (post-FSQRT / zero-result paths): CMP [0x607780],0 ;
        JNZ 0x472b3e ; MOV EDX,5 ; LEA ECX,[0x48a6f0] ; JMP 0x472b4b
        (tail-jump into FUN_00472B4B)
    0x46ef1b (error paths): same setup but CALL 0x472c47 (FUN_00472C47)
  The pseudocode renders both as __math_exit/__startOneArgErrorHandling;
  the Python keeps the helper boundary explicit (via_call flag).
- JNZ 0x472b3e targets a mid-function tail of FUN_00472b28's body region
  (UNRESOLVED); modelled as fallthrough (no error dispatch).
- FSQRT itself has no Python-visible result plumbing here (the x87 result
  stays on the register stack); the branch structure is what is modelled.
- x87 float10: Python floats are binary64; rounding differences vs the
  80-bit ops are inherent to the model (UNRESOLVED).


Moved from the flat ``port_sync/FUN_0046ee9d.py`` to
``pansym/runtime/crt/crt_fsqrt.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046ee9d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag = 0            # @ 0x607780, matherr-enable flag
# @ 0x48abf0, 80-bit negative quiet NaN (bytes 00000000000000c0ffff,
# REA-verified this batch; earlier batches mislabelled this address 1.0).
# CPython float negation flips the sign bit, giving the negative NaN.
_X87_NEG_QNAN = -float('nan')

_SQRT_ERROR_CODE = 0x5      # EDX for the FSQRT matherr tails
_SQRT_ERROR_STRING = 0x48A6F0  # ECX for the FSQRT matherr tails


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Error-exit tails; see module docstring.  via_call=False ->
    0x46eebe block: JMP 0x472b4b (FUN_00472B4B); via_call=True ->
    0x46ef1b block: CALL 0x472c47 (FUN_00472C47).  Helpers pending; the
    JNZ 0x472b3e mid-tail branch is modelled as fallthrough."""
    if matherr_flag == 0:
        if via_call:
            from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (export index name __startOneArgErrorHandling)
            return FUN_00472C47(operation_code, message_addr)
        from pansym.native.crt_math_exit import FUN_00472B4B  # native 0x472b4b (export index name __math_exit)
        return FUN_00472B4B(operation_code, message_addr)
    return None


def crt_fsqrt(in_zf: bool, param_1: int, param_2: int,
              in_fpu_control_word: int = 0x27F) -> int:
    """Mirror of 0x46ee9d..0x46ef3a (FSQRT wrapper with CRT matherr
    dispatch).

    in_zf: caller's ZF; param_1: low dword of the spilled double; param_2:
    high dword (EAX after MOV EAX,[ESP+0xc]); in_fpu_control_word: x87 CW
    saved by FSTCW.  Returns the EAX/status value per the pseudocode.
    """
    param_1 &= U32
    param_2 &= U32

    # 0x46ee9d-0x46eea6: PUSH EDX ; FSTCW word ptr [ESP] ;
    #                    MOV EAX,dword ptr [ESP + 0xc] ; JZ 0x46eef9
    if in_zf:
        # 0x46eef9-0x46eef2 region:
        #   TEST EAX,0xfffff ; JNZ 0x46eef2
        #   CMP [ESP+0x8],0  ; JNZ 0x46eef2
        if ((param_2 & 0xFFFFF) != 0) or (param_1 != 0):
            # 0x46eef2-0x46eef4: CALL 0x472acc ; JMP 0x46ef1b
            from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
            status_word = FUN_00472acc() & U32
            # LAB_0046ef1b: error-exit tail (CALL 0x472c47 variant)
            _math_tail(_SQRT_ERROR_CODE, _SQRT_ERROR_STRING, via_call=True)
            return status_word
        # 0x46ef04-0x46ef14: AND EAX,0x80000000 ; JZ 0x46eebe ;
        #                    FSTP ST0 ; FLD extended [0x48abf0] ; MOV EAX,1
        sign_mask = param_2 & 0x80000000
        param_2 = 0
        # joined_r0x0046ef0c:
        if sign_mask == 0:
            # LAB_0046eebe: zero-result exit (JMP 0x472b4b tail variant)
            _math_tail(_SQRT_ERROR_CODE, _SQRT_ERROR_STRING, via_call=False)
            return param_2
        # sign set: EAX=1 status, error tail (CALL 0x472c47 variant)
        status_word = 1
        _math_tail(_SQRT_ERROR_CODE, _SQRT_ERROR_STRING, via_call=True)
        return status_word

    # ---- ZF clear ----
    # 0x46eeac-0x46eeb2: CMP word [ESP],0x27f ; JZ 0x46eeb5 ;
    #                    CALL 0x472ab5   (CW fixup; returns high dword in EAX)
    if in_fpu_control_word != 0x27F:
        from pansym.native.x87_ctrl_word_mask_load import FUN_00472ab5  # native 0x472ab5 (pending)
        param_2 = FUN_00472ab5() & U32
    # 0x46eeb5-0x46eeb8: TEST EAX,0x80000000 ; JNZ 0x46eedb
    if (param_2 & 0x80000000) == 0:
        # 0x46eebe: FSQRT (at 0x46eebc per decode; falls into 0x46eebe tail)
        # then LAB_0046eebe: JMP 0x472b4b tail variant
        _math_tail(_SQRT_ERROR_CODE, _SQRT_ERROR_STRING, via_call=False)
        return param_2
    # 0x46eedb-0x46eef0: negative operand:
    #   TEST EAX,0x7ff00000 ; JNZ 0x46ef0e
    #   TEST EAX,0xfffff    ; JNZ 0x46ef0e
    #   CMP [ESP+0x8],0     ; JNZ 0x46ef0e
    #   JMP 0x46eebe        (negative zero -> FSQRT result exit)
    if ((param_2 & 0x7FF00000) == 0 and (param_2 & 0xFFFFF) == 0
            and param_1 == 0):
        _math_tail(_SQRT_ERROR_CODE, _SQRT_ERROR_STRING, via_call=False)
        return param_2
    # 0x46ef0e: status = 1 ; LAB_0046ef1b (CALL 0x472c47 tail variant)
    status_word = 1
    _math_tail(_SQRT_ERROR_CODE, _SQRT_ERROR_STRING, via_call=True)
    return status_word
