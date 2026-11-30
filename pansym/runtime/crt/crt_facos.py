"""crt_facos — FPATAN-based acos wrapper at 0x46ef5d (Pansym98.exe).

Native address range: 0x46ef5d .. 0x46f00b (exclusive end), 174 addresses,
20 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046ef5d(void)  [unknown]; Ghidra's
                  recovered body signature:
                  float10 FUN_0046ef5d(int param_1, uint param_2)
Callers:          acos_entry_thunk (0x46ef40)
Callees:          FUN_00472B4B (0x472b4b), FUN_00472acc (0x472acc),
                  FUN_00472ab5 (0x472ab5), FUN_00472C47 (0x472c47)
                  [all pending: artifact-missing, later in this slice]

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0048abf0 (80-bit extended negative quiet NaN — REA-verified this batch:
              bytes 00000000000000c0ffff; earlier literal batches mislabelled
              this address "1.0"; the corrected value is used below)

Translation notes (facts preserved from the literal translation):
- Register model: EAX at the compares is the high dword of the
  caller-spilled double (via CALL FUN_00472ab5 when the saved CW is not
  0x27f, else via the caller's own EAX — modelled as `in_eax`/`param_2`).
  `param_1` = dword [ESP+0x8] (low dword).  Entry JZ consumes the
  caller's ZF (modelled as `in_zf`).
- Shape note (comment only, no semantics inferred): the branch compares
  the high dword against 0x3ff00000 (+1.0) and the result paths are
  FPATAN(SQRT((1-x)*(1+x)), x), 0.0 (FLDZ), and pi (FLDPI) — i.e. the
  classic acos control shape (atan2(sqrt((1-x)(1+x)), x)).
- UNRESOLVED (pseudocode vs asm discrepancy): in the pseudocode the
  not-ZF "value not below +1.0 and not exactly +1.0" case is routed to
  `LAB_0046efdf: fVar1 = _DAT_0048abf0`.  In the asm the JA 0x46efdf
  and the JNZ-after-mantissa-or targets land on the FLDPI block (pi)
  (0x46efdf = FLDPI ; JMP 0x46ef88); the ZF-path FLD [0x48abf0] block is a
  different address range.  The ASM is unambiguous (FLDPI instruction);
  the Python follows the ASM and marks the pseudocode rendering as the
  discrepancy.
- The successful-result exit is the block at 0x46ef88: CMP [0x607780],0 ;
  JNZ 0x472b3e ; MOV EDX,0xd ; LEA ECX,[0x48a700] ; JMP 0x472b4b.
  Error paths CALL 0x472c47 (EDX=0xd, ECX=0x48a700).  Pseudocode renders
  these as __math_exit/__startOneArgErrorHandling; kept explicit.
- x87 float10: Python floats are binary64; rounding differences vs the
  80-bit ops (FLD1/FADD/FSUB/FMULP/FSQRT/FPATAN, FLDZ, FLDPI) are
  inherent to the model (UNRESOLVED).


Moved from the flat ``port_sync/FUN_0046ef5d.py`` to
``pansym/runtime/crt/crt_facos.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046ef5d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from math import atan2 as _fpatan, sqrt as _fsqrt, pi as _PI

U32 = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag = 0            # @ 0x607780, matherr-enable flag
# @ 0x48abf0, 80-bit negative quiet NaN (bytes 00000000000000c0ffff,
# REA-verified this batch; earlier batches mislabelled this address 1.0).
# CPython float negation flips the sign bit, giving the negative NaN.
_X87_NEG_QNAN = -float('nan')

_ACOS_ERROR_CODE = 0xD      # EDX for the acos matherr tails
_ACOS_ERROR_STRING = 0x48A700  # ECX for the acos matherr tails


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Error-exit tails (EDX=0xd / ECX=0x48a700).  via_call=False ->
    0x46ef88 block: JMP 0x472b4b (FUN_00472B4B); via_call=True -> CALL
    0x472c47 (FUN_00472C47).  Helpers pending; JNZ 0x472b3e modelled as
    fallthrough."""
    if matherr_flag == 0:
        if via_call:
            from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (export index name __startOneArgErrorHandling)
            return FUN_00472C47(operation_code, message_addr)
        from pansym.native.crt_math_exit import FUN_00472B4B  # native 0x472b4b (export index name __math_exit)
        return FUN_00472B4B(operation_code, message_addr)
    return None


def crt_facos(in_zf: bool, in_eax: int, param_1: int, param_2: int,
              st0: float = 0.0,
              in_fpu_control_word: int = 0x27F) -> float:
    """Mirror of 0x46ef5d..0x46f00b (FPATAN-based acos wrapper).

    in_zf: caller's ZF; in_eax: caller's EAX (high dword); param_1: low
    dword [ESP+0x8]; param_2: high dword; st0: x87 ST0 (binary64 model);
    in_fpu_control_word: x87 CW saved by FSTCW.
    Returns the float10 result register value per the pseudocode.
    """
    in_eax &= U32
    param_1 &= U32
    param_2 &= U32

    # 0x46ef5d-0x46ef5e: PUSH EDX ; FSTCW word ptr [ESP] ; JZ 0x46efd1
    if in_zf:
        # 0x46efd1-0x46efca region:
        #   TEST EAX,0xfffff ; JNZ 0x46efca
        #   CMP [ESP+0x8],0  ; JNZ 0x46efca
        if ((in_eax & 0xFFFFF) == 0) and (param_1 == 0):
            # 0x46efcd-0x46efd0: FSTP ST0 ; FLD extended [0x48abf0]
            # (LAB_0046efdf in the pseudocode rendering)
            result = _X87_NEG_QNAN
        else:
            # 0x46efca-0x46efcc: CALL 0x472acc ; JMP 0x46efec
            from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
            result = FUN_00472acc()
        # 0x46efec-0x46eff7: CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0xd ;
        #                    LEA ECX,[0x48a700] ; CALL 0x472c47 ; RET
        _math_tail(_ACOS_ERROR_CODE, _ACOS_ERROR_STRING, via_call=True)
        return result

    # ---- ZF clear ----
    # 0x46ef63-0x46ef69: CMP word [ESP],0x27f ; JZ 0x46ef71 ;
    #                    CALL 0x472ab5
    if in_fpu_control_word != 0x27F:
        from pansym.native.x87_ctrl_word_mask_load import FUN_00472ab5  # native 0x472ab5 (pending)
        in_eax = FUN_00472ab5() & U32           # EAX = high dword of ST0
    # 0x46ef71-0x46ef76: CMP EAX,0x3ff00000 ; JNC 0x46efa5
    if in_eax < 0x3FF00000:
        # 0x46ef7c-0x46ef87: FLD1 ; FADD ST0,ST1 ; FLD1 ; FSUB ST0,ST2 ;
        #                    FMULP ; FSQRT ; FXCH ; FPATAN
        # pseudocode: fpatan(SQRT((1 - x) * (1 + x)), x)
        result = _fpatan(_fsqrt((1.0 - st0) * (1.0 + st0)), st0)
    else:
        # 0x46efa5: JA 0x46efdf  (EAX > 0x3ff00000)
        # 0x46efa7-0x46efc4: MOV EAX,[ESP+0xc] ; MOV ECX,EAX ;
        #   AND EAX,0xfffff ; OR EAX,[ESP+0x8] ; JNZ 0x46efdf ;
        #   AND ECX,0x80000000 ; FSTP ST0 ; JZ 0x46efc6 ;
        #   FLDPI ; JMP 0x46ef88   (0x46efdf block: FLDPI ; JMP 0x46ef88)
        #   0x46efc6: FLDZ ; JMP 0x46ef88
        if (in_eax > 0x3FF00000) or ((param_2 & 0xFFFFF) != 0
                                     or param_1 != 0):
            # 0x46efdf: FLDPI  (ASM; pseudocode discrepancy — see docstring)
            result = _PI                        # FLDPI: 80-bit pi
        elif (param_2 & 0x80000000) == 0:
            result = 0.0                        # 0x46efc6: FLDZ
        else:
            result = _PI                        # 0x46efdb: FLDPI
    # 0x46ef88-0x46ef93: CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0xd ;
    #                    LEA ECX,[0x48a700] ; JMP 0x472b4b
    _math_tail(_ACOS_ERROR_CODE, _ACOS_ERROR_STRING, via_call=False)
    return result
