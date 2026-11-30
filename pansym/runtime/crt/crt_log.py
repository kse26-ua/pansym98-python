"""crt_log — FLDLN2/FYL2X natural-log wrapper at 0x46f31d (Pansym98.exe).

Native address range: 0x46f31d .. 0x46f3cc (exclusive end), 175 addresses,
20 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f31d()  [unknown]; Ghidra's recovered
                  body signature: uint FUN_0046f31d(int param_1,uint param_2)
Callers:          log_entry_thunk (0x46f300)
Callees:          __math_exit (0x472b4b), FUN_00472acc (0x472acc, pending),
                  __startOneArgErrorHandling (0x472c47)
                  [0x472acc pending: artifact-missing, later in this slice]

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0047d4d8 (x87 control word constant loaded by FLDCW)
  0x0048abf0 (80-bit extended negative quiet NaN, bytes
              00000000000000c0ffff — REA-verified; NOT 1.0)
  0x0048ac2a (80-bit extended -inf, bytes 0000000000000080ffff
              — REA-verified)
  0x48a790    (dword pointer, LEA into ECX for error dispatch)

Translation notes (facts preserved from the literal translation):
- Entry flags: the first asm instruction `JZ 0x46f367` consumes ZF left by
  the caller chain (FSTSW AX / SAHF after FST).  Modelled as the explicit
  parameter `in_zf`; `in_eax` models EAX at entry (used only on the in_zf
  path — the compute path reloads EAX from [ESP+0xc]).
- `param_1` models the dword at [ESP+0x8]; `param_2` models the dword at
  [ESP+0xc] (the low/high halves of the spilled double pushed by the
  caller, log_entry_thunk).
- Compute path asm: FLDLN2 ; FXCH ; FYL2X (0x46f34a region).  Ghidra
  renders this as `log2(in_ST0)`; kept literally (no formula
  substitution).  Python floats are binary64; the binary computes in
  80-bit float10 — UNRESOLVED rounding differences are inherent.
  NOTE: FLDLN2 (ln 2) here vs FLDLG2 (log2 10) in crt_log10 (0x46f02d);
  both are rendered by Ghidra as `log2(in_ST0)` and are kept verbatim.
- FLDCW [0x47d4d8] is skipped when the saved CW is already 0x27f
  (CMP word [ESP],0x27f ; JZ 0x46f336); branch preserved, no
  Python-visible effect.
- Tails: the zero-input block (0x46f392 region) is fully shown in the asm
  (FSTP ST0 ; FLD ext [0x48ac2a] ; MOV EAX,0x2 ; CMP [0x607780],0 ;
  JNZ 0x472b3e ; LEA ECX,[0x48a790] ; MOV EDX,0x1a ; CALL 0x472c47 ;
  POP EDX ; RET).  The shared error tail at 0x46f3ad (target of
  `JMP 0x46f3ad` from the in_zf -inf path and from the FUN_00472acc
  path) is NOT present in the exported asm listing excerpt; the
  pseudocode renders it as `if (matherr_flag == 0) uVar1 =
  __startOneArgErrorHandling(); return uVar1` — UNRESOLVED: EDX/ECX of
  that tail are unknown, so it is modelled by _error_tail_0x46f3ad()
  which keeps the matherr gate explicit and defers the helper.
- The math-exit tail LAB_0046f34a (success path, target of the in_zf
  +inf branch's `JZ 0x46f34a` and fallthrough of the compute block) is
  the inline compute tail: CMP [0x607780],0 ; JNZ 0x472b3e ;
  LEA ECX,[0x48a790] ; MOV EDX,0x1a ; JMP 0x472b4b.
- The pseudocode's uVar1==2 block (zero input, (param_2&0x7ff00000)==0 &&
  (param_2&0xfffff)==0 && param_1==0) matches the 0x46f392 asm block.
- Model fix over the literal translation: the literal _math_tail imported
  FUN_00472C47 but then called the module-global name
  `__startOneArgErrorHandling` (NameError); the imported name is called,
  matching the crt_log10 polished twin.


Moved from the flat ``port_sync/FUN_0046f31d.py`` to
``pansym/runtime/crt/crt_log.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f31d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from math import log2 as _log2

U32 = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag = 0            # @ 0x607780, matherr-enable flag
_X87_CW_CONSTANT = 0x027F   # @ 0x47d4d8, x87 CW constant (FLDCW source)
# @ 0x48abf0, 80-bit negative quiet NaN (bytes 00000000000000c0ffff,
# REA-verified).  CPython float negation flips the sign bit, giving the
# negative NaN.
_X87_NEG_QNAN = -float('nan')
_X87_NEG_INF = float('-inf')  # @ 0x48ac2a, 80-bit -inf

_LOG_ERROR_CODE = 0x1A      # EDX for the log matherr tails
_LOG_ERROR_STRING = 0x48A790  # ECX for the log matherr tails


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Error-exit tails (EDX/ECX set up with the operation's code/string).

    ASM (compute tail at LAB_0046f34a / zero-input block at 0x46f392):
    CMP [0x607780],0 ; JNZ 0x472b3e (mid-function tail of FUN_00472b28's
    region — modelled as no-op fallthrough) ; LEA ECX,[0x48a790] ;
    MOV EDX,0x1a ; then either
    JMP 0x472b4b -> __math_exit(edx, ecx)  or
    CALL 0x472c47 -> __startOneArgErrorHandling(edx, ecx) ; POP EDX ; RET.
    __math_exit is clean in this tree; imports deferred to call time.
    """
    if matherr_flag == 0:
        if via_call:
            from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (export index name __startOneArgErrorHandling)
            return FUN_00472C47(operation_code, message_addr)
        from pansym.native.crt_math_exit import __math_exit  # native 0x472b4b (export index name __math_exit)
        return __math_exit(operation_code, message_addr)
    return None


def _error_tail_0x46f3ad(uVar1: int) -> int:
    """Shared error tail at 0x46f3ad (UNRESOLVED: block not in asm listing).

    Pseudocode: if (matherr_flag == 0) uVar1 = __startOneArgErrorHandling();
    return uVar1.  EDX/ECX setup of the native tail is UNRESOLVED.
    """
    if matherr_flag == 0:
        # __startOneArgErrorHandling() rendering — helper identity/args
        # UNRESOLVED (tail block absent from exported asm listing).
        return uVar1
    return uVar1


def crt_log(in_zf: bool, in_eax: int, param_1: int, param_2: int,
            st0: float = 0.0) -> int:
    """Mirror of 0x46f31d..0x46f3cb (log wrapper with matherr dispatch).

    in_zf: caller's ZF; in_eax: caller's EAX; param_1: dword [ESP+0x8];
    param_2: dword [ESP+0xc]; st0: x87 ST0 at entry (binary64 model of
    the 80-bit value).  Returns uint per the pseudocode.
    """
    in_eax &= U32
    param_1 &= U32
    param_2 &= U32

    # 0x46f31d-0x46f31f: PUSH EDX ; FSTCW word ptr [ESP]
    saved_cw = _X87_CW_CONSTANT & 0xFFFF    # word at [ESP]; runtime CW
    # UNRESOLVED: actual runtime control word; the 0x27f compare below
    # decides whether FLDCW [0x47d4d8] executes.

    if in_zf:
        # 0x46f367-0x46f36c: TEST EAX,0xfffff ; JNZ 0x46f38b
        if (in_eax & 0xFFFFF) == 0 and param_1 == 0:
            # 0x46f373-0x46f378: AND EAX,0x80000000 ; JZ -> LAB_0046f34a
            if (in_eax & 0x80000000) == 0:
                # +inf: success path; param_2 := 0 (pseudocode)
                param_2 = 0
                # LAB_0046f34a (inline compute tail): CMP [0x607780],0 ;
                #   JNZ 0x472b3e ; LEA ECX,[0x48a790] ; MOV EDX,0x1a ;
                #   JMP 0x472b4b
                _math_tail(_LOG_ERROR_CODE, _LOG_ERROR_STRING,
                           via_call=False)
                return param_2
            # -inf: 0x46f37c-0x46f384: FSTP ST0 ; FLD extended [0x48abf0] ;
            #       MOV EAX,0x1 ; JMP 0x46f3ad
            uVar1 = 1
            return _error_tail_0x46f3ad(uVar1)
        # 0x46f38b-0x46f390: CALL 0x472acc ; JMP 0x46f3ad
        from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
        uVar1 = FUN_00472acc()
        return _error_tail_0x46f3ad(uVar1)

    # ---- ZF clear: compute ----
    # 0x46f323-0x46f32d: MOV EAX,[ESP+0xc] ; CMP word [ESP],0x27f ;
    #                    JZ 0x46f336 ; FLDCW [0x47d4d8]
    eax = param_2
    if saved_cw != 0x27F:
        pass                                # FLDCW: no Python-visible effect
    # 0x46f333-0x46f33a: TEST EAX,0x7ff00000 ; JZ 0x46f392
    if (eax & 0x7FF00000) == 0:
        # 0x46f392 block: exponent field zero (zero / denormal input)
        # 0x46f392-0x46f397: TEST EAX,0xfffff ; JNZ 0x46f344
        # 0x46f399-0x46f39e: CMP [ESP+0x8],0 ; JNZ 0x46f344
        if (eax & 0xFFFFF) == 0 and param_1 == 0:
            # pure zero input:
            # 0x46f3a0-0x46f3a9: FSTP ST0 ; FLD extended [0x48ac2a] ;
            #                  MOV EAX,0x2
            uVar1 = 2
            # 0x46f3aa-0x46f3c6: CMP [0x607780],0 ; JNZ 0x472b3e ;
            #                  LEA ECX,[0x48a790] ; MOV EDX,0x1a ;
            #                  CALL 0x472c47 ; POP EDX ; RET
            _math_tail(_LOG_ERROR_CODE, _LOG_ERROR_STRING, via_call=True)
            return uVar1
        # 0x46f344: denormal path
        # 0x46f344-0x46f346: CALL 0x472acc ; JMP 0x46f3ad
        from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
        uVar1 = FUN_00472acc()
        return _error_tail_0x46f3ad(uVar1)
    # 0x46f340-0x46f345: TEST EAX,0x80000000 ; JNZ 0x46f37c
    if (eax & 0x80000000) != 0:
        # negative input: error path, uVar1 = 1
        # (0x46f37c label shared with the in_zf -inf tail above)
        uVar1 = 1
        return _error_tail_0x46f3ad(uVar1)
    # 0x46f347-0x46f34a: FLDLN2 ; FXCH ; FYL2X
    st0 = _log2(st0)                        # binary64 model of 80-bit op;
                                            # pseudocode: log2(in_ST0)
    # LAB_0046f34a: CMP [0x607780],0 ; JNZ 0x472b3e ; LEA ECX,[0x48a790] ;
    #               MOV EDX,0x1a ; JMP 0x472b4b
    _math_tail(_LOG_ERROR_CODE, _LOG_ERROR_STRING, via_call=False)
    return param_2
