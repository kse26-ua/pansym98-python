"""crt_ftan — FPTAN tan wrapper with FPREM1 argument reduction at 0x46f3ed
(Pansym98.exe).

Native address range: 0x46f3ed .. 0x46f482 (exclusive end), 149 addresses,
18 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046f3ed()  [unknown]; Ghidra's recovered
                  body signature: ushort FUN_0046f3ed(int param_1)
Callers:          tan_entry_thunk (0x46f3d0)
Callees:          __math_exit (0x472b4b), FUN_00472acc (0x472acc, pending),
                  __startOneArgErrorHandling (0x472c47)
                  [0x472acc pending: artifact-missing, later in this slice]

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0047d4d8 (x87 control word constant loaded by FLDCW)
  0x0047d4da (80-bit extended constant, FLD + FPREM1 divisor in the
              argument-reduction loop; UNRESOLVED bytes)
  0x0048abf0 (80-bit extended negative quiet NaN, bytes
              00000000000000c0ffff — REA-verified; NOT 1.0; the raw
              translation of this module still carried the old 1.0 label,
              corrected here per batch-2 REA evidence)
  0x48a7a0   (dword pointer, LEA into ECX for error dispatch)

Translation notes (facts preserved from the literal translation):
- Entry flags: the first asm instruction `JZ 0x46f448` consumes ZF left by
  the caller chain (FSTSW AX / SAHF after FST).  Modelled as the explicit
  parameter `in_zf`; `in_eax` models EAX at entry (used only on the in_zf
  path).
- `param_1` models the dword at [ESP+0x8] (the low half of the spilled
  double pushed by the caller).
- Compute path: FPTAN ; FSTSW AX ; SAHF ; JP 0x46f429.  JP tests PF, which
  SAHF loads from FPU status word bit C2 (0x400): set when the argument
  is too large for FPTAN, triggering the FPREM1 reduction loop.
- Reduction loop (0x46f429): FLD ext [0x47d4da] ; FXCH ; FPREM1 ;
  FSTSW AX ; SAHF ; JP 0x46f431 (loop while C2 set) ; FSTP ST1 ; FPTAN ;
  FSTP ST0 ; JMP 0x46f40c (success tail).  The pseudocode renders the
  FPREM1 as `fVar2 = fVar2 - ROUND(fVar2 / divisor) * divisor`
  kept literally (no formula substitution); the loop condition reads
  `in_FPUStatusWord & 0x400` (C2 bit).
- Return value: the function returns ushort per Ghidra; on the success
  path AX still holds the FPU status word from the last FSTSW AX
  (pseudocode: `return in_FPUStatusWord`).  Modelled with the explicit
  parameter `in_fpu_status_word`; its runtime value is UNRESOLVED.
- Tails: the in_zf pure-inf/nan block (0x46f44e region) is fully shown in
  the asm (FSTP ST0 ; FLD ext [0x48abf0] ; MOV EAX,0x1 ;
  CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0x20 ; LEA ECX,[0x48a7a0] ;
  CALL 0x472c47 ; POP EDX ; RET).  The shared error tail at 0x46f463
  (target of `JMP 0x46f463` from the FUN_00472acc paths) is NOT present
  in the exported asm listing excerpt; the pseudocode renders it as
  `if (matherr_flag == 0) uVar1 = __startOneArgErrorHandling();
  return uVar1` — UNRESOLVED: EDX/ECX of that tail are unknown, so it is
  modelled by _error_tail_0x46f463() which keeps the matherr gate
  explicit and defers the helper.
- Pseudocode note: the in_zf pure case sets `in_FPUStatusWord = 1`
  (asm: MOV EAX,0x1), matching the native return of 1.


Moved from the flat ``port_sync/FUN_0046f3ed.py`` to
``pansym/runtime/crt/crt_ftan.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f3ed.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32: int = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag: int = 0          # @ 0x607780, matherr-enable flag
_X87_CW_CONSTANT: int = 0x027F  # @ 0x47d4d8, x87 CW constant (FLDCW source)
# @ 0x47d4da, 80-bit extended FPREM1 divisor (argument-reduction loop).
# UNRESOLVED bytes: for an FPTAN wrapper this is structurally 2*pi, but the
# bytes were not in the artifacts — left None, never invented.
_X87_REDUCTION_DIVISOR: float | None = None
# @ 0x48abf0, 80-bit negative quiet NaN (bytes 00000000000000c0ffff,
# REA-verified batch 2).  CPython float negation flips the sign bit, giving
# the negative NaN.
_X87_NEG_QNAN: float = -float('nan')

_TAN_ERROR_CODE: int = 0x20       # EDX for the tan matherr tails
_TAN_ERROR_STRING: int = 0x48A7A0  # ECX for the tan matherr tails


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Error-exit tails (EDX/ECX set up with the operation's code/string).

    ASM (success tail at 0x46f40c / in_zf pure block): CMP [0x607780],0 ;
    JNZ 0x472b3e (mid-function tail of FUN_00472b28's region — modelled as
    no-op fallthrough) ; MOV EDX,0x20 ; LEA ECX,[0x48a7a0] ; then either
    JMP 0x472b4b -> __math_exit(edx, ecx)  or
    CALL 0x472c47 -> __startOneArgErrorHandling(edx, ecx) ; POP EDX ; RET.
    __math_exit / __startOneArgErrorHandling are clean in this tree; the
    __startOneArgErrorHandling export is fetched by its canonical index
    name FUN_00472C47.
    """
    if matherr_flag == 0:
        if via_call:
            from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (export index name __startOneArgErrorHandling)
            return FUN_00472C47(operation_code, message_addr)
        from pansym.native.crt_math_exit import __math_exit  # native 0x472b4b (export index name __math_exit)
        return __math_exit(operation_code, message_addr)
    return None


def _error_tail_0x46f463(uVar1: int) -> int:
    """Shared error tail at 0x46f463 (UNRESOLVED: block not in asm listing).

    Pseudocode: if (matherr_flag == 0) uVar1 = __startOneArgErrorHandling();
    return uVar1.  EDX/ECX setup of the native tail is UNRESOLVED.
    """
    if matherr_flag == 0:
        # __startOneArgErrorHandling() rendering — helper identity/args
        # UNRESOLVED (tail block absent from exported asm listing).
        return uVar1
    return uVar1


def crt_ftan(in_zf: bool, in_eax: int, param_1: int,
             in_fpu_status_word: int = 0, st0: float = 0.0) -> int:
    """Mirror of 0x46f3ed..0x46f481 (tan wrapper with matherr dispatch).

    in_zf: caller's ZF; in_eax: caller's EAX; param_1: dword [ESP+0x8];
    in_fpu_status_word: value FSTSW AX would produce after the last x87
    op (C2 bit 0x400 drives the reduction loop); st0: x87 ST0 at entry
    (binary64 model of the 80-bit value).  Returns ushort per the
    pseudocode.
    """
    global matherr_flag
    in_eax &= U32
    param_1 &= U32

    # 0x46f3ed-0x46f3ef: PUSH EDX ; FSTCW word ptr [ESP]
    saved_cw = _X87_CW_CONSTANT & 0xFFFF    # word at [ESP]; runtime CW
    # UNRESOLVED: actual runtime control word.

    if in_zf:
        # 0x46f448-0x46f44d: TEST EAX,0xfffff ; JNZ 0x46f441
        if (in_eax & 0xFFFFF) == 0 and param_1 == 0:
            # pure +-inf/nan:
            # 0x46f455-0x46f45c: FSTP ST0 ; FLD extended [0x48abf0] ;
            #                   MOV EAX,0x1
            in_FPUStatusWord = 1
            # 0x46f45e-0x46f47a: CMP [0x607780],0 ; JNZ 0x472b3e ;
            #                   MOV EDX,0x20 ; LEA ECX,[0x48a7a0] ;
            #                   CALL 0x472c47 ; POP EDX ; RET
            _math_tail(_TAN_ERROR_CODE, _TAN_ERROR_STRING, via_call=True)
            return in_FPUStatusWord
        # 0x46f441-0x46f446: CALL 0x472acc ; JMP 0x46f463
        from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
        in_FPUStatusWord = FUN_00472acc()
        return _error_tail_0x46f463(in_FPUStatusWord)

    # ---- ZF clear: compute ----
    # 0x46f3f1-0x46f3fa: CMP word [ESP],0x27f ; JZ 0x46f402 ;
    #                    FLDCW [0x47d4d8]
    if saved_cw != 0x27F:
        pass                                # FLDCW: no Python-visible effect
    # 0x46f402-0x46f404: FPTAN
    # (pseudocode: fptan(in_ST0); fVar2 = (float10)1 — FPTAN pushes 1.0
    # as ST0 and tan(x) as ST1; kept literal)
    fVar2 = 1.0                             # FPTAN result pair: ST0=1.0
    # 0x46f405-0x46f407: FSTSW AX ; SAHF
    in_FPUStatusWord = in_fpu_status_word   # runtime status word UNRESOLVED
    # 0x46f408-0x46f40a: JP 0x46f429  (C2 set -> argument reduction)
    if (in_FPUStatusWord & 0x400) != 0:
        # 0x46f429-0x46f42c: FLD extended [0x47d4da] ; FXCH
        # 0x46f42e-0x46f430: FPREM1 — pseudocode rendering kept literally:
        fVar2 = fVar2 - round(fVar2 / _X87_REDUCTION_DIVISOR) \
            * _X87_REDUCTION_DIVISOR
        # 0x46f431-0x46f433: FSTSW AX ; SAHF ; JP 0x46f431 (loop while C2)
        while (in_FPUStatusWord & 0x400) != 0:
            fVar2 = fVar2 - round(fVar2 / _X87_REDUCTION_DIVISOR) \
                * _X87_REDUCTION_DIVISOR
        # 0x46f43c-0x46f43e: FSTP ST1 ; FPTAN
        # 0x46f43f-0x46f441: FSTP ST0 ; JMP 0x46f40c
        pass                                # FPTAN re-run; ST0/ST1 popped
    else:
        # 0x46f40c-0x46f40d: FSTP ST0 (pop FPTAN's 1.0)
        pass
    # 0x46f40e-0x46f41a: CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0x20 ;
    #                    LEA ECX,[0x48a7a0] ; JMP 0x472b4b
    _math_tail(_TAN_ERROR_CODE, _TAN_ERROR_STRING, via_call=False)
    return in_FPUStatusWord & 0xFFFF        # ushort return


# Legacy aliases added by the RUNNABLE stage (raw-name importers).
FUN_0046f3ed = crt_ftan  # legacy alias for raw importers
