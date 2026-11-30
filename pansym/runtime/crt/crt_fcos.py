"""crt_fcos — FCOS wrapper at 0x46ed3d (Pansym98.exe).

Native address range: 0x46ed3d .. 0x46edce (exclusive end), 145 addresses,
17 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046ed3d()  [unknown]; Ghidra's recovered
                  body signature: ushort FUN_0046ed3d(int param_1)
Callers:          fcos_entry_thunk (0x46ed20)
Callees:          FUN_00472B4B (0x472b4b), FUN_00472acc (0x472acc),
                  FUN_00472C47 (0x472c47)   [all pending: artifact-missing,
                  later in this slice]

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0047d4d8 (x87 control word constant loaded by FLDCW)
  0x0047d4da (80-bit extended constant 2*pi, FPREM1 modulus)
  0x0048abf0 (80-bit extended constant 1.0)

Translation notes (facts preserved from the literal translation):
- Entry flags: the first asm instruction `JZ 0x46ed94` consumes ZF left by
  the caller (fcos_entry_thunk chain: FSTSW AX / SAHF after FST).
  Modelled as the explicit parameter `in_zf`; `in_eax` models EAX at
  entry (the caller's FUN_00472b28 result, TESTed as `TEST EAX,0xfffff`).
- `param_1` models the dword at [ESP+0x8] (the high half of the spilled
  double pushed by the caller, CMP dword ptr [ESP + 0x8],0x0).
- x87 register state is modelled explicitly: st0 in, status word out.
  Python floats are binary64; the binary computes in 80-bit float10 —
  UNRESOLVED rounding differences are inherent to the model (noted at
  each float op).
- The pseudocode reduction loop `x - ROUND(x / 2pi) * 2pi` is Ghidra's
  rendering of the asm FPREM1 loop (0x46ed77-0x46ed83: FLD 2pi ;
  FXCH ; FPREM1 ; FSTSW/SAHF ; JP loop-while-C2).  The pseudocode formula
  is kept literally; the loop condition `(status_word & 0x400)`
  tests the x87 C2 flag (bit 0x400) set by FSTSW after each FPREM1.
  ROUND is the pseudocode's built-in placeholder, bound to Python's
  round so the literal formula is executable.
- After the loop: FSTP ST1 ; FCOS (0x46ed88-0x46ed89) recomputes FCOS of
  the reduced value — modelled as fcos(x) per pseudocode line 39.
- Error tails: 0x46ed5a/0x46edaf compare the matherr flag and either
  jump to 0x472b3e (inside FUN_00472b28's body region — UNRESOLVED tail,
  modelled as falling through to the helper call) or set EDX=0x12 /
  ECX=0x48a6d0 and JMP FUN_00472B4B / CALL FUN_00472C47 respectively.
  The pseudocode renders both as __math_exit/__startOneArgErrorHandling;
  the Python below keeps the helper boundary explicit.
- FLDCW [0x47d4d8] (0x46ed4a) is skipped when the saved CW is already
  0x27f (CMP word [ESP],0x27f ; JZ 0x46ed52); it has no Python-visible
  effect but the branch is preserved.


Moved from the flat ``port_sync/FUN_0046ed3d.py`` to
``pansym/runtime/crt/crt_fcos.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046ed3d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from math import cos as _fcos

U32 = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag = 0            # @ 0x607780, matherr-enable flag
_X87_CW_CONSTANT = 0x027F   # @ 0x47d4d8, x87 CW constant (FLDCW source)
_X87_TWO_PI = None          # @ 0x47d4da, 80-bit 2*pi (UNRESOLVED bytes)
_X87_ONE = 1.0              # @ 0x48abf0, 80-bit 1.0

# Pseudocode built-in placeholder used by the FPREM1 rendering below.
ROUND = round

_COS_ERROR_CODE = 0x12      # EDX for the FCOS matherr tails
_COS_ERROR_STRING = 0x48A6D0  # ECX for the FCOS matherr tails


def _fstsw_c2() -> int:
    """UNRESOLVED: x87 FSTSW AX status word after FCOS/FPREM1.

    The real value depends on 80-bit runtime state; modelled as 0 (C2
    clear -> reduction loop body runs at most the FPREM1 semantics the
    pseudocode expresses).  Harnesses may monkeypatch to exercise the
    C2-loop.
    """
    return 0


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Error-exit tails (EDX/ECX set up with the operation's code/string).

    ASM (both branches): CMP [0x607780],0 ; JNZ 0x472b3e (mid-function
    tail of FUN_00472b28's region — modelled as no-op fallthrough) ;
    MOV EDX,imm ; LEA ECX,[str].  Then either:
      via_call=False (0x46ed5a): JMP 0x472b4b -> FUN_00472B4B(edx, ecx)
      via_call=True  (0x46edaf): CALL 0x472c47 -> FUN_00472C47(edx, ecx)
    Helpers are artifact-missing (later in this slice); imports deferred.
    The pseudocode renders both as __math_exit/__startOneArgErrorHandling.
    """
    if matherr_flag == 0:
        if via_call:
            from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47 (export index name __startOneArgErrorHandling)
            return FUN_00472C47(operation_code, message_addr)
        from pansym.native.crt_math_exit import FUN_00472B4B  # native 0x472b4b (export index name __math_exit)
        return FUN_00472B4B(operation_code, message_addr)
    return None


def crt_fcos(in_zf: bool, in_eax: int, param_1: int, st0: float = 0.0) -> int:
    """Mirror of 0x46ed3d..0x46edce (FCOS wrapper with FPREM1 reduction
    and CRT matherr dispatch).

    in_zf: caller's ZF; in_eax: caller's EAX; param_1: dword [ESP+0x8];
    st0: x87 ST0 at entry (binary64 model of the 80-bit value).
    Returns the x87 status word (AX) per the pseudocode.
    """
    in_eax &= U32
    param_1 &= U32

    # 0x46ed3d-0x46ed3e: PUSH EDX ; FSTCW word ptr [ESP]
    saved_cw = _X87_CW_CONSTANT & 0xFFFF    # word at [ESP]; runtime CW
    # UNRESOLVED: actual runtime control word; the 0x27f compare below
    # decides whether FLDCW [0x47d4d8] executes.

    if in_zf:
        # 0x46ed94-0x46ed97: TEST EAX,0xfffff ; JNZ 0x46ed8d
        if ((in_eax & 0xFFFFF) == 0) and (param_1 == 0):
            # 0x46ed97-0x46eda0: FSTP ST0 ; FLD extended [0x48abf0] ;
            #                    MOV EAX,0x1
            status_word = 1                 # EAX=1 models status word 1
        else:
            # 0x46ed8d-0x46ed8f: CALL 0x472acc ; JMP 0x46edaf
            from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
            status_word = FUN_00472acc()
        # 0x46edaf-0x46edba: CMP [0x607780],0 ; JNZ 0x472b3e ;
        #                    MOV EDX,0x12 ; LEA ECX,[0x48a6d0] ;
        #                    CALL 0x472c47 ; POP EDX ; RET
        _math_tail(_COS_ERROR_CODE, _COS_ERROR_STRING, via_call=True)
        return status_word

    # ---- ZF clear: compute FCOS ----
    # 0x46ed43-0x46ed4a: CMP word [ESP],0x27f ; JZ 0x46ed52 ;
    #                    FLDCW [0x47d4d8]
    if saved_cw != 0x27F:
        pass                                # FLDCW: no Python-visible effect
    # 0x46ed4d-0x46ed52: FCOS ; FSTSW AX ; SAHF ; JP 0x46ed77
    x = _fcos(st0)                          # binary64 model of 80-bit FCOS
    status_word = _fstsw_c2()
    if (status_word & 0x400) != 0:
        # 0x46ed77-0x46ed83: FLD extended [0x47d4da] ; FXCH ; FPREM1 ;
        #                    FSTSW AX ; SAHF ; JP 0x46ed77 (while C2)
        while (status_word & 0x400) != 0:
            # pseudocode rendering of FPREM1(x, 2pi):
            x = x - ROUND(x / _X87_TWO_PI) * _X87_TWO_PI
            status_word = _fstsw_c2()
        # 0x46ed88-0x46ed89: FSTP ST1 ; FCOS
        x = _fcos(x)
    # 0x46ed5a-0x46ed65: CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0x12 ;
    #                    LEA ECX,[0x48a6d0] ; JMP 0x472b4b
    _math_tail(_COS_ERROR_CODE, _COS_ERROR_STRING, via_call=False)
    return status_word
