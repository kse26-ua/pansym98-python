"""crt_fsin — FSIN wrapper at 0x46eded (Pansym98.exe).

Native address range: 0x46eded .. 0x46ee7e (exclusive end), 145 addresses,
17 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046eded(void)  [unknown]; Ghidra's
                  recovered body signature: ushort FUN_0046eded(int param_1)
Callers:          fsin_entry_thunk (0x46edd0)
Callees:          FUN_00472B4B (0x472b4b), FUN_00472acc (0x472acc),
                  FUN_00472C47 (0x472c47)   [all pending: artifact-missing,
                  later in this slice]

Globals touched:
  0x00607780 (dword, read; matherr-enable flag)
  0x0047d4d8 (x87 control word constant loaded by FLDCW)
  0x0047d4da (80-bit extended constant 2*pi, FPREM1 modulus)
  0x0048abf0 (80-bit extended negative quiet NaN — REA-verified this batch:
              bytes 00000000000000c0ffff; earlier literal batches mislabelled
              this address "1.0"; the corrected value is used below)

Translation notes (facts preserved from the literal translation):
- Structurally the FSIN twin of crt_fcos (0x46ed3d): same control flow,
  EDX=0x1e / string 0x48a6e0 in the matherr tails instead of 0x12 /
  0x48a6d0, FSIN instead of FCOS.  See crt_fcos's module docstring for the
  full register/flag-modelling conventions; they apply verbatim.
- Entry `JZ 0x46ee44` consumes the caller's ZF; `in_eax`/`param_1` model
  EAX and dword [ESP+0x8] (TEST EAX,0xfffff / CMP [ESP+0x8],0 at
  0x46ee44-0x46ee52).
- The reduction loop is the FPREM1 sequence at 0x46ee27-0x46ee2f; the
  pseudocode formula `x - ROUND(x / 2pi) * 2pi` is kept literally with the
  C2 (0x400) loop condition from FSTSW/SAHF/JP.
- ROUND is the pseudocode's name (built-in placeholder); FPREM1 semantics
  per asm are noted at the loop.
- x87 register state is modelled explicitly: st0 in, status word out.
  Python floats are binary64; the binary computes in 80-bit float10 —
  UNRESOLVED rounding differences are inherent to the model (noted at
  each float op).


Moved from the flat ``port_sync/FUN_0046eded.py`` to
``pansym/runtime/crt/crt_fsin.py`` (deep-refactor step 18,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046eded.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from math import sin as _fsin

U32 = 0xFFFFFFFF

# Globals at their native addresses (runtime state UNRESOLVED, modelled 0).
matherr_flag = 0            # @ 0x607780, matherr-enable flag
_X87_CW_CONSTANT = 0x027F   # @ 0x47d4d8, x87 CW constant (FLDCW source)
_X87_TWO_PI = None          # @ 0x47d4da, 80-bit 2*pi (UNRESOLVED bytes)
# @ 0x48abf0, 80-bit negative quiet NaN (bytes 00000000000000c0ffff,
# REA-verified this batch; earlier batches mislabelled this address 1.0).
# CPython float negation flips the sign bit, giving the negative NaN.
_X87_NEG_QNAN = -float('nan')

# Pseudocode built-in placeholder used by the FPREM1 rendering below.
ROUND = round

_SIN_ERROR_CODE = 0x1E      # EDX for the FSIN matherr tails
_SIN_ERROR_STRING = 0x48A6E0  # ECX for the FSIN matherr tails


def _fstsw_c2() -> int:
    """UNRESOLVED: x87 FSTSW AX status word after FSIN/FPREM1.

    Modelled as 0 (C2 clear); harnesses may monkeypatch to exercise the
    reduction loop.
    """
    return 0


def _math_tail(operation_code: int, message_addr: int, via_call: bool):
    """Error-exit tails (EDX/ECX set up with the operation's code/string).

    ASM (both branches): CMP [0x607780],0 ; JNZ 0x472b3e (mid-function
    tail of FUN_00472b28's region — modelled as no-op fallthrough) ;
    MOV EDX,imm ; LEA ECX,[str].  Then either:
      via_call=False (0x46ee0a): JMP 0x472b4b -> FUN_00472B4B(edx, ecx)
      via_call=True  (0x46ee5f): CALL 0x472c47 -> FUN_00472C47(edx, ecx)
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


def crt_fsin(in_zf: bool, in_eax: int, param_1: int, st0: float = 0.0) -> int:
    """Mirror of 0x46eded..0x46ee7e (FSIN wrapper with FPREM1 reduction
    and CRT matherr dispatch).

    in_zf: caller's ZF; in_eax: caller's EAX; param_1: dword [ESP+0x8];
    st0: x87 ST0 at entry (binary64 model of the 80-bit value).
    Returns the x87 status word (AX) per the pseudocode.
    """
    in_eax &= U32
    param_1 &= U32

    # 0x46eded-0x46edee: PUSH EDX ; FSTCW word ptr [ESP]
    saved_cw = _X87_CW_CONSTANT & 0xFFFF    # word at [ESP]; runtime CW
    # UNRESOLVED: actual runtime control word; the 0x27f compare below
    # decides whether FLDCW [0x47d4d8] executes.

    if in_zf:
        # 0x46ee44-0x46ee47: TEST EAX,0xfffff ; JNZ 0x46ee3d
        if ((in_eax & 0xFFFFF) == 0) and (param_1 == 0):
            # 0x46ee47-0x46ee50: FSTP ST0 ; FLD extended [0x48abf0] ;
            #                    MOV EAX,0x1
            status_word = 1                 # EAX=1 models status word 1
        else:
            # 0x46ee3d-0x46ee3f: CALL 0x472acc ; JMP 0x46ee5f
            from pansym.native.fp_hi_dword_classify_adjust import FUN_00472acc  # native 0x472acc (pending)
            status_word = FUN_00472acc()
        # 0x46ee5f-0x46ee6a: CMP [0x607780],0 ; JNZ 0x472b3e ;
        #                    MOV EDX,0x1e ; LEA ECX,[0x48a6e0] ;
        #                    CALL 0x472c47 ; RET
        _math_tail(_SIN_ERROR_CODE, _SIN_ERROR_STRING, via_call=True)
        return status_word

    # ---- ZF clear: compute FSIN ----
    # 0x46edf3-0x46edfa: CMP word [ESP],0x27f ; JZ 0x46ee02 ;
    #                    FLDCW [0x47d4d8]
    if saved_cw != 0x27F:
        pass                                # FLDCW: no Python-visible effect
    # 0x46eefd-0x46ee02: FSIN ; FSTSW AX ; SAHF ; JP 0x46ee27
    x = _fsin(st0)                          # binary64 model of 80-bit FSIN
    status_word = _fstsw_c2()
    if (status_word & 0x400) != 0:
        # 0x46ee27-0x46ee2f: FLD extended [0x47d4da] ; FXCH ; FPREM1 ;
        #                    FSTSW AX ; SAHF ; JP 0x46ee27 (while C2)
        while (status_word & 0x400) != 0:
            # pseudocode rendering of FPREM1(x, 2pi):
            x = x - ROUND(x / _X87_TWO_PI) * _X87_TWO_PI
            status_word = _fstsw_c2()
        # 0x46ee38-0x46ee39: FSTP ST1 ; FSIN
        x = _fsin(x)
    # 0x46ee0a-0x46ee15: CMP [0x607780],0 ; JNZ 0x472b3e ; MOV EDX,0x1e ;
    #                    LEA ECX,[0x48a6e0] ; JMP 0x472b4b
    _math_tail(_SIN_ERROR_CODE, _SIN_ERROR_STRING, via_call=False)
    return status_word
