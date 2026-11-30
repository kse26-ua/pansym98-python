"""crt_math_exit (__math_exit) — CRT matherr dispatcher tail for the one-argument
transcendentals (Pansym98.exe @ 0x472b4b, Ghidra "Library Function -
Single Match: __math_exit", Visual Studio CRT).

Native range: 0x472b4b .. 0x472b75 (exclusive end) — 42 addresses,
7 basic blocks (Ghidra 12.2).
Native signature: undefined __math_exit() [unknown]; Ghidra body type
void (reached by JMP tail-call from the wrappers).
Frame: operates on the CALLER's stack: reads the flags image word at
[ESP] (the caller's pushed AX) and pops the return slot with POP EDX.
Globals touched: none.
Calls: 0x472c47 (__startOneArgErrorHandling).
Callers: 0x46f31d, 0x46eded, 0x46ef5d, 0x46f0fd, 0x46f3ed, 0x46ed3d,
0x46ee9d, 0x46f1cd, 0x46f02d (by JMP, and by CALL with return-site
flags in AX).

Literal behaviour:
  AX = word [ESP]          ; the pushed return-site flags image
  CMP AX,0x27f ; JZ restore
  AND AX,0x20  ; JZ restore   (return-site bit 0x20 clear -> no error)
  FSTSW AX ; AND AX,0x20 ; JZ plain_ret   (FPU status PE bit clear -> done)
  MOV EAX,0x8 ; CALL 0x472c47 ; POP EDX ; RET
  restore: FLDCW word [ESP] ; POP EDX ; RET
  plain_ret: POP EDX ; RET
  — dispatches to __startOneArgErrorHandling with EAX = 8 (the
  _TLOSS/_OVERFLOW-range matherr type in this CRT) only when both the
  return-site flags word (bit 0x20) and the live FPU status word (bit
  0x20, the precision/underflow-summary flag here) say an error
  occurred; otherwise restores or keeps the control word and returns.

Translation notes:
- The pseudocode's `(unaff_retaddr == 0x27f) || ((unaff_retaddr & 0x20)
  == 0) || ((in_FPUStatusWord & 0x20) == 0)` early-return is the same
  predicate inverted; the assembly block structure is followed
  literally (0x27f -> FLDCW restore; 0x20-clear -> FLDCW restore;
  FPU-status 0x20-clear -> plain RET; else error dispatch).
- [ESP] is the caller's pushed word (FSTCW/SAHF-style flags image at
  the call site), modelled by `retaddr`; FLDCW is a no-op per slice
  convention.
- The deferred caller models invoke `__math_exit(edx, ecx)` /
  `FUN_00472B4B(edx, ecx)` positionally; both names are exported.


Moved from the flat ``port_sync/__math_exit.py`` to
``pansym/native/crt_math_exit.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__math_exit.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32: int = 0xFFFFFFFF


def __math_exit(edx: int = 0, ecx: int = 0, retaddr: int = 0x27F,
                fpu_status: int = 0) -> object:
    """Mirror of 0x472b4b..0x472b74.

    edx/ecx:    native EDX/ECX at the tail-call (carried through to
                __startOneArgErrorHandling; the body itself only forwards
                them).
    retaddr:    native word at [ESP] (the pushed flags image; defaults
                to 0x27f = "default control word, no error").
    fpu_status: native FPU status word (FSTSW AX result) on the paths
                that reach it.
    Returns: None (the restore/plain paths) or the error-path tail-call
             result of __startOneArgErrorHandling.
    """
    edx &= U32
    ecx &= U32
    # 0x472b4b-0x472b4e: MOV AX,word ptr [ESP]
    ax = retaddr & 0xFFFF
    # 0x472b50-0x472b55: CMP AX,0x27f ; JZ 0x472b73
    if ax == 0x27F:
        # 0x472b73-0x472b74: FLDCW word ptr [ESP]  (no Python effect)
        # 0x472b78: POP EDX ; RET
        return None
    # 0x472b57-0x472b5c: AND AX,0x20 ; JZ 0x472b73
    if (ax & 0x20) == 0:
        # FLDCW word ptr [ESP] ; POP EDX ; RET
        return None
    # 0x472b5e-0x472b5f: FSTSW AX
    ax = fpu_status & 0xFFFF
    # 0x472b61-0x472b66: AND AX,0x20 ; JZ 0x472b70
    if (ax & 0x20) == 0:
        # 0x472b70: POP EDX ; RET   (plain return, no FLDCW)
        return None
    # 0x472b68-0x472b6d: MOV EAX,0x8 ; CALL 0x472c47
    from pansym.native.crt_start_one_arg_error_handling import FUN_00472C47  # native 0x472c47
    return FUN_00472C47(edx=edx, ecx=ecx, eax=8)
    # 0x472b72: POP EDX ; RET  (absorbed by the Python return above)


# Canonical-address alias: deferred caller models that fetch
# `FUN_00472B4B` from this module get the same native body.
FUN_00472B4B = __math_exit
