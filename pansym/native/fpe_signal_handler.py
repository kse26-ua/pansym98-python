"""fpe_signal_handler (FUN_0045ceb0) — SIGFPE handler: reports the pending
math error (if any), resets the FPU (saving/restoring the control word),
and re-registers itself (Pansym98.exe).

Native address range: 0x45ceb0 .. 0x45ceec (exclusive end), 60 addresses,
5 basic blocks (Ghidra 12.2, body range 0x45ceb0-0x45ceec).
Native signature:  undefined FUN_0045ceb0(undefined4 param_1,
                   undefined4 param_2)   [cdecl, plain RET]
Frame:            PUSH EBP; MOV EBP,ESP; ... POP EBP; RET
Callers:          - (passed as a function pointer to FUN_0046e803 by
                  fpe_handler_install and by itself)
Callees:          FUN_0045cef0 (0x45cef0), FUN_0046e803 (0x46e803),
                  math_error_report (0x45ca10)

What it does (literal):
  FPE handler (registered via FUN_0046e803(8, FUN_0045ceb0); 8 = SIGFPE).
  iVar1 = FUN_0045cef0(); if iVar1 == 0 (i.e. DAT_00489c0c == 0):
    DAT_00489c10 = 1; DAT_00489bd0 = param_2; math_error_report()  (error report).
  Then: FNSTCW [EBP+0xc] (save current cw over param_2's slot), FNINIT,
  FLDCW [EBP+0xc] (restore the saved cw after the FPU reset), and
  re-register itself: FUN_0046e803(8, FUN_0045ceb0).

Translation notes:
- DISCREPANCY (assembly is authoritative): the pseudocode omits the
  FNSTCW/FNINIT/FLDCW sequence at 0x45cec7-0x45cece; this translation
  keeps it, modelled on the shared control-word cell exported by
  fpe_handler_install (the handler restores the pre-FNINIT control word).
- param_1 is unused (the native signal handler signature is
  (signo, code); param_1 = signo = 8).


Moved from the flat ``port_sync/FUN_0045ceb0.py`` to
``pansym/native/fpe_signal_handler.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045ceb0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.crt.math_operation_dispatch import _w32g
from pansym.native.math_op_code_pending import FUN_0045cef0  # native 0x45cef0 (pending this slice)
from pansym.native.math_error_report import math_error_report  # native 0x45ca10 (this slice)
from pansym.native.fpe_handler_install import _CONTROL_WORD  # shared x87 control-word cell
from pansym.native.crt_signal import FUN_0046e803 as FUN_0046e803  # native 0x46e803 (pending)


def fpe_signal_handler(param_1, param_2) -> None:
    """Mirror of 0x45ceb0..0x45ceeb.

    param_1: native undefined4 (unused; the signo slot of the handler).
    param_2: native undefined4 (FPE code; stored to DAT_00489bd0 when
             FUN_0045cef0() returns 0).
    Returns: None (void native function).
    """
    # 0x45ceb6: CALL 0x45cef0; TEST EAX,EAX; JNZ 0x45ced3
    iVar1 = FUN_0045cef0()
    if iVar1 == 0:
        # 0x45cebe-0x45cec5: EAX = param_2; [0x489c10] = 1;
        #                   [0x489bd0] = EAX; CALL 0x45ca10
        _w32g(0x489C10, 1)
        _w32g(0x489BD0, param_2 & 0xFFFFFFFF)
        math_error_report()
    # 0x45cec7-0x45cece: FNSTCW [EBP+0xc]; FNINIT; FLDCW [EBP+0xc]
    # (pseudocode omits this; assembly authoritative — save cw, reset FPU,
    # restore cw).
    saved_cw = _CONTROL_WORD[0]
    _CONTROL_WORD[0] = 0x037F  # FNINIT: control word back to power-on default
    _CONTROL_WORD[0] = saved_cw
    # 0x45cecf-0x45ced7: PUSH 0x45ceb0; PUSH 8; CALL 0x46e803; ADD ESP,8
    FUN_0046e803(8, fpe_signal_handler)
    return None


# Backward-compatible native alias.
FUN_0045ceb0 = fpe_signal_handler
