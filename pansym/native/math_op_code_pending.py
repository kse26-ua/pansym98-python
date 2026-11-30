"""math_op_code_pending (FUN_0045cef0) — pending math op-code flag test
(Pansym98.exe).

Native address range: 0x45cef0 .. 0x45cefe (exclusive end), 14 addresses,
1 basic block (Ghidra 12.2, body range 0x45cef0-0x45cefe).
Native signature:  bool FUN_0045cef0(void)  [cdecl, plain RET]
Frame:            none (leaf: MOV/XOR/TEST/SETNZ/RET)
Caller:           fpe_signal_handler (FUN_0045ceb0, 0x45ceb0)
Calls:            none (leaf)

What it does (literal):
  Returns math_op_code_slot (DAT_00489c0c, the shared dword op-code slot
  written by the 0x44c0xx WAIT-stub family) != 0  (MOV ECX,[0x489c0c];
  XOR EAX,EAX; TEST ECX,ECX; SETNZ AL).


Moved from the flat ``port_sync/FUN_0045cef0.py`` to
``pansym/native/math_op_code_pending.py`` (deep-refactor step 29f,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0045cef0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.runtime.crt.math_operation_dispatch import _r32g, _i32  # native 0x45c4d0 (math_operation_dispatch; shared global mem)


def math_op_code_pending() -> bool:
    """Mirror of 0x45cef0..0x45cefd.  Returns bool (native AL via SETNZ)."""
    # 0x45cef0-0x45cef5: ECX = [0x489c0c]; EAX = 0; TEST ECX,ECX; SETNZ AL
    return _i32(_r32g(0x489C0C)) != 0


# Backward-compatible native alias.
FUN_0045cef0 = math_op_code_pending
