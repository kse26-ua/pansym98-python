"""crt_sleep — readable translation of Pansym98.exe code at 0x46e57c
(Sleep wrapper: a zero delay is bumped to 1 ms before the kernel32 call).

Native address range: 0x46e57c .. 0x46e58f (exclusive end), 19 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046e57c(DWORD param_1)   [cdecl, plain RET]
Callers:          0x447a40 (other slice)
Callees:          IAT Sleep (0x47a00c)

Globals touched:   none

Semantics:
- 0x46e57e-0x46e584: TEST EAX,EAX; JNZ 0x46e587 — a zero replacement is
  `PUSH 0x1; POP EAX` (param_1 = 1), then PUSH EAX; CALL [0x47a00c]
  (kernel32 Sleep).  Nonzero delays are passed through unchanged.

Translation notes:
- Sleep is a kernel32 IAT call; modelled as a stub recording the argument
  (_KERNEL32_RESULT convention), no native semantics.


Moved from the flat ``port_sync/FUN_0046e57c.py`` to
``pansym/native/crt_sleep.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e57c.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

U32 = 0xFFFFFFFF

_KERNEL32_RESULT = {
    "Sleep": None,
}


def Sleep(dwMilliseconds: int) -> None:
    """IAT stub for Sleep (kernel32).  Native semantics live in
    kernel32.dll; the stub records the argument only."""
    _KERNEL32_RESULT["Sleep"] = dwMilliseconds & U32
    return None


def crt_sleep(param_1: int) -> None:
    """Mirror of 0x46e57c..0x46e58e.

    param_1: delay in milliseconds (0 is bumped to 1, as in the asm).
    """
    # 0x46e57c-0x46e584: MOV EAX,[ESP+0x4]; TEST EAX,EAX; JNZ 0x46e587
    if param_1 == 0:
        # 0x46e586 area: PUSH 0x1; POP EAX
        param_1 = 1

    # 0x46e587-0x46e58d: PUSH EAX; CALL dword ptr [0x0047a00c]; RET
    Sleep(param_1)

    # 0x46e58e: RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e57c import FUN_0046e57c').
FUN_0046e57c = crt_sleep
