"""x87_control_word_update_masked — readable translation of Pansym98.exe
code at 0x46e628 (mask-sanitising forwarder to x87_control_word_update).

Native address range: 0x46e628 .. 0x46e63e (exclusive end), 22 addresses,
2 basic blocks (Ghidra 12.2).
Native signature:  undefined FUN_0046e628(undefined4 param_1, uint param_2)
Callers:          0x00447ba0, crt_fixed_range_init_thunk (0x471ac6)
Callees:          x87_control_word_update (0x46e5f3)

What it does (literal):
  Clears bit 0x80000 of the caller's mask (the MSVCRT _EM_DENORMAL-style
  bit this CRT build refuses to let callers control), then forwards
  (new_bits, sanitised_mask) to x87_control_word_update.

Translation notes:
- ASM 0x46e62e: PUSH dword ptr [ESP+0x8] re-reads param_1 after the mask
  push shifted the stack; Ghidra renders it as FUN_0046e5f3(param_1, ...).
- Mask constant 0xfff7ffff clears bit 0x80000 of param_2 before forwarding.


Moved from the flat ``port_sync/FUN_0046e628.py`` to
``pansym/native/x87_control_word_update_masked.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e628.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.x87_control_word_update import x87_control_word_update  # native 0x46e5f3


def x87_control_word_update_masked(new_bits: int, mask: int) -> None:
    """Mirror of 0x46e628..0x46e63e (forward masked call to 0x46e5f3)."""
    # 0x46e628-0x46e62a: MOV EAX,dword ptr [ESP + 0x8]  (param_2)
    # 0x46e62d-0x46e62f: AND EAX,0xfff7ffff
    sanitised_mask = mask & 0xFFF7FFFF
    # 0x46e632-0x46e637: PUSH EAX ; PUSH dword ptr [ESP + 0x8] ; CALL 0x46e5f3
    x87_control_word_update(new_bits, sanitised_mask)
    # 0x46e63a-0x46e63e: POP ECX ; POP ECX ; RET
    return


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e628 import FUN_0046e628').
FUN_0046e628 = x87_control_word_update_masked
