"""x87_control_word_update — readable translation of Pansym98.exe code at
0x46e5f3 (read-modify-write of the x87 control word; MSVCRT _control87
shape: new bits merged into the saved control word under a mask).

Native address range: 0x46e5f3 .. 0x46e628 (exclusive end), 53 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  uint FUN_0046e5f3(uint param_1, uint param_2)
Callers:          0x46e628
Callees:          x87_ctrl_bits_to_hw (0x46e63e), x87_hw_bits_to_ctrl (0x46e6d0)

What it does (literal):
  FSTCW saves the x87 control word; the saved value is translated to the
  HW-bit representation (0x46e63e), merged with the caller's new bits under
  the caller's mask as (old & ~mask) | (new & mask), the merged value is
  translated back (0x46e6d0) and reloaded into the FPU via FLDCW; the
  merged HW representation (ESI) is returned.

Translation notes:
- ASM sequence: FSTCW [EBP-4] (store x87 control word), then
  FUN_0046e63e(saved_cw) -> EAX, combine as (EAX & ~param_2) | (param_1 &
  param_2) in ESI, FUN_0046e6d0(ESI) -> EAX stored back to [EBP-4]?-ish
  slot, then FLDCW from that slot and return ESI.  Ghidra's pseudocode
  renders the helpers as zero-arg; the ASM shows one dword argument each
  (the saved/updated control word).
- Mask width: uint == 32-bit; & and | below are mod 2**32 by Python int
  semantics as long as operands are masked, which the helper boundaries
  guarantee (UNRESOLVED: exact masking behaviour inside FUN_0046e63e /
  FUN_0046e6d0 is theirs to define).
- UNRESOLVED: runtime value of the x87 control word is modelled as 0.


Moved from the flat ``port_sync/FUN_0046e5f3.py`` to
``pansym/native/x87_control_word_update.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e5f3.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.x87_ctrl_bits_to_hw import x87_ctrl_bits_to_hw   # native 0x46e63e
from pansym.native.x87_hw_bits_to_ctrl import x87_hw_bits_to_ctrl  # native 0x46e6d0

U32 = 0xFFFFFFFF


def x87_control_word_update(new_bits: int, mask: int) -> int:
    """Mirror of 0x46e5f3..0x46e628 (read-modify-write x87 control word).

    Returns the new control word (EAX == ESI at RET per ASM 0x46e627).
    """
    new_bits &= U32
    mask &= U32
    # 0x46e5f3-0x46e5f6: PUSH EBP ; MOV EBP,ESP ; PUSH ECX ; PUSH ESI
    # 0x46e5f9-0x46e5fb: FSTCW word ptr [EBP + -0x4]
    # UNRESOLVED: runtime value of the x87 control word is modelled as 0.
    saved_cw = 0                           # word at [EBP-4]
    # 0x46e5fc-0x46e601: PUSH dword ptr [EBP + -0x4] ; CALL 0x0046e63e
    old_hw = x87_ctrl_bits_to_hw(saved_cw)
    old_hw &= U32
    # 0x46e606-0x46e615: MOV ESI,EAX ; MOV EAX,[EBP+0xc] ; NOT EAX ;
    #                    AND ESI,EAX ; MOV EAX,[EBP+0x8] ;
    #                    AND EAX,[EBP+0xc] ; OR ESI,EAX
    new_hw = (old_hw & (~mask & U32)) | (new_bits & mask)
    new_hw &= U32
    # 0x46e616-0x46e61b: PUSH ESI ; CALL 0x0046e6d0
    reload_cw = x87_hw_bits_to_ctrl(new_hw)
    # 0x46e61e-0x46e61e: MOV dword ptr [EBP + 0xc],EAX  (callee result stored
    #                    into the mask stack slot; pseudocode elides this)
    _discarded = reload_cw & U32
    # 0x46e622-0x46e623: FLDCW word ptr [EBP + 0xc]
    # (reloads x87 control word from the stored callee result; no
    # Python-visible effect)
    # 0x46e624-0x46e627: MOV EAX,ESI ; POP ESI ; LEAVE ; RET
    return new_hw


# Backward-compat alias for importers using the raw module/name
# ('from FUN_0046e5f3 import FUN_0046e5f3').
FUN_0046e5f3 = x87_control_word_update
