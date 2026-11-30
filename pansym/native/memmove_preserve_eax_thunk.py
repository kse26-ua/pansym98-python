"""memmove_preserve_eax_thunk (FUN_0044a5cc) — readable translation of
Pansym98.exe code at 0x44a5cc.

Native address range: 0x44a5cc .. 0x44a5ec (exclusive end), 32 addresses,
2 basic blocks (Ghidra 12.2).  Callers: -.  Callee: FUN_0044a5ec
(memmove_min_count).

Register-preserving call thunk:  loads EDI/ECX/ESI/EAX from the stack
frame ([EBP+8..+0x14], i.e. the thunk's own caller built a stack arg
frame),  calls memmove_min_count,  then restores the ORIGINAL EAX (POP EAX
of the entry-pushed value) -- so the visible return value is the caller's
incoming EAX (count_b),  NOT the callee's result (asm POP order 20-24
verified:  EAX restored last-from-stack is the entry-saved original).

Argument binding (asm-verified, iteration 15): the thunk loads
EDI=[EBP+8]=dst, ECX=[EBP+0xc]=count_a, ESI=[EBP+0x10]=src,
EAX=[EBP+0x14]=count_b, and memmove_min_count reads ECX=count_a,
EAX=count_b, ESI=src, EDI=dst -- so the callee's positional arguments bind
as (count_a, count_b, src, dst) <- (arg_1, in_EAX, arg_2, arg_0).


Moved from the flat ``port_sync/FUN_0044a5cc.py`` to
``pansym/native/memmove_preserve_eax_thunk.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a5cc.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.memmove_min_count import memmove_min_count  # native 0x44a5ec


def memmove_preserve_eax_thunk(dst, count_a, src, count_b):
    """Mirror of 0x44a5cc..0x44a5eb.

    Performs the memmove (count = min(count_a, count_b), overlap-safe)
    and returns the caller's INCOMING count_b, discarding the callee's
    0 result (native register-restore POPs, asm-verified).
    """
    memmove_min_count(count_a, count_b, src, dst)
    return count_b


FUN_0044a5cc = memmove_preserve_eax_thunk  # legacy native alias
