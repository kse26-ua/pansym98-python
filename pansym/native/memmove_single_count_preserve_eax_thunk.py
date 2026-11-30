"""memmove_single_count_preserve_eax_thunk (FUN_0044a6e8) — readable
translation of Pansym98.exe code at 0x44a6e8.

Native address range: 0x44a6e8 .. 0x44a705 (exclusive end), 29 addresses,
2 basic blocks (Ghidra 12.2).  Callers: -.  Callee: FUN_0044a705
(memmove_single_count, 0x44a705).

Register-preserving call thunk: loads EDI/ECX/ESI from the stack frame
([EBP+8]=EDI, [EBP+0xc]=ECX, [EBP+0x10]=ESI — the thunk's own caller built
a stack arg frame), calls memmove_single_count, then restores the ORIGINAL
EAX (entry-pushed, popped first-from-stack-end of the saved set) — the
visible return value is the caller's incoming EAX, NOT the callee's result
(asm push/pop order verified against capstone 5.0.7).

Argument binding (thunk -> callee registers): the callee receives
ECX=count, ESI=src VA, EDI=dst VA; hence its positional arguments bind as
(count, src, dst) <- (arg_1, arg_2, arg_0).


Moved from the flat ``port_sync/FUN_0044a6e8.py`` to
``pansym/native/memmove_single_count_preserve_eax_thunk.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a6e8.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.memmove_single_count import memmove_single_count  # native 0x44a705


def memmove_single_count_preserve_eax_thunk(dst: int, count: int, src: int,
                                            in_EAX: int) -> int:
    """Mirror of 0x44a6e8..0x44a704.

    Performs the single-count memmove (count bytes, overlap-safe) and
    returns the caller's incoming EAX (the native POP EAX restores the
    entry-saved register, so the callee's EAX=0 result is discarded).
    """
    # 0x44a6f9-0x44a6fb: mov edi,[ebp+8]; mov ecx,[ebp+0xc]; mov esi,[ebp+0x10]
    memmove_single_count(count, src, dst)
    return in_EAX  # 0x44a701: pop eax restores the ENTRY-saved incoming EAX


FUN_0044a6e8 = memmove_single_count_preserve_eax_thunk  # legacy native alias
