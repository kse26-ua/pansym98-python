"""memset_byte_fill_preserve_eax_thunk (FUN_0044a7f0) — readable
translation of Pansym98.exe code at 0x44a7f0.

Native address range: 0x44a7f0 .. 0x44a80d (exclusive end), 29 addresses,
2 basic blocks (Ghidra 12.2).  Callers: -.  Callee: FUN_0044a80d
(memset_byte_fill, 0x44a80d).

Register-preserving call thunk: loads EDI/ECX/EAX from the stack frame
([EBP+8]=EDI, [EBP+0xc]=ECX, [EBP+0x10]=EAX — the thunk's own caller built
a stack arg frame), calls memset_byte_fill, then restores the ORIGINAL
EAX (entry-pushed; pop order verified against capstone 5.0.7) — the
visible return value is the caller's incoming EAX, NOT the callee's result
(the callee returns void).

Argument binding (thunk -> callee registers): the callee receives
ECX=count, AL=low byte of the fill value, EDI=dst VA; hence its positional
arguments bind as (count, fill_byte, dst) <- (arg_1, arg_2 & 0xff, arg_0).


Moved from the flat ``port_sync/FUN_0044a7f0.py`` to
``pansym/native/memset_byte_fill_preserve_eax_thunk.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a7f0.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.memset_byte_fill import memset_byte_fill  # native 0x44a80d


def memset_byte_fill_preserve_eax_thunk(dst: int, count: int, fill_byte: int,
                                        in_EAX: int) -> int:
    """Mirror of 0x44a7f0..0x44a80c.

    Performs the byte fill (count bytes of fill_byte's low byte at dst) and
    returns the caller's incoming EAX (the native POP EAX restores the
    entry-saved register).
    """
    # 0x44a801-0x44a807: mov edi,[ebp+8]; mov ecx,[ebp+0xc]; mov eax,[ebp+0x10]
    memset_byte_fill(count, fill_byte & 0xff, dst)
    return in_EAX  # 0x44a809: pop eax restores the ENTRY-saved incoming EAX


FUN_0044a7f0 = memset_byte_fill_preserve_eax_thunk  # legacy native alias
