"""memset_byte_fill (FUN_0044a80d) — readable translation of Pansym98.exe
code at 0x44a80d.

Native address range: 0x44a80d .. 0x44a820 (exclusive end), 19 addresses,
3 basic blocks (Ghidra 12.2).  Callers: 0x4018c8 (init), 0x44a7f0 (thunk).
Callees: -

memset-style byte fill: ECX=count, AL=fill byte (only the low byte is
stored), EDI=dst VA.  Stores AL at [EDI], EDI+1, ... for count bytes;
nothing happens when count <= 0.  Returns void.
VERIFIED AGAINST CAPSTONE 5.0.7: store/loop structure matches exactly.

Memory model: shares the flat sparse MEM dict defined in FUN_0044a5ec
(memmove_min_count).

Supersedes the speculative pre-alias `trace_hook_d` — the Capstone-verified
body is the CRT memset-style byte fill, with no hook semantics.  Alias
FUN_0044a80d kept in the module.


Moved from the flat ``port_sync/FUN_0044a80d.py`` to
``pansym/native/memset_byte_fill.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044a80d.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

from pansym.native.memmove_min_count import _mem


def memset_byte_fill(count: int = 0, fill_byte: int = 0, dst: int = None) -> None:
    """Mirror of 0x44a80d..0x44a81f (see header for the verified details).

    count: byte count (ECX); fill_byte: fill value — only the low byte is
    stored (AL); dst: native VA (EDI).  Callers that only supply the fill
    value (legacy trace_hook_d shape) leave count/dst at the alloca-probe
    registers, which the model does not track — the fill is then
    unobservable and skipped.
    """
    if dst is None:
        return
    while 0 < count:                 # 0x44a80d: cmp ecx,0; jle -> ret
        _mem()[dst] = fill_byte & 0xff  # 0x44a812: mov byte [edi],al
        dst = dst + 1                # 0x44a815: add edi,1
        count = count - 1            # 0x44a818: sub ecx,1
    return


FUN_0044a80d = memset_byte_fill  # legacy native alias
