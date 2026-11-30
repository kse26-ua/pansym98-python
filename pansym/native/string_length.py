"""string_length (FUN_0044bd70) — trailing-space length computation,
Pansym98.exe.

Native: 0x44bd70 .. 0x44bd8e (exclusive end), 30 addresses, 5 basic blocks
(Ghidra 12.2).  Caller: 0x4018c8 (init).  Callees: -

Trailing-space length computation: counts down param_2 while
param_1[param_2-1] == 0x20 (' ').  Ghidra types the function void, but the
count left in EAX IS CONSUMED BY THE CALLER (verified in 0x4018c8: after
each CALL 0x44bd70 the init code runs TEST EAX,EAX; JGE ...), so this
translation returns the final count -- the function never writes to the
buffer and never stores the trimmed length back to [EBP+0xc].

Model notes: param_1 is a byte list (0..255 ints); RET 8 (stdcall, two
stack args) has no Python equivalent.


Moved from the flat ``port_sync/FUN_0044bd70.py`` to
``pansym/native/string_length.py`` (deep-refactor step 29c,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0044bd70.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def string_length(param_1, param_2: int) -> int:
    """Mirror of 0x44bd70..0x44bd8d; returns the EAX count at RET."""
    while 0 < param_2 and param_1[param_2 - 1] == 0x20:
        # 0x44bd7f loop head: cmp byte [ecx+eax-1],0x20; dec eax; test; jg
        param_2 = param_2 - 1
    return param_2  # EAX at RET -- used by the 0x4018c8 caller (see header)


# Backward-compatible native alias (pre-aliased name; registry keeps both).
FUN_0044bd70 = string_length
