"""crt_exit_forwarder (__exit) — CRT exit forwarder (Pansym98.exe @ 0x46e265).

Native range: 0x46e265 .. 0x46e276 (17 addresses, 2 basic blocks, Ghidra 12.2).
Native signature: void __cdecl __exit(int _Code).
Frame: none (PUSH args / CALL / ADD ESP,0xc / RET).
Callers: 0x46f81e, 0x46e947, 0x46e06f (the 0x48a0b8 IAT cell verified to
hold this address in the PE image).

Literal behaviour: forwarder to the exit core FUN_0046e276(_Code, 1, 0) —
the "skip atexit, return" flavour of the exit core.


Moved from the flat ``port_sync/__exit.py`` to
``pansym/native/crt_exit_forwarder.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__exit.py``
is now a module-alias transition shim resolving to this
module object."""


def __exit(_Code: int) -> None:
    """Mirror of 0x46e265..0x46e275 (see docstring)."""
    from pansym.native.crt_exit_common import FUN_0046e276 as exit_core  # native 0x46e276
    # 0x46e265-0x46e273: PUSH 0; PUSH 1; PUSH [ESP+0xc]; CALL 0x46e276
    exit_core(_Code, 1, 0)
    return


# Alias used by FUN_0046e947 (crt_signal_dispatch).
crt_fast_exit = __exit
