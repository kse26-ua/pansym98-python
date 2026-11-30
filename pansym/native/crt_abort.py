"""crt_abort — fatal abort (SIGABRT dispatch + exit) at 0x46f81e
(Pansym98.exe).

Native address range: 0x46f81e .. 0x46f835 (exclusive end), 23 addresses,
3 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046f81e(void)
Frame:            none
Calls:            FUN_0047072c (0x47072c, abort-style banner/writer;
                  other slice), crt_signal_dispatch (0x46e947, the signal
                  dispatcher; polished in this tree), __exit (0x46e265;
                  polished helper)
Caller:           0x456d50

Translation notes (facts preserved from the literal translation):
- Fatal abort: FUN_0047072c(10); crt_signal_dispatch(0x16 = SIGABRT);
  __exit(3)  (does not return natively).
- Import note: the clean helper module __exit exports the body under its
  original name `__exit` (alias `crt_fast_exit` is registered in
  name_registry_new.s3.json but the module itself defines `__exit`), so
  the import uses the explicit `as` alias.


Moved from the flat ``port_sync/FUN_0046f81e.py`` to
``pansym/native/crt_abort.py`` (deep-refactor step 29g,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046f81e.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations


def crt_abort() -> None:
    """Mirror of 0x46f81e..0x46f834 (see docstring)."""
    from pansym.native.crt_signal_dispatch import crt_signal_dispatch  # native 0x46e947 (polished)
    from pansym.native.crt_nmsg_write import FUN_0047072c      # native 0x47072c (other slice)
    from pansym.native.crt_exit_forwarder import __exit as crt_fast_exit  # native 0x46e265 (polished helper)

    # 0x46f81e-0x46f823: PUSH 0xa; CALL 0x47072c
    FUN_0047072c(10)
    # 0x46f828-0x46f82e: PUSH 0x16; CALL 0x46e947; POP ECX
    crt_signal_dispatch(0x16)
    # 0x46f830-0x46f834: PUSH 3; CALL 0x46e265 (__exit, no return)
    return crt_fast_exit(3)


# Backward-compatible native alias.
FUN_0046f81e = crt_abort
