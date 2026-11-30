"""crt_amsg_exit (__amsg_exit) — CRT fatal-message exit. Native 0x46e06f.

Native address range: 0x46e06f .. 0x46e091 (exclusive end), 34 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void __cdecl __amsg_exit(int message_number)
Frame:             none (leaf frame; CALL/RET only)
Globals touched:   DAT_00607730 (0x607730, CRT runtime flag; image value 0),
                   PTR___exit_0048a0b8 (IAT cell at 0x48a0b8 holding 0x46e265
                   = FUN_0046e265, the CRT `exit`; read verbatim from the PE
                   image)
Calls:             FUN_004706f3 (0x4706f3), FUN_0047072c (0x47072c),
                   FUN_0046e265 (0x46e265, via the 0x48a0b8 IAT cell)
Callers:           0x4700d4, 0x476998, 0x471a5f, 0x47018d, 0x47050c

Semantics (literal):
  CRT fatal-message exit: when DAT_00607730 != 2, run FUN_004706f3 first;
  then FUN_0047072c(message_number); then exit(0xff) through the IAT
  pointer.  The Ghidra header callee list also names 0x46e265 — that is
  the IMAGE VALUE of the 0x48a0b8 IAT cell (verified against the PE
  image), i.e. the indirect exit target, not a third direct call.

Translation notes:
- FUN_004706f3 / FUN_0047072c / FUN_0046e265 live in other slices; they
  are imported lazily so this module stays importable out of order.
- DAT_00607730 is a runtime-updated CRT global; the module-level value
  below is the PE image initial (0).  Integration may assign it.


Moved from the flat ``port_sync/__amsg_exit.py`` to
``pansym/native/crt_amsg_exit.py`` (deep-refactor step 23b,
docs/refactor/ARCHITECTURE.md); the flat module ``__amsg_exit.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

_DAT_00607730: int = 0  # 0x607730, image-initial value (runtime flag)


def __amsg_exit(message_number: int) -> int:
    """Mirror of 0x46e06f..0x46e090 (see docstring).

    message_number: the fatal message number; forwarded to FUN_0047072c.
    Never returns natively (exit(0xff)); the Python mirror returns the
    exit stub's result for testability.
    """
    from pansym.native.crt_fatal_banner import FUN_004706f3  # native 0x4706f3 (other slice)
    from pansym.native.crt_nmsg_write import FUN_0047072c  # native 0x47072c (other slice)

    # 0x46e06f-0x46e077: CMP DAT_00607730,2; JZ skips the first call
    if _DAT_00607730 != 2:
        FUN_004706f3()
    # 0x46e079-0x46e07f: FUN_0047072c(message_number)
    FUN_0047072c(message_number)
    # 0x46e081-0x46e08b: (*(code *)PTR___exit_0048a0b8)(0xff)
    # IAT cell 0x48a0b8 image value = 0x46e265 (FUN_0046e265, CRT exit).
    return _exit_via_iat(0xFF)


def _exit_via_iat(code: int) -> int:
    """UNRESOLVED EXTERNAL: exit via IAT cell 0x48a0b8.

    The PE image initializes the cell to 0x46e265 (FUN_0046e265); the
    lazy import mirrors the indirect CALL dword ptr [0x48a0b8].
    """
    from pansym.native.crt_exit_forwarder import __exit as FUN_0046e265  # native 0x46e265 (CRT exit)

    return FUN_0046e265(code)
