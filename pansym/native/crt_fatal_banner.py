"""crt_fatal_banner — readable translation of Pansym98.exe code at
0x4706f3 (CRT fatal-banner prefix writer).

Native address range: 0x4706f3 .. 0x47072c (exclusive end), 57 addresses,
9 basic blocks (Ghidra 12.2).
Native signature:  void FUN_004706f3(void)
Frame:            none
Globals touched:  0x607730 (image value 0), 0x48a0bc (image value read
                  from PE), 0x6078ac (atexit hook pointer; image 0)
Calls:            FUN_0047072c (0x47072c, crt_nmsg_write in this batch),
                  the hook pointer at 0x6078ac indirectly
Callers:          0x46e094 (crt_init_2), 0x46e06f (__amsg_exit)

Semantics:
  Fatal-banner prefix: when 0x607730 == 1, or (== 0 and 0x48a0bc == 1):
  crt_nmsg_write(0xfc) [the "\r\n" table entry], then the hook pointer at
  0x6078ac is invoked when nonzero, then crt_nmsg_write(0xff) [the
  "runtime error " table entry].

Translation notes:
- The hook cell holds a native function address: UNRESOLVED, called
  through _call_native (the _NATIVE_REGISTRY hook), exactly as in the raw
  translation.
- Wiring: FUN_0047072c is polished in this batch as crt_nmsg_write
  (native 0x47072c).  __amsg_exit.py imports this module by the raw name;
  the alias at the bottom of this file keeps that working.


Moved from the flat ``port_sync/FUN_004706f3.py`` to
``pansym/native/crt_fatal_banner.py`` (deep-refactor step 29h,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_004706f3.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

RUNTIME_ERROR_MODE = 0     # 0x607730, image-initial value
_APP_TYPE_KNOWN = 0        # 0x48a0bc, image value
ATEXIT_HOOK_PTR = 0        # 0x6078ac, hook pointer (native address)

_NATIVE_REGISTRY = {}


def _call_native(addr: int):
    fn = _NATIVE_REGISTRY.get(addr)
    if fn is None:
        raise AssertionError(
            "UNRESOLVED: no Python callable registered for native "
            "address 0x%x" % addr)
    return fn


def crt_fatal_banner() -> None:
    """Mirror of 0x4706f3..0x47072b (see docstring)."""
    from pansym.native.crt_nmsg_write import crt_nmsg_write      # native 0x47072c (clean)

    # 0x4706f3-0x470707: CMP 0x607730,1; JZ in; TEST; JNZ out;
    #                    CMP 0x48a0bc,1; JNZ out
    if RUNTIME_ERROR_MODE == 1 or (RUNTIME_ERROR_MODE == 0
                                   and _APP_TYPE_KNOWN == 1):
        crt_nmsg_write(0xFC)
        if ATEXIT_HOOK_PTR != 0:
            _call_native(ATEXIT_HOOK_PTR)()
        crt_nmsg_write(0xFF)
    return


# Backward-compat alias: __amsg_exit.py imports the raw module/name
# ('from FUN_004706f3 import FUN_004706f3').
FUN_004706f3 = crt_fatal_banner
