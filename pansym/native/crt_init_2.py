"""crt_init_2 (FUN_0046e094) — CRT fatal-exit helper (Pansym98.exe).

Native address range: 0x46e094 .. 0x46e0b7 (exclusive end), 35 addresses,
4 basic blocks (Ghidra 12.2).
Native signature:  void FUN_0046e094(undefined4 param_1)   [cdecl, plain RET]
Callers:          crt_entry (FUN_0046DF90, 0x46df90)
Callees:          IAT ExitProcess (0x47a0ac), crt_nmsg_write (FUN_0047072c,
                  0x47072c), crt_fatal_banner (FUN_004706f3, 0x4706f3)

Globals touched:
  0x00607730 DAT_00607730  (read; gate: skip crt_fatal_banner when == 2)

Translation notes:
- ExitProcess is a kernel32 IAT call that does not return; modelled as a
  stub raising SystemExit after recording the configured result, so the
  "does not return" control flow is preserved.
- 0x46e0a8-0x46e0ad: PUSH dword ptr [ESP+0x4] re-reads param_1 for the
  crt_nmsg_write call (Ghidra renders it as FUN_0047072c(param_1)).


Moved from the flat ``port_sync/FUN_0046e094.py`` to
``pansym/native/crt_init_2.py`` (deep-refactor step 10,
docs/refactor/ARCHITECTURE.md); the flat module ``FUN_0046e094.py``
is now a module-alias transition shim resolving to this
module object."""

from __future__ import annotations

# Data-section globals.
DAT_00607730 = 0

_KERNEL32_RESULT = {
    "ExitProcess": 0xFF,
}


def ExitProcess(uExitCode: int) -> None:
    """IAT stub for ExitProcess (kernel32).  Does not return natively."""
    _KERNEL32_RESULT["ExitProcess"] = uExitCode & 0xFFFFFFFF
    raise SystemExit(uExitCode & 0xFFFFFFFF)


def crt_init_2(param_1: int) -> None:
    """Mirror of 0x46e094..0x46e0b6 (CRT fatal-exit helper)."""
    # 0x46e094-0x46e09a: CMP dword ptr [0x00607730],0x2; JZ 0x46e0a2
    if DAT_00607730 != 2:
        # 0x46e09c-0x46e0a1: CALL 0x004706f3
        from pansym.native.crt_fatal_banner import crt_fatal_banner   # native 0x4706f3 (clean)
        crt_fatal_banner()

    # 0x46e0a2-0x46e0a8: PUSH dword ptr [ESP + 0x4]; CALL 0x0047072c;
    #                    POP ECX
    from pansym.native.crt_nmsg_write import crt_nmsg_write   # native 0x47072c (clean)
    crt_nmsg_write(param_1)

    # 0x46e0a8-0x46e0b3: PUSH 0xff; CALL dword ptr [0x0047a0ac]
    # (ExitProcess — does not return; unreachable in Python after the stub)
    ExitProcess(0xFF)


FUN_0046e094 = crt_init_2
